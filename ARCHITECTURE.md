# Architecture

```mermaid
flowchart TB
    subgraph callers["Callers"]
        SDK["Node SDK<br/>sdk/index.js"]
        User["Shell / scripts"]
    end

    subgraph host["Host machine (no daemon)"]
        subgraph cli["kekkai command: one per invocation, then exits (kekkai mcp: serves)<br/>cmd/kekkai"]
            Wire["httpapi/wire.go<br/>JSON specs, views, error codes"]
            App["app.Service<br/>journal first, then act<br/>observe → core.Step → attempt"]
            Core["core (pure)<br/>State, Step, Limits, Expire, egress policy"]
            Ports{{"ports<br/>Journal · Disks · Machines · Supervisors · Guests · Clock"}}
        end

        subgraph adapters["Adapters"]
            FSJ["fsjournal<br/>Journal"]
            FC["firecracker<br/>Disks + Machines + Dial"]
            Local["local (dev, no isolation)<br/>Disks + Machines + Dial"]
            GRPC["guestrpc<br/>Guests: HTTP over a stream"]
        end

        subgraph sup["kekkai supervise: one per running sandbox, lives as long as its VM"]
            Ctl["httpapi handler on ctl.sock<br/>/exec · /files · /ports/{port}"]
            Proxy["platform/egress<br/>HTTP/CONNECT proxy, allow-list, public addresses only"]
            Shares["adapters/share<br/>FUSE server over a folder (os.Root), mode and limits"]
        end

        subgraph data["Data directory (DIR)"]
            Lock[("lock<br/>platform/filelock")]
            Journal[("journal<br/>wanted state")]
            Disks[("sandboxes/ID/<br/>disk.ext4, saved memory, console log")]
            Vols[("volumes/*.ext4")]
        end

        Folders[("shared folders<br/>anywhere on the host")]
    end

    subgraph vm["Firecracker microVM (jailed, platform/jail)"]
        Guest["kekkai-guest: PID 1 init + agent<br/>internal/guest<br/>exec, pty, files, workload, shutdown"]
        Work["Workload / exec'd programs"]
    end

    Net(("Internet /<br/>operator services"))

    User -->|"create, start, stop, sleep, destroy, exec, shell, connect"| cli
    SDK -->|"execFile kekkai -dir DIR"| cli
    SDK -->|"HTTP over unix socket"| Ctl

    Wire --> App
    App --> Core
    App --> Ports
    cli -.->|"holds while changing"| Lock

    Ports --> FSJ
    Ports --> FC
    Ports --> Local
    Ports --> GRPC

    FSJ --> Journal
    FC --> Disks
    FC --> Vols
    FC -->|"boot, halt, pause, suspend, resume<br/>Firecracker API socket"| vm
    Ports -->|"Supervisors: started on boot/resume, ended once the VM is gone"| sup
    GRPC -->|"ready, env, workload, sync, clock<br/>vsock :9000"| Guest

    Ctl -->|"guestrpc over vsock :9000"| Guest
    Guest --> Work
    Work -->|"only way out: vsock :1080"| Proxy
    Guest -->|"shares: FUSE frames, vsock :1081"| Shares
    Proxy --> Net
    Shares --> Folders
    sup -.->|"VM ended or time is up: kekkai tick"| cli
```

- **Hexagonal core**: `core` is pure decision logic and `app` only sequences I/O. Both talk to
  the outside solely through `ports`; `cmd/kekkai` wires the adapters in.
- **No daemon**: each `kekkai` command takes the lock, reads the journal, reconciles, and exits.
  Anything addressed to a *running* sandbox (exec, files, port forwards) goes to that sandbox's
  supervisor on `DIR/sandboxes/ID/ctl.sock`.
- **MCP**: `kekkai mcp` is a second inbound adapter (`adapters/mcpserver`) for callers who may
  have only what a policy file grants. `policy` decides, purely, what a request gets; `cmd/kekkai`
  asks Kekkai under the same lock, so the count of a policy's sandboxes holds across processes.
- **Two drivers**: `firecracker` is the real one; `local` runs the guest agent as a plain
  process over a Unix socket, for development without KVM.
- **Egress**: the sandbox has no network of its own. The guest dials the supervisor's proxy
  over vsock, and the proxy resolves names and checks policy itself.
- **Shares**: a host folder the operator offers (`init -share NAME=PATH`) and a spec grants,
  read-only or read-write. The guest's init mounts each at `/shares/NAME` with FUSE and copies
  the kernel's frames, unread, over vsock :1081 to the supervisor, where `adapters/share`
  answers them from the folder through an `os.Root`. The guest is not trusted: the mode, the
  limits and confinement to the folder are decided on the host, and the guest's read-only
  mount is only a courtesy. A read-only share changes nothing on the host but access times, which
  reads update as they do for any reader of the folder. A dropped connection aborts the mount, and the guest mounts it
  again on a new one. A sandbox with shares does not sleep (its memory would hold the
  connections).
