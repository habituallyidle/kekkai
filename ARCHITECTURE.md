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
            Ports{{"ports<br/>Journal · Disks · Machines · Guests · Clock"}}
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
        end

        subgraph data["Data directory (DIR)"]
            Lock[("lock<br/>platform/filelock")]
            Journal[("journal<br/>wanted state")]
            Disks[("sandboxes/ID/<br/>disk.ext4, saved memory, console log")]
            Vols[("volumes/*.ext4")]
        end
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
    FC -->|"starts on boot/resume"| sup
    GRPC -->|"ready, env, workload, sync, clock<br/>vsock :9000"| Guest

    Ctl -->|"guestrpc over vsock :9000"| Guest
    Guest --> Work
    Work -->|"only way out: vsock :1080"| Proxy
    Proxy --> Net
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
