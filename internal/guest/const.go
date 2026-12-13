package guest

// sandboxUID is the unprivileged user programs run as inside a VM. It needs no passwd entry.
const sandboxUID = 1000

// SandboxUID is exported for the agent's command line default.
const SandboxUID = sandboxUID

// EgressPort is the vsock port on the host where the egress proxy listens, and ProxyListen is
// where programs inside the sandbox find it.
const (
	EgressPort  = 1080
	ProxyListen = "127.0.0.1:3128"
)

// SharePort is the vsock port on the host where the sandbox's supervisor serves its shares.
const SharePort = 1081
