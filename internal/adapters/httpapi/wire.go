package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/habituallyidle/kekkai/internal/app"
	"github.com/habituallyidle/kekkai/internal/core"
)

// spec is a sandbox as a caller writes it.
type spec struct {
	Image string `json:"image"`
	// ReadOnly: the root disk is the image itself, shared and never written.
	ReadOnly   bool   `json:"readOnly"`
	VCPUs      int    `json:"vcpus"`
	MemMiB     int    `json:"memMiB"`
	Lifetime   string `json:"lifetime"`
	TTLSeconds int64  `json:"ttlSeconds"`
	// Egress lists the hosts the sandbox may reach: "example.com", "*.example.com" or "*".
	// Empty or absent: no network.
	Egress []string `json:"egress"`
	// Services are host names the operator of the host gave an address to.
	Services []string `json:"services"`
	// Shares are folders the operator of the host offers, each "NAME:ro" or "NAME:rw", mounted
	// at /shares/NAME.
	Shares []string `json:"shares"`
	// Volume names a disk mounted at /data that outlives the sandbox. One sandbox at a time
	// has it. VolumeMiB is its size when first made, default 1024.
	Volume    string `json:"volume"`
	VolumeMiB int    `json:"volumeMiB"`
	// Workload is the program the sandbox boots into; when it exits, the sandbox ends.
	Workload *core.Workload `json:"workload"`
	// Env is what every program in the sandbox starts with: the workload, each exec, each
	// terminal. What one of those names itself wins. It is never shown back.
	Env map[string]string `json:"env"`
}

// ParseSpec reads a sandbox spec, applying defaults: one vCPU, 256 MiB, persistent. More is
// what the caller adds to the spec's env from elsewhere, and wins.
func ParseSpec(data []byte, more map[string]string) (core.Spec, error) {
	var b spec
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&b); err != nil {
		return core.Spec{}, invalid("spec: " + err.Error())
	}
	out := core.Spec{Image: b.Image, ReadOnly: b.ReadOnly, VCPUs: b.VCPUs, MemMiB: b.MemMiB, TTLSeconds: b.TTLSeconds, Volume: b.Volume, VolumeMiB: b.VolumeMiB}
	if out.Volume != "" && out.VolumeMiB == 0 {
		out.VolumeMiB = 1024
	}
	var err error
	if out.Egress, err = core.NormalizeEgress(b.Egress); err != nil {
		return out, err
	}
	if out.Services, err = core.NormalizeServices(b.Services); err != nil {
		return out, err
	}
	if out.Shares, err = core.NormalizeShares(b.Shares); err != nil {
		return out, err
	}
	if out.VCPUs == 0 {
		out.VCPUs = 1
	}
	if out.MemMiB == 0 {
		out.MemMiB = 256
	}
	if b.Workload != nil {
		if len(b.Workload.Argv) == 0 || b.Workload.Argv[0] == "" {
			return out, invalid("workload needs argv")
		}
		encoded, err := json.Marshal(b.Workload) // map keys are written sorted: one spec, one encoding
		if err != nil {
			return out, err
		}
		out.Workload = string(encoded)
	}
	for name, value := range more {
		if b.Env == nil {
			b.Env = map[string]string{}
		}
		b.Env[name] = value
	}
	if len(b.Env) > 0 {
		for name, value := range b.Env {
			if name == "" || strings.ContainsAny(name, "=\x00") || strings.ContainsRune(value, 0) {
				return out, invalid("env: " + strconv.Quote(name) + " cannot be a variable")
			}
		}
		encoded, err := json.Marshal(b.Env) // map keys are written sorted: one environment, one encoding
		if err != nil {
			return out, err
		}
		out.Env = string(encoded)
	}
	switch b.Lifetime {
	case "", "persistent":
	case "disposable":
		out.Lifetime = core.Disposable
	default:
		return out, invalid("lifetime must be persistent or disposable")
	}
	return out, nil
}

func invalid(message string) error { return errors.Join(core.ErrInvalid, errors.New(message)) }

// View is a sandbox as a caller sees it.
type View struct {
	ID         core.ID  `json:"id"`
	Image      string   `json:"image"`
	ReadOnly   bool     `json:"readOnly,omitempty"`
	VCPUs      int      `json:"vcpus"`
	MemMiB     int      `json:"memMiB"`
	Lifetime   string   `json:"lifetime"`
	TTLSeconds int64    `json:"ttlSeconds,omitempty"`
	Egress     []string `json:"egress,omitempty"`
	Services   []string `json:"services,omitempty"`
	Shares     []string `json:"shares,omitempty"`
	Volume     string   `json:"volume,omitempty"`
	Workload   []string `json:"workload,omitempty"` // its argv; the environment may hold secrets and is not shown
	Phase      string   `json:"phase"`
	PID        int      `json:"pid,omitempty"` // the VM's process on the host, while it runs
}

func Present(v app.View) View {
	out := View{ID: v.ID, Image: v.Spec.Image, ReadOnly: v.Spec.ReadOnly, PID: v.PID, VCPUs: v.Spec.VCPUs, MemMiB: v.Spec.MemMiB, Lifetime: "persistent", TTLSeconds: v.Spec.TTLSeconds, Volume: v.Spec.Volume, Phase: v.Phase}
	if v.Spec.Lifetime == core.Disposable {
		out.Lifetime = "disposable"
	}
	if v.Spec.Egress != "" {
		out.Egress = strings.Split(v.Spec.Egress, ",")
	}
	if v.Spec.Services != "" {
		out.Services = strings.Split(v.Spec.Services, ",")
	}
	if v.Spec.Shares != "" {
		out.Shares = strings.Split(v.Spec.Shares, ",")
	}
	if v.Spec.Workload != "" {
		var load core.Workload
		_ = json.Unmarshal([]byte(v.Spec.Workload), &load)
		out.Workload = load.Argv
	}
	return out
}

// Code maps an error to an HTTP status and the stable code callers switch on. Anything that
// is not one of the core's errors is the host's fault.
func Code(err error) (status int, code string) {
	switch {
	case errors.Is(err, core.ErrFailed): // first: its cause may be any of the others
		return 502, "did_not_start"
	case errors.Is(err, core.ErrInvalid):
		return 400, "invalid"
	case errors.Is(err, core.ErrNotFound):
		return 404, "not_found"
	case errors.Is(err, core.ErrConflict):
		return 409, "conflict"
	case errors.Is(err, core.ErrVolumeBusy):
		return 409, "volume_in_use"
	case errors.Is(err, core.ErrBusy):
		return 409, "being_destroyed"
	case errors.Is(err, core.ErrNotReady):
		return 409, "not_running"
	case errors.Is(err, core.ErrCapacity):
		return 409, "no_memory"
	case errors.Is(err, core.ErrNoSlot):
		return 409, "no_slot"
	case errors.Is(err, core.ErrRefused):
		return 502, "port_closed"
	}
	return 502, "host_error"
}
