package sandbox

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// NetworkMode selects a private network namespace's connectivity.
type NetworkMode string

const (
	// NetworkNone isolates all networking, including host loopback.
	NetworkNone NetworkMode = "none"
	// NetworkEgress configures pasta networking without host loopback mappings.
	NetworkEgress NetworkMode = "egress"
	// NetworkLoopback forwards only explicitly allowed host-loopback TCP ports.
	NetworkLoopback NetworkMode = "loopback"
)

var currentIdentity = func() (int, int) {
	return os.Getuid(), os.Getgid()
}

// LaneProfile selects the shared limits and connectivity. Callers supply workspace,
// command, mounts and environment. Local ports are explicit, with no implicit proxy.
func LaneProfile(lane string, ports []int) (Spec, error) {
	uid, gid := currentIdentity()
	spec, err := laneProfile(lane, ports, Identity{UID: uid, GID: gid})
	if err != nil {
		return Spec{}, err
	}
	if spec.Network != NetworkNone && (uid < 0 || gid < 0) {
		return Spec{}, &UnavailableError{
			Facility: "POSIX user ids",
			Cause:    fmt.Errorf("sandbox lane %q needs POSIX user ids, which %s does not have", lane, runtime.GOOS),
		}
	}
	return spec, nil
}

// laneProfile builds the limits, network mode, identity and mutant environment of a lane, and refuses an unknown lane or ports that the
// lane does not take.
func laneProfile(lane string, ports []int, id Identity) (Spec, error) {
	spec := Spec{Limits: DefaultLimits()}
	switch lane {
	case "repair":
		spec.Network = NetworkNone
	case "mutant":
		spec.Network = NetworkNone
		spec.HostReadOnly = true
		spec.Environment = []Variable{{Name: "GOCACHE", Value: "/tmp/go-cache"}, {Name: "GOTMPDIR", Value: "/tmp"}}
		spec.PassEnvironment = []string{"PATH", "HOME", "LANG"}
	case "agy", "codex":
		spec.Network = NetworkEgress
	case "local":
		spec.Network = NetworkLoopback
	default:
		return Spec{}, fmt.Errorf("unknown sandbox lane %q", lane)
	}
	if spec.Network != NetworkNone {
		spec.Identity = &Identity{UID: id.UID, GID: id.GID}
	}
	spec.AllowLoopbackPorts = slices.Clone(ports)
	if err := validateNetwork(spec); err != nil {
		return Spec{}, err
	}
	return spec, nil
}

func validateNetwork(s Spec) error {
	switch s.Network {
	case "", NetworkNone, NetworkEgress, NetworkLoopback:
	default:
		return fmt.Errorf("unsupported sandbox network mode %q", s.Network)
	}
	if len(s.AllowLoopbackPorts) > 8 {
		return errors.New("sandbox allows at most 8 loopback TCP ports")
	}
	if len(s.AllowLoopbackPorts) != 0 && s.Network != NetworkLoopback {
		return errors.New("loopback ports require the local lane or loopback network mode")
	}
	for i := 0; i < len(s.AllowLoopbackPorts); i++ {
		if s.AllowLoopbackPorts[i] < 1 || s.AllowLoopbackPorts[i] > 65535 {
			return errors.New("sandbox loopback TCP ports must be in 1..65535")
		}
	}
	return nil
}

func pastaArguments(s Spec, b Binaries) []string {
	ports := make([]string, len(s.AllowLoopbackPorts))
	for i := 0; i < len(ports); i++ {
		ports[i] = strconv.Itoa(s.AllowLoopbackPorts[i])
	}
	tcp := "none"
	if len(ports) != 0 {
		tcp = strings.Join(ports, ",")
	}
	return pastaForward(s, b, tcp)
}

// pastaForward is pasta's argv for one namespace -> host-loopback TCP forward spec (-T): no inbound
// forwards, no UDP, no host-loopback address mapping. The lane profiles pass explicit ports; the go
// test adapter passes the container publish range (test_exec.go).
func pastaForward(s Spec, b Binaries, tcp string) []string {
	args := []string{b.Pasta, "-t", "none", "-u", "none", "-T", tcp, "-U", "none", "--map-host-loopback", "none"}
	if s.Network == NetworkEgress {
		args = append(args, "--config-net")
		for i := 0; i < len(s.DNS.Nameservers); i++ {
			args = append(args, "-D", s.DNS.Nameservers[i])
		}
	} else {
		args = append(args, "-D", "none") // no route out, so no resolver either (pasta: "-D none disables usage of DNS addresses")
	}
	return append(args, "--")
}

func networkArguments(s Spec, b Binaries) []string {
	if s.Network == NetworkEgress || s.Network == NetworkLoopback {
		return pastaArguments(s, b)
	}
	return nil
}

func executionArguments(s Spec, b Binaries) []string {
	return append(networkArguments(s, b), b.Bwrap)
}

func namespaceArguments(s Spec) []string {
	args := []string{"--unshare-all"}
	if s.Network == NetworkEgress || s.Network == NetworkLoopback {
		// pasta owns the network namespace and maps the caller to uid 0 with every capability of
		// its user namespace; a nested user namespace maps the command back to the caller (Identity).
		args = []string{"--unshare-ipc", "--unshare-pid", "--unshare-uts", "--unshare-cgroup",
			"--unshare-user", "--uid", strconv.Itoa(s.Identity.UID), "--gid", strconv.Itoa(s.Identity.GID)}
	}
	return append(args, "--die-with-parent")
}

func resolverArguments(s Spec) []string {
	if s.Network == NetworkEgress {
		return []string{"--ro-bind", s.DNS.ResolvConf, "/etc/resolv.conf"}
	}
	return nil
}
