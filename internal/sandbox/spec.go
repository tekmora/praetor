// Package sandbox builds and runs the fail-closed Linux agent execution profile.
package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Bind exposes a host path at an absolute sandbox path, read-only.
type Bind struct{ Source, Target string }

// SocketMask replaces a host Unix socket with /dev/null in a host-read-only box.
type SocketMask string

// Variable supplies an explicit environment value after --clearenv.
type Variable struct{ Name, Value string }

// Limits bounds the cgroup, process and temporary filesystem. Zero selects defaults.
type Limits struct {
	MemoryBytes, AddressSpaceBytes, FileBytes, TmpBytes uint64
	Tasks, CPUPercent, CPUSeconds, OpenFiles            uint64
}

// DefaultLimits preserves the repair verifier's resource profile, with swap disabled.
func DefaultLimits() Limits {
	return Limits{MemoryBytes: 4 << 30, AddressSpaceBytes: 4 << 30, FileBytes: 256 << 20,
		TmpBytes: 1 << 30, Tasks: 128, CPUPercent: 200, CPUSeconds: 120, OpenFiles: 256}
}

// Spec mounts Workspace at /workspace unless HostReadOnly is set. ReadOnly defaults to false.
// HostReadOnly mounts the host root read-only instead of the minimal /usr root mounts, overlays
// fresh tmpfs mounts on /tmp, /var/tmp and /run (hiding host user-bus and container sockets that
// would otherwise remain reachable through a read-only bind), mounts private /proc and /dev,
// binds Workspace at its own host path, and chdirs there.
// Environment is explicit; PassEnvironment copies only named variables from the builder's input.
// Commands run with no inherited environment. The zero network mode disables networking. Runner
// prepares DNS for egress; pure Build callers must supply a generated DNSConfig.
// SocketMasks belongs to Build. Runner finds the sockets of the host itself and refuses a list of the caller.
// Devices names single nodes below /dev that the box gets beside its private ones, in host-read-only mode alone. Nothing of the host's
// /dev is there without it.
// HasLib64 reports whether /usr/lib64 exists on the host. When nil, the host is inspected.
type Spec struct {
	Workspace          string
	ReadOnly           bool
	HostReadOnly       bool
	ReadOnlyBinds      []Bind
	SocketMasks        []SocketMask
	Devices            []string
	Environment        []Variable
	PassEnvironment    []string
	Network            NetworkMode
	AllowLoopbackPorts []int
	DNS                DNSConfig
	Identity           *Identity
	Limits             Limits
	Command            []string
	HasLib64           func() bool
}

// Identity is the caller's uid and gid. In egress and loopback modes pasta maps the
// caller to uid 0 with every capability of its user namespace; bwrap maps the command
// back to this identity in a nested user namespace, so it holds no capability and
// cannot unmount what the profile or a runner hides.
type Identity struct{ UID, GID int }

// Binaries names resolved absolute executables outside the namespace.
type Binaries struct{ SystemdRun, Prlimit, Bwrap, Pasta string }

// Invocation is an argv ready for the audited command runner.
type Invocation struct {
	Path        string
	Args        []string
	Environment []string
	network     []string
	namespaces  []string
}

// Arguments selects the complete argv or shared network/namespace arguments.
// Runner.Command must succeed before these arguments are safe to execute.
func (v Invocation) Arguments(part string) ([]string, error) {
	switch part {
	case "full":
		return append([]string{v.Path}, v.Args...), nil
	case "network":
		return slices.Clone(v.network), nil
	case "namespaces":
		return slices.Clone(v.namespaces), nil
	default:
		return nil, fmt.Errorf("unknown sandbox render part %q (want full, network or namespaces)", part)
	}
}

// Build is pure: no filesystem access, environment reads or execution. A zero
// Limits selects DefaultLimits; a partial or zero-valued custom limit is refused.
func Build(spec Spec, binaries Binaries, environ []string) (Invocation, error) {
	if err := validateSpec(spec, binaries); err != nil {
		return Invocation{}, err
	}
	limits := spec.Limits
	if limits == (Limits{}) {
		limits = DefaultLimits()
	}
	args, err := scopeArguments(limits, binaries)
	if err != nil {
		return Invocation{}, err
	}
	args = append(args, executionArguments(spec, binaries)...)
	args = append(args, filesystemArguments(spec, limits)...)
	variables, err := environmentVariables(spec, environ)
	if err != nil {
		return Invocation{}, err
	}
	for i := 0; i < len(variables); i++ {
		args = append(args, "--setenv", variables[i].Name, variables[i].Value)
	}
	args = append(args, "--")
	return Invocation{Path: binaries.SystemdRun, Args: append(args, spec.Command...),
		network:    networkArguments(spec, binaries),
		namespaces: append(namespaceArguments(spec), resolverArguments(spec)...)}, nil
}

func scopeArguments(l Limits, b Binaries) ([]string, error) {
	values := []uint64{l.MemoryBytes, l.AddressSpaceBytes, l.FileBytes, l.TmpBytes, l.Tasks, l.CPUPercent, l.CPUSeconds, l.OpenFiles}
	for i := 0; i < len(values); i++ {
		if values[i] == 0 {
			return nil, errors.New("sandbox resource limits must all be positive")
		}
	}
	return []string{"--user", "--scope", "--quiet", "--collect", "--expand-environment=no",
		"--property=MemoryMax=" + memorySize(l.MemoryBytes), "--property=MemorySwapMax=0",
		"--property=TasksMax=" + decimal(l.Tasks), "--property=CPUQuota=" + decimal(l.CPUPercent) + "%",
		b.Prlimit, "--as=" + decimal(l.AddressSpaceBytes), "--cpu=" + decimal(l.CPUSeconds),
		"--fsize=" + decimal(l.FileBytes), "--nofile=" + decimal(l.OpenFiles), "--"}, nil
}

func decimal(value uint64) string { return strconv.FormatUint(value, 10) }

func memorySize(value uint64) string {
	if value%(1<<30) == 0 {
		return decimal(value/(1<<30)) + "G"
	}
	return decimal(value)
}

// RootFilesystemArguments returns the base bubblewrap mounts and symlinks
// shared between runner namespace probes and full sandboxed builds.
// When hasLib64 is true, /lib64 links to usr/lib64; otherwise to usr/lib.
func RootFilesystemArguments(hasLib64 bool) []string {
	lib64 := "usr/lib"
	if hasLib64 {
		lib64 = "usr/lib64"
	}
	return []string{
		"--ro-bind", "/usr", "/usr",
		"--symlink", "usr/bin", "/bin",
		"--symlink", "usr/lib", "/lib",
		"--symlink", lib64, "/lib64",
		"--proc", "/proc",
		"--dev", "/dev",
	}
}

func defaultHasLib64() bool {
	_, err := os.Stat("/usr/lib64")
	return err == nil
}

// filesystemArguments returns the namespace and mount arguments of spec: the host-read-only layout where spec asks for it, else a minimal
// root with the workspace at /workspace.
func filesystemArguments(spec Spec, limits Limits) []string {
	if spec.HostReadOnly {
		return hostReadOnlyFilesystemArguments(spec, limits)
	}
	mode := "--bind"
	if spec.ReadOnly {
		mode = "--ro-bind"
	}
	checkLib64 := spec.HasLib64
	if checkLib64 == nil {
		checkLib64 = defaultHasLib64
	}
	args := append(namespaceArguments(spec), "--new-session", "--clearenv")
	args = append(args, RootFilesystemArguments(checkLib64())...)
	args = append(args,
		"--size", decimal(limits.TmpBytes), "--tmpfs", "/tmp", "--dir", "/home", mode, spec.Workspace, "/workspace",
	)
	for i := 0; i < len(spec.ReadOnlyBinds); i++ {
		bind := spec.ReadOnlyBinds[i]
		args = append(args, "--ro-bind", bind.Source, bind.Target)
	}
	args = append(args, resolverArguments(spec)...)
	return append(args, "--chdir", "/workspace")
}

// hostReadOnlyFilesystemArguments mounts the host root read-only, covers /tmp, /var/tmp and /run with empty tmpfs and adds the workspace at
// its own path, the binds and the socket masks.
func hostReadOnlyFilesystemArguments(spec Spec, limits Limits) []string {
	mode := "--bind"
	if spec.ReadOnly {
		mode = "--ro-bind"
	}
	size := decimal(limits.TmpBytes)
	// /run gets a fresh tmpfs because Unix sockets (systemd user bus, Docker/Podman)
	// remain connectable through a read-only bind mount.
	args := append(namespaceArguments(spec), "--new-session", "--clearenv",
		"--ro-bind", "/", "/",
		"--proc", "/proc",
		"--dev", "/dev",
		"--size", size, "--tmpfs", "/tmp",
		"--size", size, "--tmpfs", "/var/tmp",
		"--size", size, "--tmpfs", "/run",
		mode, spec.Workspace, spec.Workspace,
	)
	for i := 0; i < len(spec.Devices); i++ {
		args = append(args, "--dev-bind", spec.Devices[i], spec.Devices[i])
	}
	for i := 0; i < len(spec.ReadOnlyBinds); i++ {
		bind := spec.ReadOnlyBinds[i]
		args = append(args, "--ro-bind", bind.Source, bind.Target)
	}
	for i := 0; i < len(spec.SocketMasks); i++ {
		args = append(args, "--ro-bind", "/dev/null", string(spec.SocketMasks[i]))
	}
	args = append(args, resolverArguments(spec)...)
	return append(args, "--chdir", spec.Workspace)
}

// validateSpec refuses a bad command, a missing bwrap, bad network settings, unclean paths, reserved mounts and bad socket masks before the
// caller builds any argument.
func validateSpec(s Spec, b Binaries) error {
	words := MaxCommandWords
	if s.HostReadOnly {
		words += StartWords
	}
	if err := validateCommand(s.Command, words); err != nil {
		return err
	}
	if !absolutePath(b.Bwrap) {
		return &UnavailableError{Facility: "bwrap", Cause: errors.New("requires a clean absolute executable path")}
	}
	if err := validateNetwork(s); err != nil {
		return err
	}
	if err := validateNetworkRuntime(s, b); err != nil {
		return err
	}
	for _, value := range []string{s.Workspace, b.SystemdRun, b.Prlimit, b.Bwrap} {
		if !absolutePath(value) {
			return fmt.Errorf("sandbox requires a clean absolute path: %q", value)
		}
	}
	if s.HostReadOnly {
		if err := validateHostReadOnly(s); err != nil {
			return err
		}
	}
	if err := validateBinds(s.ReadOnlyBinds); err != nil {
		return err
	}
	return errors.Join(validateSocketMasks(s), validateDevices(s))
}

// MaxDevices bounds the device nodes of one box.
const MaxDevices = 16

// ownDevices are the names bwrap puts into a private /dev (setup_newroot, SETUP_MOUNT_DEV), so a node of the host must not cover them.
var ownDevices = []string{"null", "zero", "full", "random", "urandom", "tty", "console", "ptmx", "pts", "shm", "stdin", "stdout", "stderr", "fd", "core"}

// validateDevices refuses devices without host-read-only mode, and names that ValidateDevices refuses.
func validateDevices(s Spec) error {
	if !s.HostReadOnly && len(s.Devices) > 0 {
		return errors.New("sandbox devices require host-read-only mode")
	}
	return ValidateDevices(s.Devices)
}

// ValidateDevices refuses more than MaxDevices names, and one that repeats, is no clean path below /dev or is a name the box has itself.
// Whether it is a device at all is for the caller to look up: Build reads no file.
func ValidateDevices(devices []string) error {
	if len(devices) > MaxDevices {
		return fmt.Errorf("sandbox allows at most %d devices", MaxDevices)
	}
	for i, device := range devices {
		name, below := strings.CutPrefix(device, "/dev/")
		if !below || !absolutePath(device) {
			return fmt.Errorf("sandbox device %q must be a clean path below /dev", device)
		}
		if first, _, _ := strings.Cut(name, "/"); slices.Contains(ownDevices, first) {
			return fmt.Errorf("sandbox device %q is one the box has of its own", device)
		}
		if slices.Contains(devices[:i], device) {
			return fmt.Errorf("sandbox repeats device %q", device)
		}
	}
	return nil
}

// validateHostReadOnly refuses a workspace on a reserved mount and a bind target on /var/tmp, or on or below /run or the workspace.
func validateHostReadOnly(s Spec) error {
	reservedExact := []string{"/", "/etc", "/usr", "/bin", "/lib", "/lib64", "/proc", "/dev", "/sys", "/tmp", "/var", "/var/tmp", "/run", "/home"}
	if slices.Contains(reservedExact, s.Workspace) {
		return fmt.Errorf("sandbox host-read-only workspace overlaps reserved mount: %s", s.Workspace)
	}
	for _, prefix := range []string{"/proc/", "/dev/", "/sys/", "/run/"} {
		if strings.HasPrefix(s.Workspace, prefix) {
			return fmt.Errorf("sandbox host-read-only workspace overlaps reserved mount: %s", s.Workspace)
		}
	}
	for i := 0; i < len(s.ReadOnlyBinds); i++ {
		target := s.ReadOnlyBinds[i].Target
		if hostReadOnlyBindOverlaps(target, s.Workspace) {
			return fmt.Errorf("sandbox bind target overlaps reserved mount: %s", target)
		}
	}
	return nil
}

// hostReadOnlyBindOverlaps reports whether target is /var/tmp, or is or lies below /run or the workspace.
func hostReadOnlyBindOverlaps(target, workspace string) bool {
	if slices.Contains([]string{"/var/tmp", "/run", workspace}, target) {
		return true
	}
	return strings.HasPrefix(target, "/run/") || strings.HasPrefix(target, workspace+"/")
}

func absolutePath(value string) bool {
	return path.IsAbs(value) && path.Clean(value) == value && !strings.ContainsRune(value, 0)
}

func validateBinds(binds []Bind) error {
	if len(binds) > 64 {
		return errors.New("sandbox allows at most 64 read-only binds")
	}
	for i := 0; i < len(binds); i++ {
		if !absolutePath(binds[i].Source) || !absolutePath(binds[i].Target) {
			return errors.New("sandbox bind paths must be clean and absolute")
		}
		if err := validateBindTarget(binds[i].Target); err != nil {
			return err
		}
	}
	return nil
}

// validateSocketMasks refuses masks without host-read-only mode, more than 256 of them, and a target that repeats, is unclean, is / or lies
// in the workspace.
func validateSocketMasks(s Spec) error {
	if !s.HostReadOnly && len(s.SocketMasks) > 0 {
		return errors.New("sandbox socket masks require host-read-only mode")
	}
	if len(s.SocketMasks) > 256 {
		return errors.New("sandbox allows at most 256 socket masks")
	}
	seen := make(map[string]bool, len(s.SocketMasks))
	for i := 0; i < len(s.SocketMasks); i++ {
		target := string(s.SocketMasks[i])
		if !absolutePath(target) || target == "/" || target == s.Workspace || strings.HasPrefix(target, s.Workspace+"/") {
			return fmt.Errorf("sandbox socket mask %q must be an absolute path outside the workspace", target)
		}
		if seen[target] {
			return fmt.Errorf("sandbox socket mask repeats path %q", target)
		}
		seen[target] = true
	}
	return nil
}

func validateBindTarget(target string) error {
	if slices.Contains([]string{"/", "/etc", "/etc/resolv.conf", "/usr", "/bin", "/lib", "/lib64", "/proc", "/dev", "/tmp", "/home", "/workspace"}, target) {
		return fmt.Errorf("sandbox bind target overlaps reserved mount: %s", target)
	}
	// Toolchains may live below /usr, /home or /tmp. Read-only submounts there
	// preserve the repair profile without replacing the namespace's special mounts.
	for _, reserved := range []string{"/bin", "/lib", "/lib64", "/proc", "/dev", "/workspace"} {
		if strings.HasPrefix(target, reserved+"/") {
			return fmt.Errorf("sandbox bind target overlaps reserved mount: %s", target)
		}
	}
	return nil
}

const (
	// MaxCommandWords bounds the command of a caller.
	MaxCommandWords = 256
	// StartWords is how many words internal/mutantrun puts in front of the command of a case to prove that the box started it. A box with the
	// host read-only, which only that lane has, takes them beside MaxCommandWords.
	StartWords = 5
)

// validateCommand refuses an empty command, one of more than limit words and a NUL byte.
func validateCommand(command []string, limit int) error {
	if len(command) == 0 || command[0] == "" || len(command) > limit {
		return fmt.Errorf("sandbox requires a command of 1..%d arguments", limit)
	}
	for i := 0; i < len(command); i++ {
		if strings.ContainsRune(command[i], 0) {
			return errors.New("sandbox command arguments cannot contain NUL")
		}
	}
	return nil
}
