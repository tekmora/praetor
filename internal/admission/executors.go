// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/cordanaLLM/praetor/internal/strictjson"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	maxExecutorListBytes  = 64 << 10
	maxExecutors          = 32
	maxExecutorCores      = 1 << 16
	maxExecutorMemoryGiB  = 1 << 20
	maxWorkspacePath      = 4096
	maxSSHPort            = 65535
	maxKnownHostsLines    = 16
	executorLeasesDir     = "praetor-admit-leases"
	maxExecutorLeaseFiles = 256
)

// ErrExecutorLeaseCap is raised when an executor's lease directory exceeds maxExecutorLeaseFiles lock files.
var ErrExecutorLeaseCap = errors.New("lease directory exceeds lock file limit")

var (
	executorName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	executorUser = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`)
	sshHostName  = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\.?$`)
)

// Executor is one Linux SSH destination declared by the operator's inventory. SSHPort 0 means 22; KnownHosts, when
// set, is the destination's known_hosts line, which sshArgs pins instead of the user's known_hosts files.
type Executor struct {
	Name          string `json:"name"`
	SSHHost       string `json:"ssh_host"`
	SSHPort       int    `json:"ssh_port,omitempty"`
	SSHUser       string `json:"ssh_user"`
	WorkspaceRoot string `json:"workspace_root"`
	Cores         *int   `json:"cores"`
	MemoryGiB     uint64 `json:"memory_gib"`
	Class         string `json:"class"`
	KnownHosts    string `json:"known_hosts,omitempty"`
	// WorkspaceGiB is the limit of the work folder, 0 when the inventory declares none.
	WorkspaceGiB uint64 `json:"workspace_gib,omitempty"`
	// StepWorkspaceGiB estimates the final size of one run folder. Omission uses stepWorkspaceBytes.
	StepWorkspaceGiB *uint64 `json:"step_workspace_gib,omitempty"`
	runFolder        string
}

// executorDocument is the published inventory (lusoris/k8s apps/dev/build-executor/executors.json, schemaVersion 1).
type executorDocument struct {
	SchemaVersion int                 `json:"schemaVersion"`
	Source        string              `json:"source"`
	Executors     []publishedExecutor `json:"executors"`
}

// publishedExecutor is one entry of the published inventory, in its own field names.
type publishedExecutor struct {
	Name             string  `json:"name"`
	Host             string  `json:"host"`
	Port             int     `json:"port"`
	User             string  `json:"user"`
	WorkspaceRoot    string  `json:"workspaceRoot"`
	Cores            *int    `json:"cores"`
	MemoryGiB        uint64  `json:"memoryGiB"`
	Class            string  `json:"class"`
	KnownHosts       string  `json:"knownHosts"`
	WorkspaceGiB     uint64  `json:"workspaceGiB"`
	StepWorkspaceGiB *uint64 `json:"stepWorkspaceGiB"`
}

// ReadExecutors reads a bounded executor list: the published schemaVersion 1 document (an object) or the bare
// array of Executor entries; every entry of either form is validated and names stay distinct.
func ReadExecutors(filename string) ([]Executor, error) {
	raw, err := util.ReadFileLimited(filename, maxExecutorListBytes)
	if err != nil {
		return nil, err
	}
	executors, err := decodeExecutors(raw)
	if err != nil {
		return nil, err
	}
	if len(executors) == 0 || len(executors) > maxExecutors {
		return nil, fmt.Errorf("executor list requires 1 to %d entries", maxExecutors)
	}
	names := make(map[string]bool, len(executors))
	machines := make(map[string]string, len(executors))
	for i := 0; i < len(executors) && i < maxExecutors; i++ {
		e := executors[i]
		if err := e.validate(); err != nil {
			return nil, fmt.Errorf("executor entry %d (%q): %w", i+1, e.Name, err)
		}
		if names[e.Name] {
			return nil, fmt.Errorf("duplicate executor name %q", e.Name)
		}
		names[e.Name] = true
		// Leases are kept under the name: a second name for one machine would count its steps apart.
		machine := net.JoinHostPort(machineHost(e.SSHHost), strconv.Itoa(effectiveSSHPort(e.SSHPort)))
		if other := machines[machine]; other != "" {
			return nil, fmt.Errorf("executors %q and %q name the same host and port %s: give a machine one entry", other, e.Name, machine)
		}
		machines[machine] = e.Name
	}
	return executors, nil
}

// machineHost is the one spelling of a host by which two entries name the same machine: an address in its canonical
// form, a name in lower case without its closing dot.
func machineHost(host string) string {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String()
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// decodeExecutors decodes the published document when the content is an object, else the bare array.
func decodeExecutors(raw []byte) ([]Executor, error) {
	if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
		var executors []Executor
		options := strictjson.Options{MaxBytes: maxExecutorListBytes, MaxDepth: 2, MaxTokens: 24*maxExecutors + 2, RejectNull: true}
		if err := strictjson.Decode(raw, &executors, options); err != nil {
			return nil, err
		}
		return executors, nil
	}
	var doc executorDocument
	options := strictjson.Options{MaxBytes: maxExecutorListBytes, MaxDepth: 3, MaxTokens: 26*maxExecutors + 8, RejectNull: true}
	if err := strictjson.Decode(raw, &doc, options); err != nil {
		return nil, fmt.Errorf("published executor list: %w", err)
	}
	if doc.SchemaVersion != 1 {
		return nil, fmt.Errorf("executor list schemaVersion %d unsupported; want 1", doc.SchemaVersion)
	}
	executors := make([]Executor, 0, min(len(doc.Executors), maxExecutors))
	for i := 0; i < len(doc.Executors) && i <= maxExecutors; i++ {
		p := doc.Executors[i]
		if p.Port < 1 || p.Port > maxSSHPort {
			return nil, fmt.Errorf("executor %q: published port must be 1 to %d", p.Name, maxSSHPort)
		}
		executors = append(executors, Executor{Name: p.Name, SSHHost: p.Host, SSHPort: p.Port, SSHUser: p.User,
			WorkspaceRoot: p.WorkspaceRoot, Cores: p.Cores, MemoryGiB: p.MemoryGiB, Class: p.Class, KnownHosts: p.KnownHosts,
			WorkspaceGiB: p.WorkspaceGiB, StepWorkspaceGiB: p.StepWorkspaceGiB})
	}
	return executors, nil
}

// validate checks that the executor attributes conform to name, network, path, core, memory, and class constraints.
func (e Executor) validate() error {
	if err := e.validateDestination(); err != nil {
		return err
	}
	return e.validateResources()
}

// validateDestination checks the name and the SSH destination: host, user, port and the pinned known_hosts line.
func (e Executor) validateDestination() error {
	switch {
	case !validExecutorName(e.Name) || e.Name == lightExecutor:
		return fmt.Errorf("invalid or reserved executor name %q", e.Name)
	case !validSSHHost(e.SSHHost) || !executorUser.MatchString(e.SSHUser):
		return fmt.Errorf("invalid SSH host or user")
	case e.SSHPort < 0 || e.SSHPort > maxSSHPort:
		return fmt.Errorf("ssh port must be 1 to %d", maxSSHPort)
	case !validKnownHosts(e.KnownHosts, e.SSHHost, e.SSHPort):
		return fmt.Errorf("known_hosts line does not name host %q", e.SSHHost)
	}
	return nil
}

// validateResources checks the workspace and its limit, cores, memory and class of the executor.
func (e Executor) validateResources() error {
	switch {
	case !validWorkspaceRoot(e.WorkspaceRoot):
		return fmt.Errorf("workspace_root must be a clean absolute Linux directory below /")
	case e.Cores != nil && (*e.Cores < 1 || *e.Cores > maxExecutorCores):
		return fmt.Errorf("cores must be 1 to %d", maxExecutorCores)
	case e.MemoryGiB < 1 || e.MemoryGiB > maxExecutorMemoryGiB:
		return fmt.Errorf("memory_gib must be 1 to %d", maxExecutorMemoryGiB)
	case e.WorkspaceGiB > maxExecutorMemoryGiB:
		return fmt.Errorf("workspace_gib must be at most %d", maxExecutorMemoryGiB)
	case e.Class != "cpu-offload":
		return fmt.Errorf("unknown executor class %q", e.Class)
	}
	return e.validateStepWorkspace()
}

// validateStepWorkspace distinguishes an omitted estimate from an explicit zero.
func (e Executor) validateStepWorkspace() error {
	if e.StepWorkspaceGiB != nil && (*e.StepWorkspaceGiB == 0 || *e.StepWorkspaceGiB > maxExecutorMemoryGiB) {
		return fmt.Errorf("stepWorkspaceGiB (step_workspace_gib) must be 1 to %d", maxExecutorMemoryGiB)
	}
	return nil
}

// validKnownHosts reports whether every non-empty known_hosts line has a host field that is exactly host (or
// [host]:port), a key type and a key: a host list or marker would extend the pinned key's trust beyond the executor.
// An empty value means nothing is pinned.
func validKnownHosts(lines, host string, port int) bool {
	if lines == "" {
		return true
	}
	bracketed := "[" + host + "]:" + strconv.Itoa(effectiveSSHPort(port))
	entries := strings.Split(lines, "\n")
	for i := 0; i < len(entries) && i < maxKnownHostsLines; i++ {
		fields := strings.Fields(entries[i])
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 3 || strings.IndexFunc(entries[i], unicode.IsControl) != -1 {
			return false
		}
		if fields[0] != host && fields[0] != bracketed {
			return false
		}
	}
	return len(entries) <= maxKnownHostsLines
}

// sshPathProblem names why ssh could not read path verbatim as one UserKnownHostsFile value, "" when it can: OpenSSH
// expands ${VAR} and a leading ~ even in a quoted value (OpenSSH 10.6p2, ssh -G) and has no escape for ${. A %, a
// backslash and a double quote are escaped instead (sshConfigValue).
func sshPathProblem(path string) string {
	switch {
	case !filepath.IsAbs(path):
		return "is not absolute"
	case strings.Contains(path, "${"):
		return "holds ${, which ssh expands as an environment variable"
	}
	return ""
}

// sshValueEscapes are the escapes OpenSSH applies when it reads a quoted -o value (checked with ssh -G, OpenSSH
// 10.6p2): \\ reads as \, \" as ", and %% as %; the replacer escapes in one pass, so its own backslashes stay single.
var sshValueEscapes = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%")

// sshConfigValue quotes path as one ssh -o value that ssh reads verbatim.
func sshConfigValue(path string) string {
	return `"` + sshValueEscapes.Replace(path) + `"`
}

// effectiveSSHPort is the port ssh connects to: 22 when none is declared.
func effectiveSSHPort(port int) int {
	if port == 0 {
		return 22
	}
	return port
}

// knownHostsName is the host field OpenSSH looks up for host on port: the bare host on port 22, [host]:port otherwise.
func knownHostsName(host string, port int) string {
	if effectiveSSHPort(port) == 22 {
		return host
	}
	return "[" + host + "]:" + strconv.Itoa(effectiveSSHPort(port))
}

// pinnedLines rewrites each validated known_hosts line's host field to knownHostsName, so strict checking finds the
// pin whichever accepted form (host or [host]:port) the inventory used.
func (e Executor) pinnedLines() string {
	name := knownHostsName(e.SSHHost, e.SSHPort)
	var out []string
	entries := strings.Split(strings.TrimSpace(e.KnownHosts), "\n")
	for i := 0; i < len(entries) && i < maxKnownHostsLines; i++ {
		fields := strings.Fields(entries[i])
		if len(fields) == 0 {
			continue
		}
		out = append(out, strings.Join(append([]string{name}, fields[1:]...), " "))
	}
	return strings.Join(out, "\n") + "\n"
}

// pinnedKnownHosts writes the executor's known_hosts lines (pinnedLines) to a private file in its runtime directory
// and returns the path; "" when the inventory pins nothing (the user's known_hosts files then apply, as before).
func (e Executor) pinnedKnownHosts(ctx context.Context) (string, error) {
	if e.KnownHosts == "" {
		return "", nil
	}
	dir, err := executorLeaseDir(ctx, e.Name)
	if err != nil {
		return "", err
	}
	file := filepath.Join(dir, "known_hosts")
	if problem := sshPathProblem(file); problem != "" {
		return "", fmt.Errorf("executor %s: known_hosts path %q %s", e.Name, file, problem)
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("executor %s: pin known_hosts: %w", e.Name, err)
	}
	if err := util.WriteFileAtomic(file, []byte(e.pinnedLines()), 0o600); err != nil {
		return "", fmt.Errorf("executor %s: pin known_hosts: %w", e.Name, err)
	}
	return file, nil
}

// validExecutorName reports whether name is an allowed alphanumeric identifier and not the reserved name local.
func validExecutorName(name string) bool {
	return name != "local" && executorName.MatchString(name)
}

// validSSHHost reports whether host is a zoneless IP address or valid hostname without consecutive dots.
func validSSHHost(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == ""
	}
	return sshHostName.MatchString(host) && !strings.Contains(host, "..")
}

// validWorkspaceRoot reports whether root is a clean absolute Linux directory path below root without control characters.
func validWorkspaceRoot(root string) bool {
	return len(root) <= maxWorkspacePath && path.IsAbs(root) && root != "/" && path.Clean(root) == root &&
		strings.IndexFunc(root, unicode.IsControl) == -1
}
