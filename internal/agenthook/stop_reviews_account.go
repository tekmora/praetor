package agenthook

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/cordanaLLM/praetor/internal/util"
)

// stopReviewAccountUnread marks an account whose name could not be read. It equals no account, itself included, and
// neither does the empty name of a gh that is not signed in to github.com (sameStopReviewAccount).
const stopReviewAccountUnread = "unread"

// ghDefaultHost is the host gh asks when nothing names another.
const ghDefaultHost = "github.com"

// maxGHHostsBytes bounds gh's hosts.yml, a few lines for each host.
const maxGHHostsBytes = 1 << 20

// readStopReviewAccount names the account whose open pull requests gh lists, from what gh itself reads and without a
// forge call: a paced stop needs the name when no call is let through. A token of the environment comes before the
// account gh is signed in with, as in `gh help environment`, and is kept as a short digest. An empty name means that gh
// has neither. When gh would ask another host than github.com, the account there is not read. gh runs in root, so a
// relative configuration folder starts there.
func readStopReviewAccount(root string) string {
	hosts, err := readGHHosts(root)
	if !asksGitHub(hosts) {
		return stopReviewAccountUnread
	}
	for _, name := range []string{"GH_TOKEN", "GITHUB_TOKEN"} {
		if token := os.Getenv(name); token != "" {
			sum := sha256.Sum256([]byte(token))
			return "token:" + hex.EncodeToString(sum[:8])
		}
	}
	host, signedIn := hosts[ghDefaultHost]
	switch {
	case err != nil:
		return stopReviewAccountUnread
	case !signedIn:
		return ""
	case host.User == "":
		return stopReviewAccountUnread // signed in, and the file does not say as whom
	default:
		return "user:" + host.User
	}
}

// ghHost is what gh's hosts.yml says of one host it is signed in to.
type ghHost struct {
	User string `yaml:"user"`
}

// readGHHosts reads gh's hosts.yml. Without the file gh is signed in nowhere.
func readGHHosts(root string) (map[string]ghHost, error) {
	dir, err := ghConfigDir()
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(root, dir)
	}
	data, err := util.ReadFileLimited(filepath.Join(dir, "hosts.yml"), maxGHHostsBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read gh hosts: %w", err)
	}
	var hosts map[string]ghHost
	if err := yaml.Unmarshal(data, &hosts); err != nil {
		return nil, fmt.Errorf("decode gh hosts: %w", err)
	}
	return hosts, nil
}

// asksGitHub reports that gh sends a call for a bare OWNER/REPO to github.com. GH_HOST names the host, else the only
// host gh is signed in to, else github.com (defaultHost of cli/go-gh, pkg/auth/auth.go, read 2026-12-29).
func asksGitHub(hosts map[string]ghHost) bool {
	host := os.Getenv("GH_HOST")
	if host == "" && len(hosts) == 1 {
		_, github := hosts[ghDefaultHost]
		return github
	}
	return host == "" || strings.EqualFold(host, ghDefaultHost)
}

// ghConfigDir is gh's configuration folder, in the order `gh help environment` states.
func ghConfigDir() (string, error) {
	if dir := os.Getenv("GH_CONFIG_DIR"); dir != "" {
		return dir, nil
	}
	if dir := os.Getenv("XDG_CONFIG_HOME"); dir != "" {
		return filepath.Join(dir, "gh"), nil
	}
	if dir := os.Getenv("AppData"); dir != "" && runtime.GOOS == "windows" {
		return filepath.Join(dir, "GitHub CLI"), nil
	}
	home, err := os.UserHomeDir()
	return filepath.Join(home, ".config", "gh"), err
}

// sameStopReviewAccount reports that a stored verdict judged the pull requests of the account that stops now. An empty name
// matches nothing, itself included: a record of an older engine holds none, and gh may since have signed out.
func sameStopReviewAccount(stored, current string) bool {
	return stored == current && current != "" && current != stopReviewAccountUnread
}
