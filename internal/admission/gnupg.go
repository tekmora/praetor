// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// prepareGnuPG bounds the entire optional preparation, including a stalled configuration
// filesystem or a launcher ignoring TERM during the command runner's cancellation grace.
func prepareGnuPG(ctx context.Context, log io.Writer) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- launchGnuPG(ctx) }()
	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
		err = ctx.Err()
	}
	if err != nil {
		reason := "failed"
		if ctx.Err() != nil {
			reason = ctx.Err().Error()
		}
		if _, writeErr := fmt.Fprintf(log, "admission: gpgconf preparation %s, continuing job\n", reason); writeErr != nil {
			slog.Warn("admission: gpgconf status write failed", "error", writeErr)
		}
	}
}

// launchGnuPG asks the installed gpgconf for the effective child home, including
// WithCommandEnvironment overrides. Only common.conf selects the keybox daemon.
func launchGnuPG(ctx context.Context) error {
	path, err := exec.LookPath("gpgconf")
	if errors.Is(err, exec.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	enabled, err := keyboxConfigured(ctx, path)
	if err != nil || !enabled {
		return err
	}
	var failure error
	for _, daemon := range [...]string{"keyboxd", "gpg-agent"} {
		if err := ctx.Err(); err != nil {
			return err
		}
		failure = errors.Join(failure, util.RunCommandPassthrough(ctx, "", path, nil, nil, nil, "--launch", daemon))
	}
	return failure
}

const maxCommonConfig = 65536

// keyboxConfigured uses the effective child home and reads only the bounded common options.
func keyboxConfigured(ctx context.Context, path string) (bool, error) {
	result, err := util.RunCommandBytes(ctx, "", path, 4096, "--list-dirs", "homedir")
	if err != nil {
		return false, err
	}
	home := strings.TrimSuffix(string(result.Stdout), "\n")
	if !filepath.IsAbs(home) || strings.ContainsAny(home, "\n\r") {
		return false, errors.New("invalid gpgconf home")
	}
	config, err := util.ReadFileLimited(filepath.Join(home, "common.conf"), maxCommonConfig)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return usesKeybox(config), err
}

// usesKeybox accepts an active use-keyboxd directive and respects no-autostart.
func usesKeybox(config []byte) bool {
	enabled := false
	lines := strings.Split(string(config), "\n")
	for i := 0; i < len(lines) && i <= maxCommonConfig; i++ {
		line := lines[i]
		option, _, _ := strings.Cut(line, "#")
		switch strings.TrimSpace(option) {
		case "use-keyboxd":
			enabled = true
		case "no-autostart":
			return false
		}
	}
	return enabled
}
