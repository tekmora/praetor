// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"errors"
	"fmt"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/util"
)

// pushManifestReadSlot bounds outstanding filesystem workers to one, including a syscall
// stalled after cancellation. Its worker releases the slot when the filesystem returns.
var pushManifestReadSlot = make(chan struct{}, 1)

// admissionScriptIOSlot bounds outstanding filesystem work from script inspection.
var admissionScriptIOSlot = make(chan struct{}, 1)

// admissionIOResult carries a filesystem result and its error to the waiting caller.
type admissionIOResult[T any] struct {
	value T
	err   error
}

// readPushManifest bounds admission's wait around a context-aware confined snapshot.
func readPushManifest(ctx context.Context, path string, read func(context.Context, string) ([]byte, error)) ([]byte, error) {
	if ctx == nil {
		return nil, fmt.Errorf("manifest read requires a context")
	}
	ctx, cancel := context.WithTimeout(ctx, pushTargetTimeout)
	defer cancel()
	return awaitAdmissionIO(ctx, pushManifestReadSlot, func() ([]byte, error) { return read(ctx, path) })
}

// awaitAdmissionIO bounds waiting even when a filesystem syscall cannot be interrupted.
// The slot caps outstanding workers and the buffered result lets an abandoned worker exit.
func awaitAdmissionIO[T any](ctx context.Context, slot chan struct{}, work func() (T, error)) (zero T, err error) {
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	select {
	case slot <- struct{}{}:
	case <-ctx.Done():
		return zero, ctx.Err()
	}
	done := make(chan admissionIOResult[T], 1)
	go func() {
		defer func() { <-slot }()
		value, err := work()
		done <- admissionIOResult[T]{value: value, err: err}
	}()
	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case result := <-done:
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		return result.value, result.err
	}
}

// decodePushManifestForge recovers only repository.forge after a structural manifest error.
// The shared YAML decoder still rejects malformed YAML, duplicate forge keys and extra
// documents; Forge.UnmarshalYAML validates the declaration. The original error stays visible.
func decodePushManifestForge(data []byte) (config.Forge, error) {
	manifest, manifestErr := config.DecodeManifest(data)
	if manifestErr == nil {
		return manifest.Repository.Forge, nil
	}
	var section struct {
		Repository struct {
			Forge config.Forge `yaml:"forge"`
		} `yaml:"repository"`
	}
	if err := util.DecodeYAMLDocument(data, &section, util.YAMLDocumentOptions{AllowEmpty: true}); err != nil {
		return "", errors.Join(manifestErr, err)
	}
	return section.Repository.Forge, manifestErr
}
