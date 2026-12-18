package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/cordanaLLM/praetor/internal/clientsetup"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/util"
)

// runClients prepares exact client-specific artifacts from one shared registry.
// Preparation is distinct from native client approval and a successful tool call.
func runClients(args []string) error {
	commands := map[string]func([]string) error{
		"connect": prepareConnections, "bind-memory": bindClientMemory,
		"apply": applyClientConfig, "prepare": prepareClientConfig,
		"capabilities": reportClientCapabilities, "permissions": runClientPermissions,
		"controller-env": runClientControllerEnv,
	}
	if len(args) > 0 {
		if command, ok := commands[args[0]]; ok {
			return command(args[1:])
		}
	}
	return errors.New("usage: praetorctl clients <connect|prepare|apply|bind-memory|capabilities|permissions|controller-env> [options]")
}

func prepareClientConfig(args []string) error {
	flags := flag.NewFlagSet("clients prepare", flag.ContinueOnError)
	registryPath := flags.String("registry", "", "Canonical shared stdio server registry")
	client := flags.String("client", "", "Client adapter identifier")
	project := flags.String("project", "", "Absolute project path for claude-local scope")
	existing := flags.String("existing", "", "Existing client config to preserve and merge")
	output := flags.String("out", "", "New private artifact directory; parent must exist")
	if _, err := parseInterspersed(flags, args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *registryPath == "" || *client == "" || *output == "" {
		return errors.New("registry, client and output directory are required without positional arguments")
	}
	if err := validateClientProject(*client, *project); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	plan, err := prepareClientForProject(ctx, *registryPath, *client, *existing, *project)
	if err != nil {
		return err
	}
	return writeClientPlan(ctx, *output, plan)
}

// applyClientConfig takes an explicit destination for project, global, container,
// or mounted GitOps configuration. Native-only adapters retain their own workflow.
func applyClientConfig(args []string) error {
	flags := flag.NewFlagSet("clients apply", flag.ContinueOnError)
	registry := flags.String("registry", "", "Canonical shared stdio server registry")
	client := flags.String("client", "", "Client adapter identifier")
	project := flags.String("project", "", "Absolute project path for claude-local scope")
	target := flags.String("target", "", "Exact client configuration destination")
	output := flags.String("out", "", "New private backup and plan directory")
	if _, err := parseInterspersed(flags, args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *registry == "" || *client == "" || *target == "" || *output == "" {
		return errors.New("registry, client, target and new output directory are required")
	}
	if err := validateClientProject(*client, *project); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	before, exists, err := contextopt.ObserveSnapshot(ctx, *target)
	if err != nil {
		return err
	}
	plan, err := buildClientPlanForProject(ctx, *registry, *client, before, *project)
	if err != nil {
		return err
	}
	return publishClientPlan(ctx, plan, *target, *output, before, exists)
}

func publishClientPlan(ctx context.Context, plan *clientsetup.Plan, target, output string, before []byte, exists bool) error {
	return publishClientPlanTo(ctx, os.Stdout, plan, target, output, before, exists)
}

// publishClientPlanTo is publishClientPlan with its one-line result written to w, so a caller
// that reports through its own structure keeps standard output to itself.
func publishClientPlanTo(ctx context.Context, w io.Writer, plan *clientsetup.Plan, target, output string, before []byte, exists bool) error {
	if err := validateClientPublication(ctx, plan, target, output, before); err != nil {
		return err
	}
	if err := retainClientPlan(ctx, plan, output, before, exists); err != nil {
		return err
	}
	if !plan.Changed {
		return confirmUnchangedClientPlanTo(ctx, w, plan, target, output, before, exists)
	}
	if err := contextopt.EnsureDirectory(ctx, filepath.Dir(target), 0o700); err != nil {
		return err
	}
	options := contextopt.ReplaceOptions{Expected: before, Exists: exists, Mode: 0o600}
	if err := contextopt.ReplaceSnapshot(ctx, target, plan.Content, options); err != nil {
		return err
	}
	actual, err := contextopt.ReadSnapshot(ctx, target)
	if err != nil {
		return fmt.Errorf("read back client configuration: %w", err)
	}
	if !bytes.Equal(actual, plan.Content) {
		return errors.New("client configuration changed after publication; inspect retained plan and current file")
	}
	_, err = fmt.Fprintf(w, "Configured %s at %s; backup and plan: %s. Native trust and tool execution remain unverified.\n", plan.Client, target, output)
	return err
}

// confirmUnchangedClientPlan leaves the target untouched when the plan changes
// nothing, but still proves the file matches the snapshot the plan was built from.
func confirmUnchangedClientPlan(ctx context.Context, plan *clientsetup.Plan, target, output string, before []byte, exists bool) error {
	return confirmUnchangedClientPlanTo(ctx, os.Stdout, plan, target, output, before, exists)
}

// confirmUnchangedClientPlanTo is confirmUnchangedClientPlan with its result written to w.
func confirmUnchangedClientPlanTo(ctx context.Context, w io.Writer, plan *clientsetup.Plan, target, output string, before []byte, exists bool) error {
	actual, actualExists, err := contextopt.ObserveSnapshot(ctx, target)
	if err != nil {
		return err
	}
	if actualExists != exists || !bytes.Equal(actual, before) {
		return errors.New("client configuration changed after planning; inspect retained plan and current file")
	}
	_, err = fmt.Fprintf(w, "Configuration for %s at %s already matches the plan; backup and plan: %s. Native trust and tool execution remain unverified.\n", plan.Client, target, output)
	return err
}

func validateClientPublication(ctx context.Context, plan *clientsetup.Plan, target, output string, before []byte) error {
	if err := validateClientPlanSnapshot(plan, before); err != nil {
		return err
	}
	targetPath, _, err := separatedClientPublicationPaths(ctx, target, output)
	if err != nil {
		return err
	}
	return validateClientPlanTarget(plan.Target, targetPath)
}

func validateClientPlanSnapshot(plan *clientsetup.Plan, before []byte) error {
	if plan == nil {
		return errors.New("client plan is required")
	}
	if plan.Mode == "native" || len(plan.Content) == 0 && plan.Changed {
		return errors.New("this adapter requires its native client configuration workflow; use clients prepare")
	}
	if plan.SourceSHA256 != fmt.Sprintf("%x", sha256.Sum256(before)) {
		return errors.New("client plan source differs from expected backup snapshot")
	}
	return nil
}

func absoluteClientPublicationPaths(target, output string) (string, string, error) {
	targetPath, err := filepath.Abs(target)
	if err != nil {
		return "", "", err
	}
	outputPath, err := filepath.Abs(output)
	if err != nil {
		return "", "", err
	}
	return targetPath, outputPath, nil
}

func separatedClientPublicationPaths(ctx context.Context, target, output string) (string, string, error) {
	return separatedClientPublicationPathsWithResolver(ctx, target, output, util.ResolveExistingPath)
}

type clientPathResolver func(context.Context, string) (string, error)

func separatedClientPublicationPathsWithResolver(ctx context.Context, target, output string, resolve clientPathResolver) (string, string, error) {
	if resolve == nil {
		return "", "", errors.New("client path resolver is required")
	}
	targetPath, outputPath, err := absoluteClientPublicationPaths(target, output)
	if err != nil {
		return "", "", err
	}
	resolvedTarget, err := resolve(ctx, targetPath)
	if err != nil {
		return "", "", fmt.Errorf("resolve client target path: %w", err)
	}
	resolvedOutput, err := resolve(ctx, outputPath)
	if err != nil {
		return "", "", fmt.Errorf("resolve client artifact path: %w", err)
	}
	overlap, err := clientPathsOverlap(ctx, resolvedTarget, resolvedOutput)
	if err != nil {
		return "", "", fmt.Errorf("compare client target and artifact paths: %w", err)
	}
	if overlap {
		return "", "", errors.New("client target and artifact directory must not contain each other")
	}
	return targetPath, outputPath, nil
}

// clientPathsOverlap is the one overlap judgement of a client target and its artifact
// directory, both resolved through symlinks: by spelling first (contextopt.Overlaps, which
// folds case where filepath.Rel does), then by what exists on disk (util.OverlapsOnDisk), which
// sees one place spelled through a bind mount, through another Windows volume name (a drive made
// by subst, a mapped network drive), or an absent settings file named in another letter case,
// that a spelling compare cannot.
func clientPathsOverlap(ctx context.Context, target, output string) (bool, error) {
	if contextopt.Overlaps(target, output) {
		return true, nil
	}
	return util.OverlapsOnDisk(ctx, target, output, util.SameFile)
}

func validateClientPlanTarget(target, actual string) error {
	if target == "" {
		return nil
	}
	plannedTarget, err := filepath.Abs(target)
	if err != nil {
		return err
	}
	if plannedTarget != actual {
		return errors.New("client plan target differs from publication target")
	}
	return nil
}

func retainClientPlan(ctx context.Context, plan *clientsetup.Plan, output string, before []byte, exists bool) error {
	files, err := clientPlanArtifacts(plan)
	if err != nil {
		return err
	}
	if exists {
		files["config.before"] = before
	}
	return contextopt.WriteArtifacts(ctx, output, files)
}

func prepareClient(ctx context.Context, registryPath, client, existing string) (*clientsetup.Plan, error) {
	return prepareClientForProject(ctx, registryPath, client, existing, "")
}

func prepareClientForProject(ctx context.Context, registryPath, client, existing, project string) (*clientsetup.Plan, error) {
	var before []byte
	var err error
	if existing != "" {
		before, err = contextopt.ReadSnapshot(ctx, existing)
		if err != nil {
			return nil, fmt.Errorf("read existing client config: %w", err)
		}
	}
	return buildClientPlanForProject(ctx, registryPath, client, before, project)
}

func buildClientPlanForProject(ctx context.Context, registryPath, client string, before []byte, project string) (*clientsetup.Plan, error) {
	raw, err := contextopt.ReadSnapshot(ctx, registryPath)
	if err != nil {
		return nil, fmt.Errorf("read client registry: %w", err)
	}
	registry, err := clientsetup.DecodeRegistry(ctx, raw)
	if err != nil {
		return nil, err
	}
	if client == string(clientsetup.ClaudeLocal) {
		return clientsetup.BuildClaudeLocalPlan(ctx, registry, project, before)
	}
	return clientsetup.BuildPlan(ctx, registry, clientsetup.Client(client), before)
}

func validateClientProject(client, project string) error {
	if client == string(clientsetup.ClaudeLocal) {
		if project == "" || !filepath.IsAbs(project) || filepath.Clean(project) != project {
			return errors.New("claude-local requires a clean absolute --project path")
		}
		return nil
	}
	if project != "" {
		return errors.New("--project is only valid for claude-local")
	}
	return nil
}

// clientPlanArtifacts is the one artifact set shared by prepared and retained plans:
// secret-free metadata plus the candidate bytes when the plan carries any. An empty
// candidate is omitted rather than written as a zero-byte configuration.
func clientPlanArtifacts(plan *clientsetup.Plan) (map[string][]byte, error) {
	metadata, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{"plan.json": append(metadata, '\n')}
	if len(plan.Content) != 0 {
		files[plan.ExportName] = plan.Content
	}
	return files, nil
}

func writeClientPlan(ctx context.Context, output string, plan *clientsetup.Plan) error {
	return writeClientPlanTo(ctx, os.Stdout, output, plan)
}

// writeClientPlanTo is writeClientPlan with its one-line result written to w.
func writeClientPlanTo(ctx context.Context, w io.Writer, output string, plan *clientsetup.Plan) error {
	files, err := clientPlanArtifacts(plan)
	if err != nil {
		return err
	}
	if err := contextopt.WriteArtifacts(ctx, output, files); err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "Prepared %s client artifacts in %s; native configuration, trust and tool execution are not yet verified.\n", plan.Client, output)
	return err
}
