package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/cordanaLLM/praetor/internal/buildid"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/util"
)

// version is written at release time with -X main.version. It must stay a var: the Go linker
// cannot write a const, so every -X injection was silently discarded and every build ever
// produced -- releases included -- reported the same literal (#119). A build that carries no
// injected version says what it can prove instead of naming one it cannot. standards-mcp and
// standards-lsp declare the same variable and resolve it through the same buildid.Running, so
// all three binaries of one build report one identity (#666).
var version = ""

// runningBuild is the identity of this binary, which the version command prints, init pins
// in .standards.lock and dogfood suite, schedule and discovery reports record in
// engine_build (#689).
func runningBuild() buildid.Identity {
	return buildid.Running(version)
}

// buildVersion reports the version this binary can actually prove it is.
//
// A release carries an injected version. Any other build carries what Go records in its build
// information: the VCS stamp of a checkout build, which identifies the tree exactly, or the tag
// or pseudo-version a `go install module@version` build records (buildid.Identify, #642).
// When none is present the answer is "unknown", never a plausible-looking constant:
// .standards.lock records this identity as pinned_version, and a lock naming a version
// nothing measured cannot say which praetor governed a repository, which is the whole point of
// writing it down.
func buildVersion() string {
	return runningBuild().String()
}

// lockVersion is the string init records as .standards.lock pinned_version.
//
// The lock is how a repository says which praetor governed it, and the field is validated as
// SemVer. A release, and a `go install` of a tag, writes its own version. Any other build
// writes v0.0.0 with the revision as build metadata -- still valid SemVer, and it names the
// exact tree, which "v1.0.0" never did. A build that can identify nothing returns ok=false so
// the caller can say so rather than writing a version it cannot stand behind.
func lockVersion() (string, bool) {
	return lockPin(runningBuild())
}

// formatDevLockVersion renders an unreleased build's pinned_version.
//
// The revision goes in SemVer build metadata through config.UnreleasedLockVersion, the one
// renderer adoption's catalog versions use too. Getting the shape wrong produces a lock the
// validator rejects, so it is pinned by a test rather than left to inspection.
func formatDevLockVersion(revision string, modified bool) string {
	if modified {
		return config.UnreleasedLockVersion(revision, "dirty")
	}
	return config.UnreleasedLockVersion(revision)
}

// unidentifiedLockVersion is written only when the build can prove nothing about itself. It is
// deliberately the zero version rather than a plausible release number.
const unidentifiedLockVersion = config.UnidentifiedLockVersion

func printUsage() {
	fmt.Println("praetorctl (formerly standardsctl) - Autonomous Fleet Governance & Workstation Sentinel (" + buildVersion() + ")")
	fmt.Println("\nUsage:")
	fmt.Println("  praetorctl <command> [arguments]  (alias: standardsctl)")
	fmt.Println("\nAvailable Commands:")
	printCoreCommands()
	printFleetCommands()
	fmt.Println("\nRun 'standardsctl <command> -h' for more information on a command.")
}

// printCoreCommands lists the repository-scoped commands. The listing is split across two
// functions to stay inside the HISS-04 statement bound rather than suppressing it.
func printCoreCommands() {
	fmt.Println("  pr                 Wait for own pull request reviews or terminal checks")
	fmt.Println("  init               Scaffold configuration, baseline, and agent context for new repo")
	fmt.Println("  compile-context    Transpile canonical AGENTS.md to vendor-native formats (< 300 LOC)")
	fmt.Println("  compile-framework-assets  Write a framework kit's llms.txt, agent rule and starter templates")
	fmt.Println("  context-optimize  Analyze explicit context files and optionally write a private review pack")
	fmt.Println("  caveman            Lint agent-facing text (check) or estimate its token cost (estimate)")
	fmt.Println("  clients            Prepare or apply client configurations from one shared tool registry")
	fmt.Print("  notebook           Prepare source-grounded planning templates or validate generated drafts\n" +
		"  planning           Compile a structural planning draft and optionally write private artifacts\n")
	fmt.Println("  prompt-optimize    Select prompts from comparable held-out model/provider evaluations")
	fmt.Println("  audit              Audit repository against declared HISS invariants and lockfile")
	fmt.Println("  bugs audit         Report bug ledger rows whose recorded location no longer resolves")
	fmt.Println("  baseline           Inspect or record technical debt infractions")
	fmt.Println("  devcontainer       Synthesize, verify, bump the reviewed images of, or check the bundle freshness of .devcontainer/devcontainer.json")
	fmt.Println("  flavor             Inspect, audit, and scaffold engineering flavors (11 archetypes)")
	fmt.Println("  flavors            Plan or sync moving version flavor tags (bleeding, latest, lts)")
	fmt.Print("  docs               Harvest, compress, and audit package documentation sheets\n" +
		"  docstrings         Check diff-scoped docstring coverage against .coderabbit.yaml\n")
	fmt.Println("  state              Manage .workingdir/ session state, bugs ledger, and questions")
	fmt.Println("  exceptions         List declared exceptions or migrate legacy category metadata")
	fmt.Println("  linters            Manage generated .golangci.yml exclusion rules (strip-config, generate)")
	fmt.Println("  dedupe             Scan for AST clones, utility sprawl, and cadence enforcement")
	fmt.Println("  efficiency         Measure and report efficiency ledger across landed pull requests (alias: efficiency-ledger)")
	fmt.Println("  hiss               Inspect and verify declared HISS enforcement evidence")
	fmt.Println("  rules              Audit declared rule enforcement classes and evidence pointers")
	fmt.Println("  hook               Serve one agent-hook event: praetorctl hook <client> <event>")
	fmt.Println("  models             Sync or list active model tiers and benchmark limits")
	fmt.Println("  plan               Dry-run comparison of repository settings against policy")
	fmt.Println("  radar              Validate a research and upstream source registry or collect its digest")
	fmt.Println("  sync               Reconcile repository settings, labels, and branch rulesets")
	fmt.Println("  operational        Plan or prepare an operational fork from reviewed local commits")
	fmt.Println("  adr verify         Replay the machine-checkable clauses of decision records")
	fmt.Println("  decisions          Export ADR decisions or run the pinned AsDecided MCP server")
	fmt.Println("  security govuln    Run govulncheck at symbol level and judge its findings against the OpenVEX document")
	fmt.Println("  go                 Run module vet or local tests with loopback namespace isolation")
	fmt.Println("  mutant             Run exact-string mutation cases in a read-only Linux sandbox")
	fmt.Println("  seo audit          Audit a built docs site: page-head JSON-LD, sitemaps, robots.txt")
	fmt.Println("  sentinel           Inspect workstation RAM/disk health and model headroom")
	fmt.Println("  skills             Fetch, verify, and manage pinned upstream skills (pin-sync, pin-verify)")
	fmt.Println("  merge-check        Refuse merge commits dropping first-parent work")
	fmt.Println("  ui                 Export UI gate environment variables from .standards.yaml (env)")
	fmt.Println("  worktree           Manage isolated ephemeral git worktrees")
}

// printFleetCommands lists the fleet, forge and delivery commands.
func printFleetCommands() {
	fmt.Println("  gc                 Garbage collect stale worktrees, caches, and logs")
	fmt.Println("  editors            Synthesize or verify IDE configurations (VSCode, Cursor, JetBrains, Neovim)")
	fmt.Println("  forge              Synchronize git provider wiki, issues, or validate PRs")
	fmt.Println("  harvest            Audit fleet repositories, workstation worktrees, and agent skills")
	fmt.Println("  adopt              Adopt and bootstrap any repository to 100% template compliance (alias: conform, bootstrap)")
	fmt.Println("  profile            Change an adopted repository's profile or facets, or re-pin its catalog, without adopt --force")
	fmt.Println("  dogfood            Run local dogfood suites, schedules, adoption benchmarks, and bounded repairs")
	fmt.Println("  bump               Proactive prerelease bump train and ephemeral canary testing")
	fmt.Println("  paperclip          Paperclip agent harness synthesis and Rule 0 terminal disposition")
	fmt.Println("  changelog          Manage Keep-a-Changelog fragments and release sections")
	fmt.Println("  release            Execute release verification gates and render changelog")
	fmt.Println("  gate               Execute 6-stage anti-direct-merge gating pipeline")
	fmt.Println("  agent              Manage agent helpers and contained execution (list, run, sandbox)")
	fmt.Println("  serve              Run cloud-native container daemon with HTTP health probes")
	fmt.Println("  sbom               Generate a CycloneDX 1.5 SBOM of a Go module (go.mod only); sbom notices regenerates THIRD-PARTY-NOTICES.md")
	fmt.Println("  provenance         Generate an unsigned SLSA v1.0 provenance statement for an artifact file")
	fmt.Println("  figures            Pack the embedded figure player bundle into figures-player.tar.gz")
	fmt.Println("  needs              Declare and report repository capabilities and demand to the target framework")
	fmt.Println("  issue              Reconcile cross-repo dependencies and unblock ready tasks")
	fmt.Println("  wishes             Read and apply private repository wishes and polls")
	fmt.Println("  milestone          Manage local and remote GitHub milestones and progress")
	fmt.Println("  project            Manage GitHub Projects v2 boards and track epic issues")
	fmt.Println("  build              Request a polyglot build (execution backends currently unavailable)")
	fmt.Println("  ci                 Analyze git diff and filter CI verification gates")
	fmt.Println("  topology           Audit and clean workstation directory topology (DEV-01, DEV-02)")
	fmt.Println("  workstation        Install this engine's binaries from a checkout, report install status, or remove old backups")
	fmt.Println("  devsync            Copy project folders to Google Drive through rclone and back (stopgap)")
	fmt.Println("  version            Print CLI version information")
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	args := os.Args[2:]
	if !ownsTerminationSignals(cmd, args) {
		// Every command praetorctl runs sits in a process group of its own, out of reach of
		// a terminal's Ctrl-C, and no subcommand observes the signal: this forwards the
		// signal to those groups, so git still cleans up, and kills any group still running
		// after a grace before the signal ends praetorctl, instead of leaving them running.
		util.TerminateCommandsOnSignal(os.Exit)
	}

	// The entry point owns the process lifetime, so the root every command derives its
	// deadline from is built here (HISS-02).
	if err := dispatchCommandFrom(context.Background(), cmd, args); err != nil {
		// flag.ErrHelp means a subcommand's own flag.Parse saw -h/--help and already
		// printed its usage; that is a satisfied request, not a failure (BUG-811). Only
		// two of the ~25 flag-parsed commands converted it to nil themselves, so every
		// other one reported "Error: flag: help requested" and exited 1 on --help.
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		os.Exit(commandExitCode(os.Stderr, err))
	}
}

// ownsTerminationSignals reports whether command handles SIGINT and SIGTERM itself:
// serve drains its health server on them (container.WaitForGracefulDrain); gate run and the
// gatekeeper agent tear down the isolated test worktree and branch under their root context,
// which a handler that terminates child commands and locks the command registry would block,
// so they install util.CancelCommandsOnSignal instead (dispatchCommandFrom).
func ownsTerminationSignals(command string, args []string) bool {
	return command == "serve" || command == "decisions" && len(args) > 0 && args[0] == "serve" || needsSignalRootContext(command, args)
}

// needsSignalRootContext reports whether command derives its work from the signal-cancelled
// root context. Every other command keeps the platform's default signal handling, so a
// pure-Go command still ends at once on a Windows Ctrl-C.
func needsSignalRootContext(command string, args []string) bool {
	switch command {
	case "admit":
		return true
	case "decisions":
		return len(args) > 0 && args[0] == "serve"
	case "gate":
		return len(args) > 0 && args[0] == "run"
	case "mutant":
		return len(args) > 0 && args[0] == "run"
	case "agent":
		return agentNeedsSignalRootContext(args)
	default:
		return false
	}
}

// agentNeedsSignalRootContext reports whether the agent subcommands require root context signal cancellation.
func agentNeedsSignalRootContext(args []string) bool {
	return len(args) > 0 && args[0] == "sandbox" || len(args) >= 2 && args[0] == "run" && isGatekeeperAgent(args[1])
}

// isGatekeeperAgent reports whether persona is the gatekeeper agent helper.
func isGatekeeperAgent(persona string) bool {
	return persona == "praetor-gatekeeper" || persona == "praetor_gatekeeper"
}

// commandFunc is the signature every top-level command implements.
type commandFunc func(args []string) error

// commandTable maps every command name (and alias) to its handler. A table keeps
// dispatch at constant complexity regardless of how many commands exist (HISS-04). It is
// split into two literals, merged here, purely to stay inside the HISS-04 LOC bound; the
// split carries no meaning dispatchCommandFrom relies on.
func commandTable() map[string]commandFunc {
	table := make(map[string]commandFunc, len(coreCommandTable())+len(fleetCommandTable()))
	for name, handler := range coreCommandTable() {
		table[name] = handler
	}
	for name, handler := range fleetCommandTable() {
		table[name] = handler
	}
	return table
}

// coreCommandTable holds the repository-scoped commands (see printCoreCommands).
func coreCommandTable() map[string]commandFunc {
	return map[string]commandFunc{
		"pr":                       runPR,
		"init":                     runInit,
		"compile-context":          runCompileContext,
		"compile-framework-assets": runCompileFrameworkAssets,
		"context-optimize":         runContextOptimize,
		"caveman":                  runCaveman,
		"notebook":                 runNotebook,
		"planning":                 runPlanning,
		"prompt-optimize":          runPromptOptimize,
		"audit":                    runAudit,
		"adr":                      runADR,
		"decisions":                runDecisions,
		"bugs":                     runBugs,
		"baseline":                 runBaseline,
		"devcontainer":             runDevContainer,
		"devsync":                  runDevsync,
		"flavor":                   runFlavor,
		"flavors":                  runFlavors,
		"docs":                     runDocs,
		"docstrings":               runDocstrings,
		"state":                    runState,
		"exceptions":               runExceptions,
		"linters":                  runLinters,
		"dedupe":                   runDedupe,
		"hiss":                     runHiss,
		"rules":                    runRules,
		"hook":                     runHook,
		"models":                   runModels,
		"operational":              runOperational,
		"plan":                     runPlan,
		"merge-check":              runMergeCheck,
		"radar":                    runRadar,
		"sync":                     runSync,
		"security":                 runSecurity,
		"go":                       runGo,
		"mutant":                   runMutant,
		"seo":                      runSEO,
		"sentinel":                 runSentinel,
		"skills":                   runSkills,
		"admit":                    runAdmit,
		"admission-check":          runAdmissionCheckCommand,
		"efficiency":               runEfficiency,
		"efficiency-ledger":        runEfficiency,
		"ui":                       runUI,
		"worktree":                 runWorktree,
	}
}

// fleetCommandTable holds the fleet, forge and delivery commands (see printFleetCommands).
func fleetCommandTable() map[string]commandFunc {
	return map[string]commandFunc{
		"gc":          runGC,
		"editors":     runEditors,
		"clients":     runClients,
		"forge":       runForge,
		"harvest":     runHarvest,
		"adopt":       runAdopt,
		"conform":     runAdopt,
		"bootstrap":   runAdopt,
		"profile":     runProfile,
		"dogfood":     runDogfood,
		"bump":        runBump,
		"paperclip":   runPaperclip,
		"changelog":   runChangelog,
		"release":     runRelease,
		"gate":        runGate,
		"agent":       runAgent,
		"serve":       runServe,
		"sbom":        runSBOM,
		"provenance":  runProvenance,
		"figures":     runFigures,
		"needs":       runNeeds,
		"issue":       runIssue,
		"wishes":      runWishes,
		"milestone":   runMilestone,
		"project":     runProject,
		"build":       runBuild,
		"ci":          runCI,
		"topology":    runTopology,
		"workstation": runWorkstation,
		"version":     runVersion,
		"help":        runHelp,
		"-h":          runHelp,
		"--help":      runHelp,
	}
}

// rootCtx is the signal-cancelled root context of a command that cleans up after itself
// (needsSignalRootContext); nil for every other command.
var rootCtx context.Context

// rootContext returns the root context for commands, defaulting to context.Background()
// when no root context has been installed.
func rootContext() context.Context {
	if rootCtx != nil {
		return rootCtx
	}
	return context.Background()
}

// commandContext derives a context bounded by timeout from the root context (HISS-02).
func commandContext(timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(rootContext(), timeout)
}

// dispatchCommandFrom runs cmd under root, the process context main.main owns. A command
// that cleans up after itself (needsSignalRootContext) runs under root cancelled by the
// termination signals instead. Every command reads called workflows through the same login.
func dispatchCommandFrom(root context.Context, cmd string, args []string) error {
	forge.UseWorkflowReader(func(ctx context.Context) (*forge.GitHubDriver, string) { return workflowAccess().Reader(ctx) })
	if rootCtx == nil && needsSignalRootContext(cmd, args) {
		// The same signals util.TerminateCommandsOnSignal handles, ignored ones left ignored,
		// forwarded to the running command groups; the root context is cancelled instead of
		// the process ended, so the command still removes its worktree and branch.
		ctx, stop := util.CancelCommandsOnSignal(root)
		rootCtx = ctx
		defer func() {
			stop()
			rootCtx = nil
		}()
		return interruptedError(ctx, runCommandHandler(cmd, args))
	}
	return runCommandHandler(cmd, args)
}

// runCommandHandler runs the handler commandTable registers for cmd.
func runCommandHandler(cmd string, args []string) error {
	if handler, ok := commandTable()[cmd]; ok {
		return handler(args)
	}
	printUsage()
	return fmt.Errorf("unknown command: %s", cmd)
}

// interruptedError adds the signal that cancelled ctx to the command's error, so the process
// exits with the shell's 128+signal status (commandExitCode) instead of the 1 a gate rejection
// returns. A command that succeeded despite the signal stays a success.
func interruptedError(ctx context.Context, err error) error {
	var interrupted *util.SignalError
	if err == nil || !errors.As(context.Cause(ctx), &interrupted) {
		return err
	}
	return fmt.Errorf("%w (%w)", err, interrupted)
}

func runVersion(_ []string) error {
	fmt.Printf("praetorctl version %s\n", buildVersion())
	return nil
}

func runHelp(_ []string) error {
	printUsage()
	return nil
}

// isHelpToken reports whether tok is one of the help spellings a subcommand's raw first
// argument may carry (BUG-811). A subcommand matches this before any flag.Parse call --
// tok is never a parsed Go flag at that point -- so "-h"/"--help"/"help" can be answered
// with the subcommand's own usage text and an exit-0 return instead of falling through to
// "unknown <subcommand> command: <tok>". editors and notebook both need this same check;
// sharing it keeps their help-token spellings from drifting apart (HISS-19).
func isHelpToken(tok string) bool {
	return tok == "-h" || tok == "--help" || tok == "help"
}
