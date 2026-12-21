package forge

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	slashpath "path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"go.yaml.in/yaml/v3"
)

// SLSA v1.0 Build track levels a workflow file can show (slsa.dev/spec/v1.0/levels).
const (
	// SLSABuildL1: provenance exists, describing how the artefact was built.
	SLSABuildL1 = 1
	// SLSABuildL2: the provenance is signed by the hosted build platform that ran the build.
	SLSABuildL2 = 2
	// SLSABuildL3: the build runs isolated from the workflow that starts it, and the signing
	// material is out of reach of its user-defined steps.
	SLSABuildL3 = 3
)

const (
	// attestBuildProvenanceAction writes SLSA build provenance and nothing else; since v4 it
	// wraps actions/attest.
	attestBuildProvenanceAction = "actions/attest-build-provenance"
	// attestAction writes SLSA build provenance unless sbom-path or a predicate input selects
	// another statement (github.com/actions/attest).
	attestAction = "actions/attest"
	// attestSBOMAction writes an SBOM attestation (github.com/actions/attest-sbom) and runs no
	// user-defined build step.
	attestSBOMAction = "actions/attest-sbom"
	// checkoutAction checks out repository files without executing user build recipes.
	checkoutAction = "actions/checkout"
	// slsaProvenancePredicate prefixes every SLSA provenance predicate type URI.
	slsaProvenancePredicate = "https://slsa.dev/provenance/"
	// downloadArtifactAction brings into a job an artefact another job of the workflow run
	// uploaded. A called reusable workflow runs in its caller's run, so the artefact may be the
	// caller's build unless a needed build job of the reusable workflow uploaded it.
	downloadArtifactAction = "actions/download-artifact"
	// uploadArtifactAction publishes an artefact from a job into the workflow run.
	uploadArtifactAction = "actions/upload-artifact"
	// defaultArtifactName is the name actions/upload-artifact assigns when with.name is omitted.
	defaultArtifactName = "artifact"
	// dockerBuildPushAction builds a container image with Buildx.
	dockerBuildPushAction = "docker/build-push-action"
	// cacheAction and cacheRestoreAction restore files an earlier run saved, which may be the
	// artefacts an attestation then names.
	cacheAction        = "actions/cache"
	cacheRestoreAction = "actions/cache/restore"
	makeBinary         = "make"
	// slsaGeneratorWorkflows is where the SLSA GitHub generator keeps the reusable workflows
	// that build or generate Level 3 provenance (generator_generic_slsa3.yml,
	// builder_go_slsa3.yml, ...); each name ends in slsaGeneratorSuffix.
	slsaGeneratorWorkflows = "slsa-framework/slsa-github-generator/.github/workflows/"
	slsaGeneratorSuffix    = "_slsa3.yml"
	// localWorkflowPrefix starts a job's uses: that calls a reusable workflow of this repository.
	localWorkflowPrefix = "./" + ghworkflow.Dir + "/"
	cosignBinary        = "cosign"
	// workflowCallEvent is the trigger of a reusable workflow; one with no other trigger runs
	// only when a job calls it.
	workflowCallEvent = "workflow_call"
	// maxGoreleaserSigns bounds the entries read from one GoReleaser signing block (HISS-02).
	maxGoreleaserSigns = 64
	// maxUncreditedCalls bounds the uncredited calls one workflow records: one per job, plus
	// one per job of each reusable workflow a job calls (HISS-02).
	maxUncreditedCalls = maxJobsPerFile * maxJobsPerFile
	// Each caller job can invoke a full reusable workflow. Include the attesting workflow's
	// own siblings as well, even when every job uploads at every step.
	maxExternalUploads = (maxJobsPerFile + 1) * maxJobsPerFile * maxStepsPerJob
	// maxWorkflowIDBytes bounds a workflow job or output identifier (HISS-02).
	maxWorkflowIDBytes = 128
	// provenanceTimeout bounds one measurement (HISS-02).
	provenanceTimeout = 30 * time.Second
	// unknownArtifactUpload represents a potential upload from an unread reusable workflow call.
	unknownArtifactUpload = "${{}}"
	// Permission shorthands and signing scopes that must not reach user-defined build steps.
	readAllShorthand            = "read-all"
	idTokenPermissionScope      = "id-token"
	attestationsPermissionScope = "attestations"
	allSigningWrites            = "write-all (id-token: write and attestations: write)"
)

// isolatedAttestActions are the uses: actions an isolated Level 3 attestation job may run:
// checkout, download-artifact, and GitHub's attestation actions. Any other action, and any
// run: step, executes user-chosen steps in the job holding id-token: write.
var isolatedAttestActions = map[string]bool{
	checkoutAction:              true,
	downloadArtifactAction:      true,
	attestBuildProvenanceAction: true,
	attestAction:                true,
	attestSBOMAction:            true,
}

// slsaGeneratorTag is the only ref form under which slsa-verifier accepts the SLSA generator's
// provenance: the reusable workflow must be called by a vX.Y.Z tag, not a branch or a digest.
var slsaGeneratorTag = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

// cosignSigningCommands are the cosign subcommands that sign: an artefact, a blob, or an
// attestation about one. verify and download sign nothing.
var cosignSigningCommands = map[string]bool{"sign": true, "sign-blob": true, "attest": true, "attest-blob": true}

// cosignProvenanceTypes are the cosign --type shorthands for an SLSA provenance predicate.
var cosignProvenanceTypes = map[string]bool{"slsaprovenance": true, "slsaprovenance02": true, "slsaprovenance1": true}

// buildCommands are the run: commands read as a build step: a compiler, an image build, a
// GoReleaser release or build, or a package script named build. Each is the program by its base
// name and then its arguments as written. make running a target counts too (runsMakeTarget).
// Such a step marks a reusable workflow's build job, and drops an attesting job to Level 2 when
// it runs in the job that signs provenance (MeasureProvenance).
var buildCommands = [...][]string{
	{"go", "build"}, {"cargo", "build"}, {"goreleaser", "release"}, {"goreleaser", "build"},
	{"docker", "build"}, {"docker", "buildx", "build"},
	{"npm", "run", "build"}, {"pnpm", "build"}, {"pnpm", "run", "build"}, {"yarn", "build"}, {"yarn", "run", "build"},
}

// pushCommands are the run: commands read as pushing a previously built image or artefact so its
// step output may carry the pushed digest.
var pushCommands = [...][]string{
	{"docker", "push"}, {"docker", "buildx", "push"}, {"docker", "buildx", "imagetools", "create"},
	{"helm", "push"}, {"oras", "push"},
}

// makeValueOptions are the GNU make options whose value is the next field, so that field names
// no target.
var makeValueOptions = map[string]bool{
	"-C": true, "--directory": true, "-f": true, "--file": true, "--makefile": true, "-I": true, "--include-dir": true,
	"-o": true, "--old-file": true, "--assume-old": true, "-W": true, "--what-if": true, "--new-file": true, "--assume-new": true,
}

// makeCountOptions take an optional number as the next field.
var makeCountOptions = map[string]bool{"-j": true, "--jobs": true, "-l": true, "--load-average": true, "--max-load": true}

// makeNoBuildOptions make make print, check or describe instead of running a recipe.
var makeNoBuildOptions = map[string]bool{
	"-n": true, "--just-print": true, "--dry-run": true, "--recon": true, "-q": true, "--question": true,
	"-p": true, "--print-data-base": true, "-v": true, "--version": true, "-h": true, "--help": true,
}

// importCommands are the run: commands that download an artefact another job of the workflow
// run uploaded, as downloadArtifactAction does.
var importCommands = [...][]string{{"gh", "run", "download"}}

// ProvenanceMeasurement is what a repository's workflow files show about the provenance and
// signatures its releases carry. It is read from the files alone: no published attestation,
// signature or forge record is consulted.
type ProvenanceMeasurement struct {
	// Level is the highest SLSA Build level any workflow reaches, 0 when none writes provenance.
	Level int
	// LevelWorkflow is the first workflow, in name order, that reaches Level; "" at Level 0.
	LevelWorkflow string
	// CosignWorkflow is the first workflow with a cosign signing step; "" when none has one.
	CosignWorkflow string
	// Uncredited names each reusable workflow call no level was credited for, with the reason.
	Uncredited []string
}

// MeasureProvenance reads every workflow under .github/workflows and measures the SLSA Build
// level and the cosign signing its jobs show (#330).
//
//   - Level 1: this tool's provenance command writes a statement nothing signs.
//   - Level 2: GitHub's attestation action in provenance mode, a cosign attestation of an SLSA
//     provenance type, or a cosign attestation of the statement this tool's provenance command
//     wrote earlier in the job: provenance signed on the hosted runner that ran the build.
//   - Level 3: a job that calls the SLSA GitHub generator's reusable workflow by a vX.Y.Z tag,
//     or a reusable workflow of this repository whose isolated attestation job signs provenance
//     for artefacts or digests produced by a separate build job of that same reusable workflow.
//     SLSA v1.0 and v1.1 Build L3 (Provenance is Unforgeable; Isolated) require that secret
//     material used for authenticating provenance "MUST NOT be accessible to the environment
//     running the user-defined build steps", and GitHub grants id-token: write per job so every
//     step of an attesting job reaches the signing identity. The attestation job must therefore
//     hold no build step (buildCommands, make with a target, docker/build-push-action, a
//     GoReleaser release or build) and no other user run: step or action beyond checkout,
//     download-artifact and GitHub's attestation actions; the workflow-level permissions block
//     must grant neither id-token: write nor attestations: write and each upstream build job must
//     declare permissions withholding both. The attestation job must grant both writes and any
//     explicit caller permissions must allow them. Attested artefacts must come from a needed
//     build job of the same reusable workflow through download-artifact (with every matching run
//     upload coming from an upstream build job) or a single steps.<id>.outputs.<name> output of a
//     build or push step; same-job build plus attestation, signing permissions on the workflow or
//     build job, and caller-run, sibling-job or cache-restored artefacts stay Level 2 and are
//     named in Uncredited with the reason.
//
// A workflow whose only trigger is workflow_call is measured through the jobs that call it. A
// reusable workflow in another repository cannot be read here and is listed in Uncredited. An
// empty or malformed workflow is an error, because what it would release cannot be read.
func MeasureProvenance(ctx context.Context, repoPath string) (ProvenanceMeasurement, error) {
	if ctx == nil {
		return ProvenanceMeasurement{}, errors.New("provenance measurement requires a context")
	}
	ctx, cancel := context.WithTimeout(ctx, provenanceTimeout)
	defer cancel()
	workflows, err := parseProvenanceWorkflows(ctx, repoPath)
	if err != nil {
		return ProvenanceMeasurement{}, err
	}
	reader := provenanceReader{ctx: ctx, repoPath: repoPath, called: make(map[string]reusableProvenance, len(workflows))}
	if err := reader.measureReusableWorkflows(workflows); err != nil {
		return ProvenanceMeasurement{}, err
	}
	var measured ProvenanceMeasurement
	for i := 0; i < len(workflows) && i < maxWorkflowFiles; i++ {
		if slices.Equal(triggerNames(&workflows[i].spec.On), []string{workflowCallEvent}) {
			continue
		}
		evidence, err := reader.measureCallerWorkflow(&workflows[i].spec)
		if err != nil {
			return ProvenanceMeasurement{}, fmt.Errorf("workflow %s: %w", workflows[i].name, err)
		}
		measured.record(workflows[i].name, evidence)
	}
	return measured, nil
}

// namedWorkflow is one parsed workflow document and its file name under .github/workflows.
type namedWorkflow struct {
	name string
	spec workflowSpec
}

// parseProvenanceWorkflows parses every workflow document and refuses one that declares no
// jobs: GitHub rejects such a file, and an empty release workflow measures nothing honestly.
func parseProvenanceWorkflows(ctx context.Context, repoPath string) ([]namedWorkflow, error) {
	files, err := readWorkflowFiles(ctx, repoPath)
	if err != nil {
		return nil, err
	}
	workflows := make([]namedWorkflow, 0, len(files))
	for i := 0; i < len(files) && i < maxWorkflowFiles; i++ {
		spec, err := ghworkflow.Parse(files[i].Data)
		if err != nil {
			return nil, fmt.Errorf("workflow %s: %w", files[i].Name, err)
		}
		if len(spec.Jobs) == 0 {
			return nil, fmt.Errorf("workflow %s declares no jobs, so what it releases cannot be measured", files[i].Name)
		}
		workflows = append(workflows, namedWorkflow{name: files[i].Name, spec: spec})
	}
	return workflows, nil
}

// record folds one workflow's evidence into the measurement.
func (m *ProvenanceMeasurement) record(name string, evidence workflowEvidence) {
	if evidence.level > m.Level {
		m.Level, m.LevelWorkflow = evidence.level, name
	}
	if evidence.cosign && m.CosignWorkflow == "" {
		m.CosignWorkflow = name
	}
	for i := 0; i < len(evidence.uncredited) && i < maxUncreditedCalls; i++ {
		m.Uncredited = append(m.Uncredited, name+": "+evidence.uncredited[i])
	}
}

// workflowEvidence is what one job, or every job of one workflow, shows.
type workflowEvidence struct {
	level int
	// githubAttested is true when GitHub's attestation action wrote provenance.
	githubAttested bool
	cosign         bool
	uncredited     []string
}

// join folds other into e.
func (e *workflowEvidence) join(other workflowEvidence) {
	e.level = max(e.level, other.level)
	e.githubAttested = e.githubAttested || other.githubAttested
	e.cosign = e.cosign || other.cosign
	e.uncredited = append(e.uncredited, other.uncredited...)
}

// reusableProvenance holds the pre-read jobs of one reusable workflow of this repository, so
// each calling job judges its artefact isolation without re-reading the workflow's steps.
type reusableProvenance struct {
	uses string
	spec workflowSpec
	jobs map[string]jobProvenance
}

// provenanceReader measures the jobs of the workflows one repository holds. called holds the
// parsed job provenance of each of its reusable workflows (workflow_call), by file name.
type provenanceReader struct {
	ctx      context.Context
	repoPath string
	called   map[string]reusableProvenance
}

// measureReusableWorkflows parses the steps of every reusable workflow (on: workflow_call)
// before any caller is read, so a calling job evaluates pre-parsed data without re-entering the
// workflow reader (HISS-01).
func (r provenanceReader) measureReusableWorkflows(workflows []namedWorkflow) error {
	for i := 0; i < len(workflows) && i < maxWorkflowFiles; i++ {
		if _, reusable := eventTrigger(&workflows[i].spec.On, workflowCallEvent); !reusable {
			continue
		}
		jobs, err := r.parseJobs(&workflows[i].spec)
		if err != nil {
			return fmt.Errorf("workflow %s: %w", workflows[i].name, err)
		}
		r.called[workflows[i].name] = reusableProvenance{
			uses: localWorkflowPrefix + workflows[i].name,
			spec: workflows[i].spec,
			jobs: jobs,
		}
	}
	return nil
}

// parseJobs reads the steps of every runnable step-based job in spec, keyed by job ID.
func (r provenanceReader) parseJobs(spec *workflowSpec) (map[string]jobProvenance, error) {
	ids := ghworkflow.SortedJobIDs(spec.Jobs)
	jobs := make(map[string]jobProvenance, len(ids))
	for i := 0; i < len(ids) && i < maxJobsPerFile; i++ {
		job := spec.Jobs[ids[i]]
		if ghworkflow.NeverRuns(job.If) || strings.TrimSpace(job.Uses) != "" {
			continue
		}
		parsed, err := r.steps(job.Steps)
		if err != nil {
			return nil, fmt.Errorf("job %s: %w", ids[i], err)
		}
		jobs[ids[i]] = parsed
	}
	return jobs, nil
}

// measureCallerWorkflow joins what every runnable job of a non-workflow_call-only workflow shows,
// passing each local reusable-workflow call the artefact names earlier or parallel caller jobs upload.
func (r provenanceReader) measureCallerWorkflow(spec *workflowSpec) (workflowEvidence, error) {
	jobs, err := r.parseJobs(spec)
	if err != nil {
		return workflowEvidence{}, err
	}
	ids := ghworkflow.SortedJobIDs(spec.Jobs)
	var evidence workflowEvidence
	for i := 0; i < len(ids) && i < maxJobsPerFile; i++ {
		job := spec.Jobs[ids[i]]
		if ghworkflow.NeverRuns(job.If) {
			continue
		}
		found, err := r.callerJob(spec, jobs, ids[i], &job)
		if err != nil {
			return workflowEvidence{}, fmt.Errorf("job %s: %w", ids[i], err)
		}
		evidence.join(found)
	}
	return evidence, nil
}

// callerJob measures one job of a workflow a trigger starts: its own steps, or the reusable
// workflow it calls.
func (r provenanceReader) callerJob(spec *workflowSpec, jobs map[string]jobProvenance, jobID string, job *workflowJob) (workflowEvidence, error) {
	uses := strings.TrimSpace(job.Uses)
	if uses == "" {
		prov := jobs[jobID]
		return prov.evidence(), nil
	}
	name, local := strings.CutPrefix(uses, localWorkflowPrefix)
	if !local {
		return remoteReusableWorkflow(uses), nil
	}
	called, ok := r.called[name]
	if !ok {
		return workflowEvidence{}, fmt.Errorf("calls %s, which is no reusable workflow (on: workflow_call) in %s", uses, ghworkflow.Dir)
	}
	caller := provenanceCaller{uploads: r.callerArtifactsBefore(spec, jobs, jobID)}
	if missing, declared := missingSigningWrites(&job.Permissions, &spec.Permissions); declared && missing != "" {
		caller.permissionGap = "caller permissions do not grant " + missing
	}
	return evaluateReusableWorkflow(called, caller), nil
}

// callerArtifactsBefore lists the artefact names uploaded by runnable caller jobs that do not
// depend on callID, which therefore exist in or race with the shared workflow run during callID,
// including caller jobs that invoke reusable workflows.
func (r provenanceReader) callerArtifactsBefore(spec *workflowSpec, jobs map[string]jobProvenance, callID string) []string {
	ids := ghworkflow.SortedJobIDs(spec.Jobs)
	var uploaded []string
	for i := 0; i < len(ids) && i < maxJobsPerFile; i++ {
		id := ids[i]
		job := spec.Jobs[id]
		if id == callID || ghworkflow.NeverRuns(job.If) || slices.Contains(upstreamJobIDs(spec, id), callID) {
			continue
		}
		uploaded = append(uploaded, r.jobUploadedNames(jobs, id, job)...)
	}
	return uploaded
}

// jobUploadedNames returns the artefact names a runnable job uploads directly or through a called
// reusable workflow, or unknownArtifactUpload when it calls an unread reusable workflow.
func (r provenanceReader) jobUploadedNames(jobs map[string]jobProvenance, id string, job workflowJob) []string {
	uses := strings.TrimSpace(job.Uses)
	if uses == "" {
		return uploadNames(jobs[id].uploads)
	}
	name, local := strings.CutPrefix(uses, localWorkflowPrefix)
	called, ok := r.called[name]
	if !local || !ok {
		return []string{unknownArtifactUpload}
	}
	return reusableUploadedNames(called)
}

// reusableUploadedNames returns every artefact name runnable jobs of called can upload.
func reusableUploadedNames(called reusableProvenance) []string {
	return collectReusableUploads(called, nil)
}

// siblingUploadedNames excludes upstream step jobs judged by matchingUploads. Upstream
// reusable calls have no parsed steps, so keep their unknown uploads in the collision set.
func siblingUploadedNames(called reusableProvenance, attestID string, upstreamNeeds []string) []string {
	return collectReusableUploads(called, func(id string) bool {
		_, parsed := called.jobs[id]
		return id == attestID || (parsed && slices.Contains(upstreamNeeds, id)) || slices.Contains(upstreamJobIDs(&called.spec, id), attestID)
	})
}

// collectReusableUploads returns artefact names uploaded by runnable jobs of called not matched by skip.
func collectReusableUploads(called reusableProvenance, skip func(string) bool) []string {
	ids := ghworkflow.SortedJobIDs(called.spec.Jobs)
	var uploaded []string
	for i := 0; i < len(ids) && i < maxJobsPerFile; i++ {
		id := ids[i]
		job := called.spec.Jobs[id]
		if ghworkflow.NeverRuns(job.If) || (skip != nil && skip(id)) {
			continue
		}
		if strings.TrimSpace(job.Uses) != "" {
			uploaded = append(uploaded, unknownArtifactUpload)
			continue
		}
		uploaded = append(uploaded, uploadNames(called.jobs[id].uploads)...)
	}
	return uploaded
}

// uploadNames extracts the uploaded artefact names from uploads, bounded by maxStepsPerJob.
func uploadNames(uploads []artifactUpload) []string {
	names := make([]string, 0, len(uploads))
	for i := 0; i < len(uploads) && i < maxStepsPerJob; i++ {
		names = append(names, uploads[i].name)
	}
	return names
}

// provenanceCaller keeps run-wide uploads and the permission ceiling specific to one call.
type provenanceCaller struct {
	uploads       []string
	permissionGap string
}

// evaluateReusableWorkflow folds the evidence of every runnable job under this caller.
func evaluateReusableWorkflow(called reusableProvenance, caller provenanceCaller) workflowEvidence {
	ids := ghworkflow.SortedJobIDs(called.spec.Jobs)
	var evidence workflowEvidence
	for i := 0; i < len(ids) && i < maxJobsPerFile; i++ {
		job := called.spec.Jobs[ids[i]]
		if ghworkflow.NeverRuns(job.If) {
			continue
		}
		evidence.join(calledJobEvidence(called, ids[i], &job, caller))
	}
	return evidence
}

// calledJobEvidence measures one job of called: a nested reusable-workflow call, or a step job
// whose GitHub provenance attestation reaches Level 3 only when isolated from build and user
// steps and fed by a needed build job of called.
func calledJobEvidence(called reusableProvenance, jobID string, job *workflowJob, caller provenanceCaller) workflowEvidence {
	uses := strings.TrimSpace(job.Uses)
	if strings.HasPrefix(uses, localWorkflowPrefix) {
		return workflowEvidence{uncredited: []string{uses + ": a reusable workflow called from a reusable workflow is not followed"}}
	}
	if uses != "" {
		return remoteReusableWorkflow(uses)
	}
	steps := called.jobs[jobID]
	evidence := steps.evidence()
	if !steps.githubAttested {
		return evidence
	}
	if gap := attestationIsolationGap(called, jobID, job, &steps, caller); gap != "" {
		evidence.uncredited = append(evidence.uncredited, called.uses+": its attestation is Level 2, because "+gap+level3ReusableRemedy)
		return evidence
	}
	evidence.level = SLSABuildL3
	return evidence
}

// remoteReusableWorkflow credits a call to a reusable workflow in another repository: Level 3
// for the SLSA generator called by a vX.Y.Z tag, nothing for any other, which cannot be read.
func remoteReusableWorkflow(uses string) workflowEvidence {
	path, ref, _ := strings.Cut(uses, "@")
	name, generator := strings.CutPrefix(strings.ToLower(path), slsaGeneratorWorkflows)
	switch {
	case !generator || !strings.HasSuffix(name, slsaGeneratorSuffix) || strings.Contains(name, "/"):
		return workflowEvidence{uncredited: []string{uses + ": a reusable workflow in another repository is not read"}}
	case !slsaGeneratorTag.MatchString(ref):
		return workflowEvidence{uncredited: []string{uses + ": the SLSA generator's provenance verifies only when it is called by a vX.Y.Z tag"}}
	}
	return workflowEvidence{level: SLSABuildL3}
}

// steps reads the steps of one job, leaving out a step whose if: is the literal false.
func (r provenanceReader) steps(steps []workflowStep) (jobProvenance, error) {
	if len(steps) > maxStepsPerJob {
		return jobProvenance{}, fmt.Errorf("job exceeds %d steps", maxStepsPerJob)
	}
	var job jobProvenance
	for i := 0; i < len(steps) && i < maxStepsPerJob; i++ {
		if ghworkflow.NeverRuns(steps[i].If) {
			continue
		}
		if err := job.read(r.ctx, r.repoPath, &steps[i]); err != nil {
			return jobProvenance{}, fmt.Errorf("step %d: %w", i+1, err)
		}
	}
	return job, nil
}

// Reasons an attestation in a reusable workflow of this repository drops from Level 3 to Level 2.
const (
	sameJobBuildAttestation = "build steps run in the attesting job, where id-token: write is granted per job so " +
		"the provenance signing identity is reachable from user-defined build steps (SLSA v1.0/v1.1 Build L3, " +
		"Provenance is Unforgeable: secret material used for authenticating provenance MUST NOT be accessible to " +
		"the environment running the user-defined build steps)"
	extraStepAttestation = "a user run: step or action beyond checkout, download-artifact and attestation runs in " +
		"the attesting job, where id-token: write is granted per job so the provenance signing identity is " +
		"reachable from user-defined steps (SLSA v1.0/v1.1 Build L3, Provenance is Unforgeable)"
	unbuiltAttestation = "no build job of the reusable workflow (go build, cargo build, docker build, GoReleaser, " +
		"make with a target, or an npm, pnpm or yarn build) supplies the attested artefacts through needs and " +
		"download-artifact or digest outputs"
	importedAttestation = "an artefact or digest from outside a build job of the reusable workflow, such as an " +
		"artefact from the caller's workflow run or files restored from a cache over the attested subjects, " +
		"reaches the attestation"
	level3ReusableRemedy = "; Level 3 needs a separate attestation job in the reusable workflow with no build or " +
		"user run: steps, attesting artefacts from a build job of that reusable workflow"
)

// artifactUpload snapshots a build job's state at one actions/upload-artifact step.
type artifactUpload struct {
	name            string
	built, imported bool
}

// artifactDownload records one actions/download-artifact step in a job.
type artifactDownload struct {
	name, pattern, path string
	unresolvedSource    bool
}

// attestationCall records one GitHub provenance attestation step and the downloads before it.
type attestationCall struct {
	subjects  []string
	digests   []string
	downloads []artifactDownload
}

// A build output can identify an uploaded artefact or carry a digest. Neither proves the other.
type buildOutput struct {
	name   string
	digest bool
}

type buildOutputs map[string]buildOutput

// jobProvenance accumulates what the steps of one job do, in file order.
type jobProvenance struct {
	githubAttested bool
	// built: a build step ran; imported: an artefact another job uploaded was downloaded.
	built, imported bool
	// hasExtraStep: a run: step or an action outside isolatedAttestActions ran in this job.
	hasExtraStep bool
	// cached holds the paths an actions/cache restore brought in, which import the attested
	// files when they overlap (cacheImports).
	cached       []string
	uploads      []artifactUpload
	downloads    []artifactDownload
	attestations []attestationCall
	stepOutputs  map[string]buildOutputs
	// signedProvenance: a cosign attestation of an SLSA provenance type, or of a statement this
	// tool's provenance command wrote earlier in the job.
	signedProvenance bool
	// generated: this tool's provenance command ran; outputs are the files it wrote.
	generated bool
	outputs   []string
	cosign    bool
}

// recordStepOutputs keeps only outputs of a uniquely identified step, including when a
// duplicate step writes no outputs.
func (j *jobProvenance) recordStepOutputs(rawID string, outputs buildOutputs) {
	id := strings.TrimSpace(rawID)
	if id == "" {
		return
	}
	if j.stepOutputs == nil {
		j.stepOutputs = make(map[string]buildOutputs)
	}
	if _, exists := j.stepOutputs[id]; exists {
		outputs = nil
	}
	j.stepOutputs[id] = outputs
}

// scriptBuildOutputs accepts a build followed only by simple output writes. Unknown
// commands could change the file or overwrite an earlier key.
func scriptBuildOutputs(fields []string, built, pushed bool) buildOutputs {
	first := commandSegment(fields)
	if pushed && standalonePush(fields) {
		return buildOutputs{"digest": {digest: true}}
	}
	if !built || !runsBuild(first) {
		return nil
	}
	outputs := make(buildOutputs)
	for i := len(first); i < len(fields) && i < maxRunScriptFields; {
		if fields[i] != ";" {
			return nil
		}
		cmd := commandSegment(fields[i+1:])
		if len(cmd) > 0 && !outputs.recordWrite(first, cmd) {
			return nil
		}
		i += 1 + len(cmd)
	}
	return outputs
}

var (
	artifactOutputName = regexp.MustCompile(`^(?:[a-zA-Z0-9_.-]|\$\{\{ *github\.run_id *}})+$`)
	literalBuildPath   = regexp.MustCompile(`^[a-zA-Z0-9_./][a-zA-Z0-9_./-]*$`)
	literalPushTarget  = regexp.MustCompile(`^[a-zA-Z0-9_./][a-zA-Z0-9_./:@-]*$`)
)

// Only the digest of a standalone push of one literal target retains push credit.
func standalonePush(fields []string) bool {
	for i := 0; i < len(pushCommands); i++ {
		if len(fields) == len(pushCommands[i])+1 && runsCommand(fields, pushCommands[i:i+1]) {
			return literalPushTarget.MatchString(fields[len(fields)-1])
		}
	}
	return false
}

// recordWrite recognises echo "key=value" >> "$GITHUB_OUTPUT". An unknown value
// remains untrusted even when the script also writes another, known output.
func (outputs buildOutputs) recordWrite(build, cmd []string) bool {
	if len(cmd) != 4 || cmd[0] != "echo" || cmd[2] != ">>" || cmd[3] != "\"$GITHUB_OUTPUT\"" {
		return false
	}
	body, quoted := strings.CutPrefix(cmd[1], "\"")
	body, closed := strings.CutSuffix(body, "\"")
	key, value, assigned := strings.Cut(body, "=")
	if !quoted || !closed || !assigned || !validWorkflowID(key) {
		return false
	}
	if _, duplicate := outputs[key]; duplicate {
		return false
	}
	outputs[key] = classifyBuildOutput(build, value)
	return true
}

// classifyBuildOutput accepts stable names and a checksum of the file explicitly
// produced by the preceding go build. Arbitrary substitutions have no known origin.
func classifyBuildOutput(build []string, value string) buildOutput {
	if artifactOutputName.MatchString(value) {
		return buildOutput{name: value}
	}
	if len(build) == 5 && build[0] == "go" && build[1] == "build" && build[2] == "-o" &&
		literalBuildPath.MatchString(build[3]) && literalBuildPath.MatchString(build[4]) &&
		stripSHA256Prefix(value) == "$(sha256sum "+build[3]+" | cut -d' ' -f1)" {
		return buildOutput{digest: true}
	}
	return buildOutput{}
}

// evidence returns the level and signing the job's steps reach on their own.
func (j *jobProvenance) evidence() workflowEvidence {
	evidence := workflowEvidence{githubAttested: j.githubAttested, cosign: j.cosign}
	switch {
	case j.githubAttested || j.signedProvenance:
		evidence.level = SLSABuildL2
	case j.generated:
		evidence.level = SLSABuildL1
	}
	return evidence
}

// read records one step: an action (readAction), or a run script command by command, each
// GoReleaser command of it read on its own (invocations).
func (j *jobProvenance) read(ctx context.Context, repoPath string, step *workflowStep) error {
	if action := actionPath(step.Uses); action != "" {
		outputs, err := j.readAction(ctx, repoPath, step, action)
		j.recordStepOutputs(step.ID, outputs)
		return err
	}
	if strings.TrimSpace(step.Run) != "" {
		j.hasExtraStep = true
	}
	fields, err := scriptFields(step.Run)
	if err != nil {
		return err
	}
	builds, pushes := j.readScript(fields)
	j.recordStepOutputs(step.ID, scriptBuildOutputs(fields, builds, j.built && pushes))
	calls := invocations(fields, goreleaserBinary)
	for i := 0; i < len(calls) && i < maxRunScriptFields; i++ {
		if err := j.readGoreleaser(ctx, repoPath, calls[i]); err != nil {
			return err
		}
	}
	return nil
}

// readAction records one uses: step: GitHub's attestation actions, an artefact upload or
// download, a cache restore, an image build, or a GoReleaser release.
func (j *jobProvenance) readAction(ctx context.Context, repoPath string, step *workflowStep, action string) (buildOutputs, error) {
	if !isolatedAttestActions[action] {
		j.hasExtraStep = true
	}
	switch {
	case action == attestBuildProvenanceAction, action == attestAction && attestsProvenance(*step):
		j.attest(*step)
	case action == downloadArtifactAction:
		j.recordDownload(*step)
	case action == uploadArtifactAction:
		j.recordUpload(*step)
	case action == cacheAction, action == cacheRestoreAction:
		j.cached = append(j.cached, stepInputList(*step, "path")...)
	case action == dockerBuildPushAction:
		j.built = true
		return buildOutputs{"digest": {digest: true}}, nil
	case action == goreleaserActionPath:
		return nil, j.readGoreleaserAction(ctx, repoPath, step)
	}
	return nil, nil
}

// attest records one GitHub provenance attestation step and the downloads that preceded it.
func (j *jobProvenance) attest(step workflowStep) {
	j.githubAttested = true
	if len(j.attestations) >= maxStepsPerJob {
		return
	}
	subjects := slices.Concat(stepInputList(step, "subject-path"), stepInputList(step, "subject-checksums"))
	j.attestations = append(j.attestations, attestationCall{
		subjects:  subjects,
		digests:   stepInputList(step, "subject-digest"),
		downloads: slices.Clone(j.downloads),
	})
}

// recordDownload records one actions/download-artifact step.
func (j *jobProvenance) recordDownload(step workflowStep) {
	j.imported = true
	if len(j.downloads) >= maxStepsPerJob {
		return
	}
	j.downloads = append(j.downloads, artifactDownload{
		name:             strings.TrimSpace(stepInput(step, "name")),
		pattern:          strings.TrimSpace(stepInput(step, "pattern")),
		path:             strings.TrimSpace(stepInput(step, "path")),
		unresolvedSource: stepInput(step, "artifact-ids") != "" || stepInput(step, "run-id") != "" || stepInput(step, "repository") != "",
	})
}

// recordUpload snapshots the job's build, import and cache state at an actions/upload-artifact step.
func (j *jobProvenance) recordUpload(step workflowStep) {
	if len(j.uploads) >= maxStepsPerJob {
		return
	}
	name := cmp.Or(strings.TrimSpace(stepInput(step, "name")), defaultArtifactName)
	if id, key, ok := scopedOutputRef(name, "steps."); ok && j.stepOutputs[id][key].name != "" {
		name = j.stepOutputs[id][key].name
	}
	sources := stepInputList(step, "path")
	j.uploads = append(j.uploads, artifactUpload{
		name:     name,
		built:    j.built,
		imported: j.imported || cacheImports(j.cached, sources),
	})
}

// upstreamJobIDs returns every runnable job ID in spec reachable through needs: from startID, in
// discovery order, bounded by maxJobsPerFile without recursion (HISS-01, HISS-02).
func upstreamJobIDs(spec *workflowSpec, startID string) []string {
	start, ok := spec.Jobs[startID]
	if !ok {
		return nil
	}
	seen := make(map[string]bool, len(spec.Jobs))
	queue := activeNeedIDs(spec, start.NeedIDs(), seen)
	for i := 0; i < len(queue) && i < maxJobsPerFile; i++ {
		job := spec.Jobs[queue[i]]
		queue = append(queue, activeNeedIDs(spec, job.NeedIDs(), seen)...)
	}
	return queue
}

// activeNeedIDs filters ids to runnable jobs of spec not yet in seen, marking each seen.
func activeNeedIDs(spec *workflowSpec, ids []string, seen map[string]bool) []string {
	var added []string
	for i := 0; i < len(ids) && i < maxJobsPerFile; i++ {
		id := ids[i]
		job, exists := spec.Jobs[id]
		if !exists || ghworkflow.NeverRuns(job.If) || seen[id] {
			continue
		}
		seen[id] = true
		added = append(added, id)
	}
	return added
}

// attestationContext carries the sibling job facts an isolated attestation job is judged against.
type attestationContext struct {
	spec            *workflowSpec
	jobs            map[string]jobProvenance
	directNeeds     []string
	upstreamNeeds   []string
	externalUploads []string
}

// attestationIsolationGap returns the reason an attesting job of called stays at Level 2, or ""
// when the job holds only isolated attestation steps and attests artefacts or digests from a
// least-privilege needed build job of called.
func attestationIsolationGap(called reusableProvenance, jobID string, job *workflowJob, steps *jobProvenance, caller provenanceCaller) string {
	switch {
	case steps.built:
		return sameJobBuildAttestation
	case steps.hasExtraStep:
		return extraStepAttestation
	}
	upstreamNeeds := upstreamJobIDs(&called.spec, jobID)
	ctx := attestationContext{
		spec:            &called.spec,
		jobs:            called.jobs,
		directNeeds:     activeNeedIDs(&called.spec, job.NeedIDs(), make(map[string]bool, len(called.jobs))),
		upstreamNeeds:   upstreamNeeds,
		externalUploads: slices.Concat(caller.uploads, siblingUploadedNames(called, jobID, upstreamNeeds)),
	}
	for i := 0; i < len(steps.attestations) && i < maxStepsPerJob; i++ {
		if gap := ctx.callGap(steps.attestations[i]); gap != "" {
			return gap
		}
	}
	if gap := permissionsIsolationGap(&called.spec, upstreamNeeds); gap != "" {
		return gap
	}
	if missing, _ := missingSigningWrites(&job.Permissions, &called.spec.Permissions); missing != "" {
		return "attestation job " + jobID + " does not grant " + missing
	}
	return caller.permissionGap
}

// missingSigningWrites checks the job's own declaration or, when absent, its workflow
// default. With no declaration the caller imposes no visible ceiling, but the signer
// still needs evidence of both writes.
func missingSigningWrites(job, workflow *yaml.Node) (string, bool) {
	granted, declared, valid := signingPermissions(job)
	if !declared {
		granted, declared, valid = signingPermissions(workflow)
	}
	if valid && slices.Contains(granted, allSigningWrites) {
		return "", declared
	}
	required := [...]string{idTokenPermissionScope + ": write", attestationsPermissionScope + ": write"}
	var missing []string
	for i := 0; i < len(required); i++ {
		if !valid || !slices.Contains(granted, required[i]) {
			missing = append(missing, required[i])
		}
	}
	return strings.Join(missing, " and "), declared
}

// permissionsIsolationGap verifies that workflow-level permissions grant neither id-token: write
// nor attestations: write and that every upstream build job explicitly declares permissions
// withholding both signing scopes.
func permissionsIsolationGap(spec *workflowSpec, upstreamNeeds []string) string {
	const slsaClause = " (SLSA v1.0/v1.1 Build L3, Provenance is Unforgeable)"
	wfGranted, wfDeclared, wfValid := signingPermissions(&spec.Permissions)
	if wfDeclared && !wfValid {
		return "workflow-level permissions do not withhold id-token: write and attestations: write with a literal declaration" + slsaClause
	}
	if len(wfGranted) > 0 {
		return "workflow-level permissions grant " + strings.Join(wfGranted, " and ") +
			", leaving provenance signing credentials reachable outside the isolated attestation job" + slsaClause
	}
	for i := 0; i < len(upstreamNeeds) && i < maxJobsPerFile; i++ {
		needID := upstreamNeeds[i]
		needJob := spec.Jobs[needID]
		granted, declared, valid := signingPermissions(&needJob.Permissions)
		switch {
		case !declared:
			return "build job " + needID + " declares no permissions block and inherits the workflow's default token permissions" + slsaClause
		case !valid:
			return "build job " + needID + " permissions do not withhold id-token: write and attestations: write with a literal declaration" + slsaClause
		case len(granted) > 0:
			return "build job " + needID + " grants " + strings.Join(granted, " and ") +
				", leaving provenance signing credentials reachable from user-defined build steps" + slsaClause
		}
	}
	return ""
}

// signingPermissions classifies a workflow or job permissions node with an allow-list: absent
// returns declared=false, valid=true; read-all or a literal scope mapping returns the subset of
// id-token: write and attestations: write granted; any other shape returns valid=false.
func signingPermissions(node *yaml.Node) (granted []string, declared, valid bool) {
	if node == nil || node.Kind == 0 || (node.Kind == yaml.ScalarNode && node.ShortTag() == "!!null") {
		return nil, false, true
	}
	switch node.Kind {
	case yaml.ScalarNode:
		return scalarSigningPermissions(node)
	case yaml.MappingNode:
		return mappingSigningPermissions(node)
	default:
		return nil, true, false
	}
}

// scalarSigningPermissions classifies a scalar permissions shorthand (read-all or write-all).
func scalarSigningPermissions(node *yaml.Node) (granted []string, declared, valid bool) {
	if node.ShortTag() != "!!str" || strings.Contains(node.Value, "${{") {
		return nil, true, false
	}
	switch strings.ToLower(strings.TrimSpace(node.Value)) {
	case readAllShorthand:
		return nil, true, true
	case writeAllShorthand:
		return []string{allSigningWrites}, true, true
	default:
		return nil, true, false
	}
}

// mappingSigningPermissions inspects a literal permissions mapping for id-token or attestations write.
func mappingSigningPermissions(node *yaml.Node) (granted []string, declared, valid bool) {
	if len(node.Content)%2 != 0 || len(node.Content) > 2*maxPermissionScopes {
		return nil, true, false
	}
	for i := 0; i+1 < len(node.Content) && i < 2*maxPermissionScopes; i += 2 {
		scopeGrant, ok := mappingEntrySigningPermission(node.Content[i], node.Content[i+1])
		if !ok {
			return nil, true, false
		}
		if scopeGrant != "" {
			granted = append(granted, scopeGrant)
		}
	}
	return granted, true, true
}

// mappingEntrySigningPermission validates one scope: level pair in a permissions mapping and
// returns "<scope>: write" when it grants id-token or attestations write.
func mappingEntrySigningPermission(keyNode, valNode *yaml.Node) (granted string, valid bool) {
	scope, ok := literalPermissionScalar(keyNode)
	if !ok || scope == "<<" {
		return "", false
	}
	scope = strings.ToLower(scope)
	if scope != idTokenPermissionScope && scope != attestationsPermissionScope {
		return "", true
	}
	level, ok := literalPermissionScalar(valNode)
	if !ok {
		return "", false
	}
	switch strings.ToLower(level) {
	case "read", "none":
		return "", true
	case writeLevel:
		return scope + ": write", true
	default:
		return "", false
	}
}

// literalPermissionScalar returns a trimmed YAML string scalar when it holds no expression.
func literalPermissionScalar(node *yaml.Node) (string, bool) {
	if node == nil || node.Kind != yaml.ScalarNode || node.ShortTag() != "!!str" || strings.Contains(node.Value, "${{") {
		return "", false
	}
	return strings.TrimSpace(node.Value), true
}

// callGap checks one GitHub provenance attestation step: every download before it must come
// from a needed build job of the reusable workflow, and its subjects must come from those
// downloads or from a needed build job's digest output.
func (c attestationContext) callGap(att attestationCall) string {
	paths, gap := c.downloadsGap(att.downloads)
	if gap != "" {
		return gap
	}
	if len(att.digests) > 0 && len(att.subjects) == 0 {
		return c.digestsGap(att.digests)
	}
	if len(att.digests) > 0 || !downloadsCoverSubjects(paths, att.subjects) {
		return unbuiltAttestation
	}
	return ""
}

// downloadsGap validates every actions/download-artifact step that ran before an attestation and
// collects the extraction paths of those downloads.
func (c attestationContext) downloadsGap(downloads []artifactDownload) ([]string, string) {
	paths := make([]string, 0, len(downloads))
	for i := 0; i < len(downloads) && i < maxStepsPerJob; i++ {
		if gap := c.singleDownloadGap(downloads[i]); gap != "" {
			return nil, gap
		}
		paths = append(paths, downloads[i].path)
	}
	return paths, ""
}

// singleDownloadGap checks one actions/download-artifact step against the uploads of needed
// sibling jobs and any colliding caller or non-upstream sibling uploads.
func (c attestationContext) singleDownloadGap(dl artifactDownload) string {
	if dl.unresolvedSource || (dl.name == "" && dl.pattern == "") {
		return importedAttestation
	}
	if !resolvedPath(dl.path) || strings.ContainsAny(dl.path, "*?[{!") {
		return unbuiltAttestation
	}
	uploads, gap := c.matchingUploads(dl)
	if gap != "" {
		return gap
	}
	if len(uploads) == 0 {
		return importedAttestation
	}
	return judgeMatchedUploads(uploads)
}

// matchingUploads resolves the upstream sibling uploads a download-artifact step can select.
func (c attestationContext) matchingUploads(dl artifactDownload) ([]artifactUpload, string) {
	if dl.name != "" && dl.pattern != "" || strings.Contains(dl.pattern, "${{") {
		return nil, importedAttestation
	}
	if dl.name != "" {
		return c.uploadsByName(dl.name)
	}
	prefix := artifactPatternPrefix(dl.pattern)
	if prefix == "" || anyUploadMatchesPrefix(c.externalUploads, prefix) {
		return nil, importedAttestation
	}
	uploads, hasPositive := c.uploadsByPrefix(prefix)
	if !hasPositive {
		return nil, importedAttestation
	}
	return uploads, ""
}

// uploadsByName finds upstream uploads matching a literal name or ${{ needs.<job>.outputs.<id> }}.
func (c attestationContext) uploadsByName(name string) ([]artifactUpload, string) {
	needID, outputID, isOutput := needsOutputRef(name, false)
	if isOutput {
		selected, gap := c.exportedUploadName(needID, outputID)
		if gap != "" {
			return nil, gap
		}
		name = selected
	} else if strings.Contains(name, "${{") {
		return nil, importedAttestation
	}
	if anyUploadCollides(c.externalUploads, name) {
		return nil, importedAttestation
	}
	uploads := c.collectUpstreamUploads(func(uploadName string) bool { return uploadNamesMayCollide(uploadName, name) })
	if !hasExactUploadName(uploads, name) || (isOutput && len(uploads) != 1) {
		return nil, importedAttestation
	}
	return uploads, ""
}

// exportedUploadName binds the output to an upload of its own job. The caller checks
// uniqueness across all possible matches, including dynamic names and other jobs.
func (c attestationContext) exportedUploadName(needID, outputID string) (string, string) {
	if !slices.Contains(c.directNeeds, needID) {
		return "", importedAttestation
	}
	output, gap := c.buildStepOutput(needID, outputID, true)
	if gap != "" {
		return "", gap
	}
	if output.name == "" || !hasExactUploadName(c.jobs[needID].uploads, output.name) {
		return "", importedAttestation
	}
	return output.name, ""
}

// hasExactUploadName reports whether uploads holds at least one entry with the exact literal name.
func hasExactUploadName(uploads []artifactUpload, name string) bool {
	for i := 0; i < len(uploads) && i < maxJobsPerFile*maxStepsPerJob; i++ {
		if uploads[i].name == name {
			return true
		}
	}
	return false
}

// uploadsByPrefix finds every upstream upload that can match prefix and reports whether at least
// one upstream upload's literal prefix starts with prefix.
func (c attestationContext) uploadsByPrefix(prefix string) ([]artifactUpload, bool) {
	uploads := c.collectUpstreamUploads(func(uploadName string) bool { return uploadMayMatchPrefix(uploadName, prefix) })
	for i := 0; i < len(uploads) && i < maxJobsPerFile*maxStepsPerJob; i++ {
		if lit, _ := literalBeforeExpression(uploads[i].name); strings.HasPrefix(lit, prefix) {
			return uploads, true
		}
	}
	return uploads, false
}

// collectUpstreamUploads returns every upload of c.upstreamNeeds whose name satisfies match.
func (c attestationContext) collectUpstreamUploads(match func(string) bool) []artifactUpload {
	var matched []artifactUpload
	for i := 0; i < len(c.upstreamNeeds) && i < maxJobsPerFile; i++ {
		uploads := c.jobs[c.upstreamNeeds[i]].uploads
		for k := 0; k < len(uploads) && k < maxStepsPerJob; k++ {
			if match(uploads[k].name) {
				matched = append(matched, uploads[k])
			}
		}
	}
	return matched
}

// judgeMatchedUploads verifies that every possible source was built without imports.
func judgeMatchedUploads(uploads []artifactUpload) string {
	for i := 0; i < len(uploads) && i < maxJobsPerFile*maxStepsPerJob; i++ {
		up := uploads[i]
		if up.imported {
			return importedAttestation
		}
		if !up.built {
			return unbuiltAttestation
		}
	}
	return ""
}

// downloadsCoverSubjects reports whether every non-negated attested subject path or checksums
// file falls inside at least one downloaded directory.
func downloadsCoverSubjects(downloadPaths, subjects []string) bool {
	if len(subjects) > maxRunScriptFields {
		return false
	}
	positive := 0
	for i := 0; i < len(subjects) && i < maxRunScriptFields; i++ {
		subject := strings.TrimSpace(subjects[i])
		// Only a single negation is an unambiguous exclusion.
		if strings.HasPrefix(subject, "!!") {
			return false
		}
		if strings.HasPrefix(subject, "!") {
			continue
		}
		positive++
		if !resolvedPath(subject) || !downloadContains(downloadPaths, literalPrefix(subject)) {
			return false
		}
	}
	return positive > 0
}

// resolvedPath rejects expressions and parent segments before glob-prefix extraction
// can discard them. Backslashes have runner-dependent path semantics.
func resolvedPath(raw string) bool {
	raw = strings.TrimSpace(raw)
	return !strings.Contains(raw, "${{") && !strings.ContainsAny(raw, "\\\r\n") && !strings.Contains("/"+raw+"/", "/../")
}

// downloadContains requires a directory equal to or above the subject's literal prefix.
func downloadContains(dirs []string, target string) bool {
	for i := 0; i < len(dirs) && i < maxStepsPerJob; i++ {
		if pathContains(literalPrefix(dirs[i]), target) {
			return true
		}
	}
	return false
}

// digestsGap checks every subject-digest value of an attestation step.
func (c attestationContext) digestsGap(digests []string) string {
	if len(digests) > maxRunScriptFields {
		return unbuiltAttestation
	}
	for i := 0; i < len(digests) && i < maxRunScriptFields; i++ {
		if gap := c.singleDigestGap(digests[i]); gap != "" {
			return gap
		}
	}
	return ""
}

// singleDigestGap checks that one subject-digest value reads a build/push step output of a direct
// needs job that built without external or cached imports.
func (c attestationContext) singleDigestGap(digest string) string {
	needID, outputID, ok := needsOutputRef(digest, true)
	if !ok {
		if strings.Contains(digest, "inputs.") {
			return importedAttestation
		}
		return unbuiltAttestation
	}
	if !slices.Contains(c.directNeeds, needID) {
		return unbuiltAttestation
	}
	up, exists := c.jobs[needID]
	if !exists || up.imported || len(up.cached) > 0 {
		return importedAttestation
	}
	output, gap := c.buildStepOutput(needID, outputID, false)
	if gap != "" {
		return gap
	}
	if !up.built || !output.digest {
		return unbuiltAttestation
	}
	return ""
}

// buildStepOutput resolves a direct job output to the specific key written by a build or push.
func (c attestationContext) buildStepOutput(needID, outputID string, emptyImports bool) (buildOutput, string) {
	needJob := c.spec.Jobs[needID]
	expr, declared := needJob.Outputs[outputID]
	if !declared || strings.TrimSpace(expr) == "" {
		if emptyImports {
			return buildOutput{}, importedAttestation
		}
		return buildOutput{}, unbuiltAttestation
	}
	if strings.Contains(expr, "inputs.") {
		return buildOutput{}, importedAttestation
	}
	stepID, key, ok := scopedOutputRef(expr, "steps.")
	output, written := c.jobs[needID].stepOutputs[stepID][key]
	if !ok || !written {
		return buildOutput{}, unbuiltAttestation
	}
	if output == (buildOutput{}) {
		return buildOutput{}, importedAttestation
	}
	return output, ""
}

// needsOutputRef parses an expression of the form ${{ needs.<job>.outputs.<name> }} (with an
// optional sha256: prefix when allowSHA256Prefix is set) and returns <job> and <name>.
func needsOutputRef(raw string, allowSHA256Prefix bool) (jobID, outputID string, ok bool) {
	trimmed := strings.TrimSpace(raw)
	if allowSHA256Prefix {
		trimmed = stripSHA256Prefix(trimmed)
	}
	return scopedOutputRef(trimmed, "needs.")
}

// scopedOutputRef parses one ${{ <prefix><owner>.outputs.<name> }} expression into <owner>, <name>.
func scopedOutputRef(raw, prefix string) (ownerID, outputID string, ok bool) {
	body, wrapped := singleExpressionBody(raw)
	if !wrapped {
		return "", "", false
	}
	rest, hasPrefix := strings.CutPrefix(body, prefix)
	if !hasPrefix {
		return "", "", false
	}
	ownerID, outputID, hasOutputs := strings.Cut(rest, ".outputs.")
	if !hasOutputs || !validWorkflowID(ownerID) || !validWorkflowID(outputID) {
		return "", "", false
	}
	return ownerID, outputID, true
}

// stripSHA256Prefix removes a leading sha256: scheme prefix, case-insensitively.
func stripSHA256Prefix(raw string) string {
	const prefix = "sha256:"
	if len(raw) >= len(prefix) && strings.EqualFold(raw[:len(prefix)], prefix) {
		return raw[len(prefix):]
	}
	return raw
}

// singleExpressionBody returns the trimmed body of a value that is one ${{ ... }} expression and
// nothing else.
func singleExpressionBody(raw string) (string, bool) {
	inner, wrapped := strings.CutPrefix(strings.TrimSpace(raw), "${{")
	if !wrapped {
		return "", false
	}
	body, closed := strings.CutSuffix(inner, "}}")
	if !closed || strings.Contains(body, "}}") || strings.Contains(body, "${{") {
		return "", false
	}
	return strings.TrimSpace(body), true
}

// validWorkflowID reports whether id is a GitHub Actions job or output identifier
// ([A-Za-z_][A-Za-z0-9_-]*).
func validWorkflowID(id string) bool {
	if id == "" || len(id) > maxWorkflowIDBytes || !isWorkflowIDStart(id[0]) {
		return false
	}
	for i := 1; i < len(id) && i < maxWorkflowIDBytes; i++ {
		if !isWorkflowIDByte(id[i]) {
			return false
		}
	}
	return true
}

// isWorkflowIDStart reports whether b may start a GitHub Actions job or output identifier.
func isWorkflowIDStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

// isWorkflowIDByte reports whether b may appear after the first byte of a workflow identifier.
func isWorkflowIDByte(b byte) bool {
	return isWorkflowIDStart(b) || (b >= '0' && b <= '9') || b == '-'
}

// artifactPatternPrefix returns the literal prefix of a download-artifact pattern before its
// first glob character, or "" when the pattern starts with a wildcard.
func artifactPatternPrefix(pattern string) string {
	pattern = strings.TrimSpace(pattern)
	if at := strings.IndexAny(pattern, "*?[{"); at >= 0 {
		return pattern[:at]
	}
	return pattern
}

// literalBeforeExpression splits raw at the first ${{ expression opener.
func literalBeforeExpression(raw string) (prefix string, dynamic bool) {
	before, _, dynamic := strings.Cut(raw, "${{")
	return before, dynamic
}

// uploadMayMatchPrefix reports whether an uploaded artifact name (possibly holding an expression)
// can match a download-artifact pattern whose literal prefix is prefix.
func uploadMayMatchPrefix(uploadName, prefix string) bool {
	lit, dynamic := literalBeforeExpression(uploadName)
	if !dynamic {
		return strings.HasPrefix(lit, prefix)
	}
	return strings.HasPrefix(lit, prefix) || strings.HasPrefix(prefix, lit)
}

// uploadNamesMayCollide reports whether two uploaded artifact names (either of which may hold an
// expression) can evaluate to the same runtime artifact name.
func uploadNamesMayCollide(a, b string) bool {
	aLit, aDyn := literalBeforeExpression(a)
	bLit, bDyn := literalBeforeExpression(b)
	switch {
	case !aDyn && !bDyn:
		return aLit == bLit
	case !aDyn:
		return strings.HasPrefix(aLit, bLit)
	case !bDyn:
		return strings.HasPrefix(bLit, aLit)
	default:
		return strings.HasPrefix(aLit, bLit) || strings.HasPrefix(bLit, aLit)
	}
}

// anyUploadMatchesPrefix reports whether any artifact name in uploads can match prefix.
func anyUploadMatchesPrefix(uploads []string, prefix string) bool {
	return anyUploadMatches(uploads, func(name string) bool { return uploadMayMatchPrefix(name, prefix) })
}

// anyUploadCollides reports whether any artifact name in uploads can collide with target.
func anyUploadCollides(uploads []string, target string) bool {
	return anyUploadMatches(uploads, func(name string) bool { return uploadNamesMayCollide(name, target) })
}

// anyUploadMatches treats an unscannable collection as a possible collision.
func anyUploadMatches(uploads []string, match func(string) bool) bool {
	if len(uploads) > maxExternalUploads {
		return true
	}
	for i := 0; i < len(uploads) && i < maxExternalUploads; i++ {
		if match(uploads[i]) {
			return true
		}
	}
	return false
}

// stepInputList splits a with: input that lists paths, one per line or comma-separated.
func stepInputList(step workflowStep, key string) []string {
	return strings.FieldsFunc(stepInput(step, key), func(r rune) bool { return r == '\n' || r == ',' })
}

// cacheImports compares restores with the upload sources in the build job's workspace,
// before the download can rename the directory. Unknown paths cannot prove separation.
func cacheImports(cached, sources []string) bool {
	if len(sources) == 0 || !resolvedPaths(cached) || !resolvedPaths(sources) {
		return true
	}
	for i := 0; i < len(cached) && i < maxRunScriptFields; i++ {
		dir := literalPrefix(cached[i])
		for k := 0; k < len(sources) && k < maxRunScriptFields; k++ {
			source := literalPrefix(sources[k])
			if pathContains(dir, source) || pathContains(source, dir) {
				return true
			}
		}
	}
	return false
}

func resolvedPaths(paths []string) bool {
	if len(paths) > maxRunScriptFields {
		return false
	}
	for i := 0; i < len(paths) && i < maxRunScriptFields; i++ {
		if !resolvedPath(paths[i]) {
			return false
		}
	}
	return true
}

// literalPrefix returns the cleaned directory of a path pattern before its first glob
// character, "" for one that starts with a pattern; a negated (!) pattern excludes files and
// returns "~" so it overlaps nothing.
func literalPrefix(pattern string) string {
	pattern = strings.TrimSpace(pattern)
	if strings.HasPrefix(pattern, "!") {
		return "~"
	}
	if at := strings.IndexAny(pattern, "*?[{"); at >= 0 {
		pattern = slashpath.Dir(pattern[:at] + "x")
	}
	if pattern = slashpath.Clean(pattern); pattern == "." {
		return ""
	}
	return pattern
}

// pathContains treats an empty literal prefix as the workspace, excluding external paths.
func pathContains(dir, target string) bool {
	if dir == "" {
		return !strings.HasPrefix(target, "~") && !strings.HasPrefix(target, "/")
	}
	return dir == target || strings.HasPrefix(target, dir+"/")
}

// readGoreleaserAction records a goreleaser-action step. Without args the action names no
// command, so it is read as neither a build nor a release.
func (j *jobProvenance) readGoreleaserAction(ctx context.Context, repoPath string, step *workflowStep) error {
	args, ok := step.With["args"].(string)
	if !ok {
		return nil
	}
	fields := strings.Fields(args)
	builds := runsCommand(slices.Concat([]string{goreleaserBinary}, fields), buildCommands[:])
	j.built = j.built || builds
	return j.readGoreleaser(ctx, repoPath, fields)
}

// runsCommand reports whether fields start with one of commands: its program by base name
// (commandName), then each of its arguments as written.
func runsCommand(fields []string, commands [][]string) bool {
	for i := 0; i < len(commands); i++ {
		command := commands[i]
		if len(command) > 0 && len(fields) >= len(command) && commandName(fields[0]) == command[0] &&
			slices.Equal(fields[1:len(command)], command[1:]) {
			return true
		}
	}
	return false
}

// attestsProvenance reports whether an actions/attest step runs in provenance mode: without
// sbom-path, and either without predicate inputs or with an SLSA provenance predicate type.
func attestsProvenance(step workflowStep) bool {
	if stepInput(step, "sbom-path") != "" {
		return false
	}
	if predicateType := stepInput(step, "predicate-type"); predicateType != "" {
		return strings.HasPrefix(predicateType, slsaProvenancePredicate)
	}
	return stepInput(step, "predicate") == "" && stepInput(step, "predicate-path") == ""
}

// readScript records the commands of one run: script, command by command, and reports whether
// the script itself runs a build command or a push command. What an echo or printf prints is not
// run (printedFields).
func (j *jobProvenance) readScript(fields []string) (builds, pushes bool) {
	printed := printedFields(fields)
	for i := 0; i < len(fields) && i < maxRunScriptFields; i++ {
		switch {
		case printed[i]:
			continue
		case invokesCosignSigning(fields[i:]):
			j.cosign = true
			j.readCosign(fields[i+1], commandSegment(fields[i+2:]))
		case invokesPraetor(fields[i:], "provenance"):
			j.generated = true
			if out := provenanceOutput(commandSegment(fields[i+2:])); out != "" {
				j.outputs = append(j.outputs, out)
			}
		case runsBuild(fields[i:]):
			j.built = true
			builds = true
		case runsCommand(fields[i:], pushCommands[:]):
			pushes = true
		case runsCommand(fields[i:], importCommands[:]):
			j.imported = true
		}
	}
	return builds, pushes
}

func runsBuild(fields []string) bool {
	return runsCommand(fields, buildCommands[:]) || runsMakeTarget(fields)
}

// runsMakeTarget reports whether fields start with make running a target: a bare make, or one
// that only prints, checks or describes (makeNoBuildOptions), builds nothing a step can be
// sure of.
func runsMakeTarget(fields []string) bool {
	if len(fields) == 0 || commandName(fields[0]) != makeBinary {
		return false
	}
	args := commandSegment(fields[1:])
	value, target := false, false
	for i := 0; i < len(args) && i < maxRunScriptFields; i++ {
		switch arg := args[i]; {
		case value:
			value = false
		case makeNoBuildOptions[arg]:
			return false
		case makeOptionTakesValue(args, i):
			value = true
		case !strings.HasPrefix(arg, "-") && !strings.Contains(arg, "="):
			target = true
		}
	}
	return target
}

// makeOptionTakesValue reports whether args[i] is a make option whose value is args[i+1]:
// always for makeValueOptions, and for makeCountOptions when a count follows.
func makeOptionTakesValue(args []string, i int) bool {
	return makeValueOptions[args[i]] || makeCountOptions[args[i]] && i+1 < len(args) && isCount(args[i+1])
}

// isCount reports whether field is a decimal count, such as the value of make -j.
func isCount(field string) bool {
	return field != "" && strings.Trim(field, "0123456789") == ""
}

// invokesCosignSigning reports whether fields start with cosign running a signing subcommand.
func invokesCosignSigning(fields []string) bool {
	return len(fields) >= 2 && commandName(fields[0]) == cosignBinary && cosignSigningCommands[fields[1]]
}

// readCosign records whether a cosign attestation signs SLSA provenance: by its --type, or by
// signing as --statement or --predicate a file this tool's provenance command wrote.
func (j *jobProvenance) readCosign(subcommand string, args []string) {
	if subcommand != "attest" && subcommand != "attest-blob" {
		return
	}
	predicateType := flagValue(args, "--type")
	if cosignProvenanceTypes[predicateType] || strings.HasPrefix(predicateType, slsaProvenancePredicate) {
		j.signedProvenance = true
		return
	}
	signed := flagValues(args, "--statement", "--predicate")
	for i := 0; i < len(signed) && i < maxRunScriptFields; i++ {
		if slices.Contains(j.outputs, signed[i]) {
			j.signedProvenance = true
		}
	}
}

// provenanceOutput returns the file this tool's provenance command writes: its -out value, or
// the target of a > redirect when it prints the statement; "" when neither is named.
func provenanceOutput(args []string) string {
	if out := flagValue(args, "-out", "--out"); out != "" {
		return out
	}
	for i := 0; i < len(args) && i < maxRunScriptFields; i++ {
		target, redirect := strings.CutPrefix(args[i], ">")
		if !redirect {
			continue
		}
		if target = strings.TrimPrefix(target, ">"); target == "" && i+1 < len(args) {
			return args[i+1]
		}
		return target
	}
	return ""
}

// readGoreleaser records a GoReleaser release whose configuration signs with cosign. --skip
// sign (goreleaser release --skip=sign) leaves every signing block unrun.
func (j *jobProvenance) readGoreleaser(ctx context.Context, repoPath string, args []string) error {
	config, found, err := goreleaserReleaseConfig(ctx, repoPath, args)
	if err != nil || !found || skipsSigning(args) {
		return err
	}
	j.cosign = j.cosign || config.signsWithCosign()
	return nil
}

// skipsSigning reports whether GoReleaser args skip signing: --skip takes a comma-separated
// list and may repeat.
func skipsSigning(args []string) bool {
	skipped := flagValues(args, "--skip")
	for i := 0; i < len(skipped) && i < maxRunScriptFields; i++ {
		if slices.Contains(strings.Split(skipped[i], ","), "sign") {
			return true
		}
	}
	return false
}

// signsWithCosign reports whether any signing block entry runs cosign over some artifacts. The
// defaults are GoReleaser's: signs runs gpg over no artifacts, binary_signs runs gpg over the
// binaries, and docker_signs runs cosign over the images.
func (c *goreleaserConfig) signsWithCosign() bool {
	blocks := [...]struct {
		entries               []goreleaserSign
		defaultCmd, artifacts string
	}{
		{c.Signs, "gpg", "none"},
		{c.BinarySigns, "gpg", "binary"},
		{c.DockerSigns, cosignBinary, ""},
	}
	for i := 0; i < len(blocks); i++ {
		for k := 0; k < len(blocks[i].entries) && k < maxGoreleaserSigns; k++ {
			entry := blocks[i].entries[k]
			cmd := cmp.Or(strings.TrimSpace(entry.Cmd), blocks[i].defaultCmd)
			artifacts := cmp.Or(strings.TrimSpace(entry.Artifacts), blocks[i].artifacts)
			if commandName(cmd) == cosignBinary && artifacts != "none" {
				return true
			}
		}
	}
	return false
}
