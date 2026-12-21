package forge

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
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
	// Each caller job can invoke a full reusable workflow.
	maxExternalUploads = maxJobsPerFile * maxJobsPerFile * maxStepsPerJob
	// provenanceTimeout bounds one measurement (HISS-02).
	provenanceTimeout = 30 * time.Second
	// Unknown action inputs and unread reusable calls can match any upload.
	unknownArtifactUpload = "${{}}"
	// Permission shorthands and signing scopes that must not reach user-defined build steps.
	readAllShorthand            = "read-all"
	idTokenPermissionScope      = "id-token"
	attestationsPermissionScope = "attestations"
	allSigningWrites            = "write-all (id-token: write and attestations: write)"
)

// slsaGeneratorTag is the only ref form under which slsa-verifier accepts the SLSA generator's
// provenance: the reusable workflow must be called by a vX.Y.Z tag, not a branch or a digest.
var slsaGeneratorTag = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

// cosignSigningCommands are the cosign subcommands that sign: an artefact, a blob, or an
// attestation about one. verify and download sign nothing.
var cosignSigningCommands = map[string]bool{"sign": true, "sign-blob": true, "attest": true, "attest-blob": true}

// cosignProvenanceTypes are the cosign --type shorthands for an SLSA provenance predicate.
var cosignProvenanceTypes = map[string]bool{"slsaprovenance": true, "slsaprovenance02": true, "slsaprovenance1": true}

// buildCommands lists the command prefixes allowed in a Level 3 build job.
// Tests and dependency installation alone do not establish a build. Make
// also needs a target, checked by runsMakeTarget.
var buildCommands = [...]struct {
	prefix []string
	builds bool
}{
	{[]string{"go", "build"}, true},
	{[]string{"go", "test"}, false},
	{[]string{makeBinary}, true},
	{[]string{"cargo", "build"}, true},
	{[]string{"goreleaser", "release"}, true},
	{[]string{"goreleaser", "build"}, true},
	{[]string{"docker", "build"}, true},
	{[]string{"docker", "buildx", "build"}, true},
	{[]string{"npm", "ci"}, false},
	{[]string{"npm", "run", "build"}, true},
	{[]string{"pnpm", "build"}, true},
	{[]string{"pnpm", "run", "build"}, true},
	{[]string{"yarn", "build"}, true},
	{[]string{"yarn", "run", "build"}, true},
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
	// Uncredited explains why a call or signed statement fell short of Level 3.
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
//     or a local reusable workflow whose sole signing job downloads one named artefact
//     from a direct build dependency and attests only paths inside that download.
//     The signing job may run only the download and GitHub provenance actions. See
//     attestationIsolationGap for the isolation, handoff and permission requirements.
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
	level      int
	cosign     bool
	uncredited []string
}

// join folds other into e.
func (e *workflowEvidence) join(other workflowEvidence) {
	e.level = max(e.level, other.level)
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
		found := prov.evidence()
		if found.level == SLSABuildL2 {
			found.uncredited = []string{"signing runs outside a reusable workflow"}
		}
		return found, nil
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
	if job.Strategy.Matrix.Kind != 0 {
		caller.gap = "calling job uses a matrix"
	} else if missing := missingSigningWrites(&job.Permissions, &spec.Permissions); missing != "" {
		caller.gap = "caller permissions do not grant " + missing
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
	ids := ghworkflow.SortedJobIDs(called.spec.Jobs)
	var uploaded []string
	for i := 0; i < len(ids) && i < maxJobsPerFile; i++ {
		id := ids[i]
		job := called.spec.Jobs[id]
		if ghworkflow.NeverRuns(job.If) {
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
	uploads []string
	gap     string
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
	if evidence.level != SLSABuildL2 {
		return evidence
	}
	if gap := attestationIsolationGap(called, jobID, job, caller); gap != "" {
		evidence.uncredited = append(evidence.uncredited, called.uses+": its attestation is Level 2, because "+gap)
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

// artifactUpload records a visible upload and its build state, or an unknown source.
type artifactUpload struct {
	name            string
	built, imported bool
}

// jobProvenance accumulates what the steps of one job do, in file order.
type jobProvenance struct {
	githubAttested bool
	unknownCommand string
	// An upload must follow a build and precede any artefact or cache import.
	built, imported bool
	uploads         []artifactUpload
	// signedProvenance: a cosign attestation of an SLSA provenance type, or of a statement this
	// tool's provenance command wrote earlier in the job.
	signedProvenance bool
	// generated: this tool's provenance command ran; outputs are the files it wrote.
	generated bool
	outputs   []string
	cosign    bool
}

// evidence returns the level and signing the job's steps reach on their own.
func (j *jobProvenance) evidence() workflowEvidence {
	evidence := workflowEvidence{cosign: j.cosign}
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
		return j.readAction(ctx, repoPath, step, action)
	}
	fields, err := scriptFields(step.Run)
	if err != nil {
		return err
	}
	j.readScript(fields)
	calls := invocations(fields, goreleaserBinary)
	for i := 0; i < len(calls) && i < maxRunScriptFields; i++ {
		if err := j.readGoreleaser(ctx, repoPath, calls[i]); err != nil {
			return err
		}
	}
	return nil
}

// readAction records signing evidence and snapshots the build at each upload.
func (j *jobProvenance) readAction(ctx context.Context, repoPath string, step *workflowStep, action string) error {
	switch {
	case action == attestBuildProvenanceAction, action == attestAction && attestsProvenance(*step):
		j.githubAttested = true
	case action == uploadArtifactAction:
		j.uploads = append(j.uploads, artifactUpload{
			name:     cmp.Or(buildInput(step, "name"), defaultArtifactName),
			built:    j.built,
			imported: j.imported,
		})
	case strings.HasPrefix(action, "./"):
		// Local actions can wrap an upload with any name, even after a visible upload.
		j.uploads = append(j.uploads, artifactUpload{name: unknownArtifactUpload})
	case action == dockerBuildPushAction:
		j.built = true
	case action == goreleaserActionPath:
		return j.readGoreleaserAction(ctx, repoPath, step)
	}
	j.imported = j.imported || actionImports(action, step)
	return nil
}

// buildInput treats alternate spellings as unknown. In particular, NAME must
// not silently become the default upload name or CACHE-FROM an absent cache.
func buildInput(step *workflowStep, key string) string {
	if len(step.With) > maxRunScriptFields {
		return unknownArtifactUpload
	}
	keys := slices.Collect(maps.Keys(step.With))
	for i := 0; i < len(keys) && i < maxRunScriptFields; i++ {
		if keys[i] != key && strings.EqualFold(keys[i], key) {
			return unknownArtifactUpload
		}
	}
	return stepInput(*step, key)
}

// actionImports treats a possible restore as an import without guessing which
// cached files a build script might copy into the upload.
func actionImports(action string, step *workflowStep) bool {
	switch {
	case action == downloadArtifactAction, action == cacheAction, action == cacheRestoreAction, action == goCacheActionPath:
		return true
	case strings.HasPrefix(action, "actions/setup-"):
		return buildInput(step, "cache") != "false"
	default:
		return buildInput(step, "cache-from") != ""
	}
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

// attestationIsolationGap returns the first local Level 3 requirement the files cannot show.
func attestationIsolationGap(called reusableProvenance, jobID string, job *workflowJob, caller provenanceCaller) string {
	switch {
	case !called.jobs[jobID].githubAttested:
		return "signing requires a GitHub provenance action in the isolated job"
	case called.jobs[jobID].built:
		return "build steps run in the attesting job and can reach its signing identity"
	case called.spec.Env.Kind != 0:
		return "reusable workflow declares env for the attestation job"
	case job.Env.Kind != 0:
		return "attestation job declares env"
	case job.Container.Kind != 0:
		return "attestation job declares a container"
	case job.Services.Kind != 0:
		return "attestation job declares services"
	case job.Strategy.Matrix.Kind != 0:
		return "attestation job uses a matrix"
	}
	return called.signingGap(jobID, job, caller)
}

// signingGap checks the steps and the producer before the signing grants.
func (called reusableProvenance) signingGap(jobID string, job *workflowJob, caller provenanceCaller) string {
	name, gap := signingSteps(job.Steps)
	if gap != "" {
		return gap
	}
	if gap := called.uploadGap(name, jobID, caller.uploads); gap != "" {
		return gap
	}
	if gap := permissionsIsolationGap(&called.spec, jobID); gap != "" {
		return gap
	}
	if missing := missingSigningWrites(&job.Permissions, &called.spec.Permissions); missing != "" {
		return "attestation job " + jobID + " does not grant " + missing
	}
	return caller.gap
}

// signingSteps admits one download followed by provenance actions. Inspect the entire
// job, including steps after the last attestation, because all share the signing grant.
func signingSteps(steps []workflowStep) (name, gap string) {
	var dir string
	for i := 0; i < len(steps) && i < maxStepsPerJob; i++ {
		step := &steps[i]
		if step.Env.Kind != 0 {
			return "", "attestation job step declares env"
		}
		if step.RunLine != 0 {
			return "", "attestation job contains a run step"
		}
		action := actionPath(step.Uses)
		switch action {
		case downloadArtifactAction:
			if name != "" {
				return "", "attestation job downloads more than one artefact"
			}
			name, dir, gap = signingDownload(step)
		case attestBuildProvenanceAction, attestAction:
			gap = signingSubjects(step, dir)
		default:
			return "", "attestation job runs " + action + " outside the download and provenance actions"
		}
		if gap != "" {
			return "", gap
		}
	}
	return name, ""
}

var (
	literalArtifactName = regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`)
	literalDownloadPath = regexp.MustCompile(`^[a-zA-Z0-9_.-][a-zA-Z0-9_./-]*$`)
	subjectPattern      = regexp.MustCompile(`^[a-zA-Z0-9_.*?-][a-zA-Z0-9_./*?-]*$`)
)

// signingDownload requires literal inputs and no alternative selector or source.
func signingDownload(step *workflowStep) (name, dir, gap string) {
	name, hasName := step.With["name"].(string)
	dir, hasPath := step.With["path"].(string)
	switch {
	case !hasName || !literalArtifactName.MatchString(name):
		return "", "", "download requires a literal artefact name"
	case !hasPath || !literalDownloadPath.MatchString(dir) || strings.Contains("/"+dir+"/", "/../"):
		return "", "", "download requires a literal path inside the workspace"
	case len(step.With) != 2:
		return "", "", "download permits only name and path"
	case step.If != "" || step.ContinueOnError != "":
		return "", "", "download must run unconditionally and stop on error"
	}
	return name, slashpath.Clean(dir), ""
}

// signingSubjects accepts paths only. Neither a digest nor a checksums file shows
// where the subjects it identifies came from.
func signingSubjects(step *workflowStep, dir string) string {
	if _, ok := step.With["predicate-path"]; ok {
		return "attestation specifies predicate-path instead of generating provenance"
	}
	if _, ok := step.With["predicate"]; ok {
		return "attestation specifies predicate instead of generating provenance"
	}
	raw, ok := step.With["subject-path"].(string)
	if !ok || len(step.With) != 1 || strings.TrimSpace(raw) == "" {
		return "attestation requires only subject-path"
	}
	if dir == "" {
		return "attestation requires one earlier download"
	}
	return subjectPathGap(dir, raw)
}

// subjectPathGap checks each entire pattern before cleaning. Wildcards are safe
// only after the literal directory boundary. Parent segments can escape even there.
func subjectPathGap(dir, raw string) string {
	const outside = "subject-path must stay inside the download directory"
	subjects := strings.FieldsFunc(raw, func(r rune) bool { return r == '\n' || r == ',' })
	if len(subjects) == 0 || len(subjects) > maxRunScriptFields {
		return outside
	}
	for i := 0; i < len(subjects) && i < maxRunScriptFields; i++ {
		subject := strings.TrimSpace(subjects[i])
		if strings.HasPrefix(subject, "!") {
			return "subject-path contains a negation"
		}
		if !insideDownload(dir, subject) {
			return outside
		}
	}
	return ""
}

// insideDownload accepts only relative patterns beneath a literal directory boundary.
func insideDownload(dir, subject string) bool {
	if !subjectPattern.MatchString(subject) || strings.Contains("/"+subject+"/", "/../") {
		return false
	}
	return dir == "." || strings.HasPrefix(slashpath.Clean(subject), dir+"/")
}

// uploadGap accepts one exact upload from a direct dependency. No job output
// or transitive dependency can substitute for the job that uploaded the bytes.
func (called reusableProvenance) uploadGap(name, signer string, callerUploads []string) string {
	if anyUploadCollides(callerUploads, name) {
		return "another caller job may upload the downloaded artefact"
	}
	id, source := called.matchingUpload(name, signer)
	job := called.spec.Jobs[signer]
	switch {
	case source == nil || source.name != name || !slices.Contains(job.NeedIDs(), id):
		return "download requires one matching upload from a direct needs job"
	case called.spec.Jobs[id].Strategy.Matrix.Kind != 0:
		return "upload job uses a matrix"
	case called.jobs[id].unknownCommand != "":
		return fmt.Sprintf("build job may import external content via %q", called.jobs[id].unknownCommand)
	case !source.built:
		return "upload precedes any recognised build in its job"
	case source.imported:
		return "build job imports an artefact or cache before uploading"
	}
	return ""
}

// uploadsBefore excludes jobs that depend on the signer. An unread nested
// workflow can upload any name, just like a local action.
func (called reusableProvenance) uploadsBefore(id, signer string) []artifactUpload {
	job := called.spec.Jobs[id]
	uploads := called.jobs[id].uploads
	if job.Uses != "" && !ghworkflow.NeverRuns(job.If) {
		uploads = []artifactUpload{{name: unknownArtifactUpload}}
	}
	if len(uploads) != 0 && slices.Contains(upstreamJobIDs(&called.spec, id), signer) {
		return nil
	}
	return uploads
}

// matchingUpload returns no source if another upload could match the same
// literal name before signing.
func (called reusableProvenance) matchingUpload(name, signer string) (owner string, source *artifactUpload) {
	ids := ghworkflow.SortedJobIDs(called.spec.Jobs)
	for i := 0; i < len(ids) && i < maxJobsPerFile; i++ {
		id := ids[i]
		uploads := called.uploadsBefore(id, signer)
		for k := 0; k < len(uploads) && k < maxStepsPerJob; k++ {
			if !uploadMayMatch(uploads[k].name, name) {
				continue
			}
			if source != nil {
				return "", nil
			}
			owner, source = id, &uploads[k]
		}
	}
	return owner, source
}

// uploadMayMatch treats an expression as unknown after its literal prefix.
func uploadMayMatch(upload, name string) bool {
	prefix, _, dynamic := strings.Cut(upload, "${{")
	return upload == name || dynamic && strings.HasPrefix(name, prefix)
}

// anyUploadCollides checks caller uploads and fails closed on an oversized list.
func anyUploadCollides(uploads []string, name string) bool {
	if len(uploads) > maxExternalUploads {
		return true
	}
	for i := 0; i < len(uploads) && i < maxExternalUploads; i++ {
		if uploadMayMatch(uploads[i], name) {
			return true
		}
	}
	return false
}

// missingSigningWrites checks the job's own declaration or, when absent, its workflow
// default. Both caller and signer must show both writes in the files.
func missingSigningWrites(job, workflow *yaml.Node) string {
	granted, declared, valid := signingPermissions(job)
	if !declared {
		granted, _, valid = signingPermissions(workflow)
	}
	if valid && slices.Contains(granted, allSigningWrites) {
		return ""
	}
	required := [...]string{idTokenPermissionScope + ": write", attestationsPermissionScope + ": write"}
	var missing []string
	for i := 0; i < len(required); i++ {
		if !valid || !slices.Contains(granted, required[i]) {
			missing = append(missing, required[i])
		}
	}
	return strings.Join(missing, " and ")
}

// permissionsIsolationGap requires an explicit restriction on every other job.
// A missing declaration alone cannot establish what the caller made available.
func permissionsIsolationGap(spec *workflowSpec, signer string) string {
	granted, _, valid := signingPermissions(&spec.Permissions)
	if !valid {
		return "workflow-level permissions do not explicitly withhold both signing writes"
	}
	if len(granted) > 0 {
		return "workflow-level permissions grant " + strings.Join(granted, " and ")
	}
	ids := ghworkflow.SortedJobIDs(spec.Jobs)
	for i := 0; i < len(ids) && i < maxJobsPerFile; i++ {
		id := ids[i]
		if id == signer {
			continue
		}
		job := spec.Jobs[id]
		granted, declared, valid := signingPermissions(&job.Permissions)
		switch {
		case !declared:
			return "job " + id + " declares no permissions block to withhold both signing writes"
		case !valid:
			return "job " + id + " permissions do not explicitly withhold both signing writes"
		case len(granted) > 0:
			return "job " + id + " grants " + strings.Join(granted, " and ")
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

// readGoreleaserAction records a goreleaser-action step. Without args the action names no
// command, so it is read as neither a build nor a release.
func (j *jobProvenance) readGoreleaserAction(ctx context.Context, repoPath string, step *workflowStep) error {
	args, ok := step.With["args"].(string)
	if !ok {
		return nil
	}
	fields := strings.Fields(args)
	builds, _ := classifyBuildCommand(slices.Concat([]string{goreleaserBinary}, fields))
	j.built = j.built || builds
	return j.readGoreleaser(ctx, repoPath, fields)
}

// classifyBuildCommand distinguishes a build from an allowed preparation
// command. Match complete words so an argument cannot stand in for a program.
func classifyBuildCommand(fields []string) (builds, allowed bool) {
	for i := 0; i < len(buildCommands); i++ {
		cmd := buildCommands[i]
		if len(fields) < len(cmd.prefix) || !slices.Equal(fields[:len(cmd.prefix)], cmd.prefix) {
			continue
		}
		if fields[0] == makeBinary && !runsMakeTarget(fields) {
			return false, false
		}
		return cmd.builds, true
	}
	return false, false
}

// attestsProvenance excludes SBOMs and requires an explicit SLSA type
// for a supplied predicate, whether inline or in a file.
func attestsProvenance(step workflowStep) bool {
	if stepInput(step, "sbom-path") != "" {
		return false
	}
	if predicateType := stepInput(step, "predicate-type"); predicateType != "" {
		return strings.HasPrefix(predicateType, slsaProvenancePredicate)
	}
	return stepInput(step, "predicate") == "" && stepInput(step, "predicate-path") == ""
}

// readScript records build, import and signing commands, ignoring printed fields.
func (j *jobProvenance) readScript(fields []string) {
	for i := 0; i < len(fields) && i < maxRunScriptFields; {
		segment := commandSegment(fields[i:])
		j.readBuildCommand(segment)
		i += len(segment) + 1
	}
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
		}
	}
}

// readBuildCommand permits literal assignment prefixes such as GOOS=linux.
// Check the original words too, since an assignment or argument can run a
// substitution even when the program itself is recognised.
func (j *jobProvenance) readBuildCommand(segment []string) {
	if len(segment) == 0 {
		return
	}
	start := 0
	for start < len(segment)-1 && start < maxRunScriptFields {
		if _, _, ok := ShellAssignment(segment[start]); !ok {
			break
		}
		start++
	}
	builds, allowed := classifyBuildCommand(segment[start:])
	j.built = j.built || builds
	if j.unknownCommand == "" && (!allowed || !plainScriptLine(strings.Join(segment, " "))) {
		j.unknownCommand = segment[start]
	}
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
