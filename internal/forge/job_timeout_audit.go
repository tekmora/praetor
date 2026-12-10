// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

const (
	jobTimeoutGate              = "job-timeout"
	jobTimeoutKindCancelRisk    = "cancel-risk"
	jobTimeoutKindRunaway       = "runaway"
	jobTimeoutKindStaticCeiling = "static-ceiling"
	jobTimeoutKindMissing       = "missing-timeout"
	jobTimeoutKindUnreadable    = "unreadable-timeout"
	staticCeilingMinutes        = 120
	ceilingFloorMinutes         = 30.0
	runawayMultiplier           = 4.0
	cancelRiskMultiplier        = 1.25
	maxWorkflowRuns             = 3
	jobTimeoutReadWorkers       = 4
	maxJobTimeoutFallbackNames  = 8
)

// JobTimeoutReader supplies the completed branch runs and per-run jobs used to measure durations.
type JobTimeoutReader interface {
	WorkflowCompletedRuns(ctx context.Context, workflow, branch string) ([]WorkflowRunRecord, error)
	WorkflowRunJobs(ctx context.Context, runID int64) ([]WorkflowJobRecord, error)
}

// JobTimeoutOptions is what AuditJobTimeouts reads: the repository root, the manifest's
// exceptions list (the check reads the entries of config.ExceptionRuleJobTimeout), the day
// those entries' expiry is judged against, the forge reader, and branch.
type JobTimeoutOptions struct {
	Root          string
	Exceptions    []config.Exception
	Today         time.Time
	Reader        JobTimeoutReader
	OfflineReason string
	// Skipped marks an OfflineReason that a temporary refusal of the forge read caused, such
	// as a gh guard wrapper while the login keyring is locked: the path line reads [SKIP].
	Skipped bool
	Branch  string
}

type jobTimeoutFinding struct {
	Workflow string
	Line     int
	JobID    string
	Kind     string
	Reason   string
}

type jobVerdict struct {
	finding    *jobTimeoutFinding
	info       string
	isMeasured bool
	isStatic   bool
}

type workflowRunMetrics struct {
	slowest       map[string]float64
	readErr       string
	budgetExpired bool
}

type workflowAuditResult struct {
	findings        []jobTimeoutFinding
	infos           []string
	measuredCount   int
	noSuccessCount  int
	unreadableCount int
	readErr         string
	fallbackCount   int
	fallbackNames   []string
	err             error
}

// AuditJobTimeouts checks workflow jobs for timeout-minutes declarations and duration limits.
func AuditJobTimeouts(ctx context.Context, opts JobTimeoutOptions) (string, error) {
	files, err := readWorkflowFiles(ctx, opts.Root)
	if err != nil {
		return "", err
	}
	canMeasure := opts.Reader != nil && opts.OfflineReason == "" && opts.Branch != ""
	readCtx, cancel := WithWorkflowRunReadBudget(ctx)
	defer cancel()
	results := auditJobTimeoutWorkflows(readCtx, files, opts, canMeasure)
	var report workflowAuditResult
	for i := 0; i < len(results) && i < maxWorkflowFiles; i++ {
		if results[i].err != nil {
			return "", results[i].err
		}
		report.merge(results[i])
	}
	entries := config.ExceptionsFor(opts.Exceptions, config.ExceptionRuleJobTimeout)
	lines := []string{formatJobTimeoutPathInfo(canMeasure, opts, report)}
	lines = append(lines, report.infos...)
	lines = append(lines, applyExceptions(report.findings, entries, opts.Today)...)
	lines = append(lines, "[PASS] "+jobTimeoutGate)
	return strings.Join(lines, "\n"), nil
}

// auditJobTimeoutWorkflows bounds concurrent requests and keeps results in file order.
func auditJobTimeoutWorkflows(ctx context.Context, files []workflowFile, opts JobTimeoutOptions, canMeasure bool) []workflowAuditResult {
	count := min(len(files), maxWorkflowFiles)
	results := make([]workflowAuditResult, count)
	pending := make(chan int, count)
	for i := 0; i < count; i++ {
		pending <- i
	}
	close(pending)
	var workers sync.WaitGroup
	for i := 0; i < min(jobTimeoutReadWorkers, count); i++ {
		workers.Go(func() {
			for j := 0; j < count; j++ {
				index, ok := <-pending
				if !ok {
					return
				}
				results[index] = auditWorkflowJobTimeouts(ctx, files[index], opts, canMeasure)
			}
		})
	}
	workers.Wait()
	return results
}

// merge combines verdicts in file order and retains the first bounded set of fallback names.
func (res *workflowAuditResult) merge(other workflowAuditResult) {
	res.findings = append(res.findings, other.findings...)
	res.infos = append(res.infos, other.infos...)
	res.measuredCount += other.measuredCount
	res.noSuccessCount += other.noSuccessCount
	res.unreadableCount += other.unreadableCount
	res.fallbackCount += other.fallbackCount
	room := maxJobTimeoutFallbackNames - len(res.fallbackNames)
	res.fallbackNames = append(res.fallbackNames, other.fallbackNames[:min(room, len(other.fallbackNames))]...)
	if res.readErr == "" {
		res.readErr = other.readErr
	}
}

// formatJobTimeoutPathInfo reports measured jobs and the reasons for static evaluation.
func formatJobTimeoutPathInfo(canMeasure bool, opts JobTimeoutOptions, report workflowAuditResult) string {
	if !canMeasure {
		reason := opts.OfflineReason
		if reason == "" {
			reason = "no forge reader or branch available"
		}
		if opts.Skipped {
			return fmt.Sprintf("[SKIP] %s: measured path not run, static path only (%s)", jobTimeoutGate, reason)
		}
		return fmt.Sprintf("[INFO] %s: static path only (%s)", jobTimeoutGate, reason)
	}
	static := report.noSuccessCount + report.unreadableCount + report.fallbackCount
	line := fmt.Sprintf("[INFO] %s: measured path for %d jobs (forge runs of %s), static path for %d jobs",
		jobTimeoutGate, report.measuredCount, opts.Branch, static)
	if report.unreadableCount == 0 && report.fallbackCount == 0 {
		return line + " (no successful run)"
	}
	line += fmt.Sprintf(": %d without a successful run", report.noSuccessCount)
	if report.unreadableCount > 0 {
		line += fmt.Sprintf(", %d whose runs could not be read (%s)", report.unreadableCount, report.readErr)
	}
	if report.fallbackCount > 0 {
		line += fmt.Sprintf(", forge read budget expired (jobs using static path: %d): %s", report.fallbackCount, strings.Join(report.fallbackNames, ", "))
	}
	return line
}

// auditWorkflowJobTimeouts uses available measurements and judges the other jobs statically.
func auditWorkflowJobTimeouts(ctx context.Context, file workflowFile, opts JobTimeoutOptions, canMeasure bool) workflowAuditResult {
	spec, err := ghworkflow.Parse(file.Data)
	if err != nil {
		return workflowAuditResult{err: err}
	}
	rel := ghworkflow.Dir + "/" + file.Name
	keyLines := workflowJobKeyLines(file.Data)
	var metrics workflowRunMetrics
	if canMeasure {
		metrics = readWorkflowSlowestJobs(ctx, opts.Reader, file.Name, opts.Branch, &spec)
	}
	var res workflowAuditResult
	jobIDs := ghworkflow.SortedJobIDs(spec.Jobs)
	for i := 0; i < len(jobIDs) && i < ghworkflow.MaxJobsPerFile; i++ {
		jobID := jobIDs[i]
		job := spec.Jobs[jobID]
		s, hasS := metrics.slowest[jobID]
		v := judgeJob(rel, jobID, job, keyLines[jobID], hasS, s)
		res.addVerdict(v, metrics, file.Name, jobID)
	}
	return res
}

// addVerdict counts each job once and lists only jobs judged statically after budget expiry.
func (res *workflowAuditResult) addVerdict(v jobVerdict, metrics workflowRunMetrics, workflow, jobID string) {
	if v.finding != nil {
		res.findings = append(res.findings, *v.finding)
	}
	if v.info != "" {
		res.infos = append(res.infos, v.info)
	}
	switch {
	case v.isMeasured:
		res.measuredCount++
	case !v.isStatic:
		return
	case metrics.budgetExpired:
		res.fallbackCount++
		if len(res.fallbackNames) < maxJobTimeoutFallbackNames {
			res.fallbackNames = append(res.fallbackNames, auditJobID(workflow)+"/"+auditJobID(jobID))
		}
	case metrics.readErr != "":
		res.unreadableCount++
		res.readErr = metrics.readErr
	default:
		res.noSuccessCount++
	}
}

// judgeJob classifies one workflow job for timeout-minutes: missing, unreadable, measured or static limits.
func judgeJob(rel, jobID string, job ghworkflow.Job, jobLine int, hasS bool, s float64) jobVerdict {
	if job.Uses != "" || len(job.Steps) == 0 {
		return jobVerdict{}
	}
	if job.TimeoutMinutes.Kind == 0 || (job.TimeoutMinutes.Value == "" && job.TimeoutMinutes.Tag == "!!null") {
		f := &jobTimeoutFinding{Workflow: rel, Line: jobLine, JobID: jobID, Kind: jobTimeoutKindMissing, Reason: "declares no timeout-minutes"}
		return jobVerdict{finding: f, isMeasured: hasS, isStatic: !hasS}
	}
	line := job.TimeoutMinutes.Line
	if line == 0 {
		line = jobLine
	}
	val := strings.TrimSpace(job.TimeoutMinutes.Value)
	if strings.Contains(val, "${{") {
		info := fmt.Sprintf("[INFO] %s: %s:%d job %s: timeout-minutes is an expression (%s), not judged",
			jobTimeoutGate, rel, line, jobID, val)
		return jobVerdict{info: info}
	}
	declared, err := strconv.Atoi(val)
	if err != nil {
		f := &jobTimeoutFinding{Workflow: rel, Line: line, JobID: jobID, Kind: jobTimeoutKindUnreadable, Reason: fmt.Sprintf("timeout-minutes %q is unreadable", val)}
		return jobVerdict{finding: f, isMeasured: hasS, isStatic: !hasS}
	}
	if hasS {
		return judgeMeasuredJob(rel, line, jobID, declared, s)
	}
	return judgeStaticJob(rel, line, jobID, declared)
}

// judgeMeasuredJob compares declared timeout-minutes against slowest measured duration s.
func judgeMeasuredJob(rel string, line int, jobID string, declared int, s float64) jobVerdict {
	declFloat := float64(declared)
	if declFloat < cancelRiskMultiplier*s {
		reason := fmt.Sprintf("timeout-minutes %d is below 1.25 x measured duration %.1fm (cancel risk)", declared, s)
		f := &jobTimeoutFinding{Workflow: rel, Line: line, JobID: jobID, Kind: jobTimeoutKindCancelRisk, Reason: reason}
		return jobVerdict{finding: f, isMeasured: true}
	}
	ceil := math.Max(ceilingFloorMinutes, runawayMultiplier*s)
	if declFloat > ceil {
		reason := fmt.Sprintf("timeout-minutes %d is above max(30, 4 x %.1fm) bound of %.0fm (runaway)", declared, s, ceil)
		f := &jobTimeoutFinding{Workflow: rel, Line: line, JobID: jobID, Kind: jobTimeoutKindRunaway, Reason: reason}
		return jobVerdict{finding: f, isMeasured: true}
	}
	return jobVerdict{isMeasured: true}
}

// judgeStaticJob checks declared timeout-minutes against staticCeilingMinutes when unmeasured.
func judgeStaticJob(rel string, line int, jobID string, declared int) jobVerdict {
	if declared > staticCeilingMinutes {
		reason := fmt.Sprintf("timeout-minutes %d is above %dm bound", declared, staticCeilingMinutes)
		f := &jobTimeoutFinding{Workflow: rel, Line: line, JobID: jobID, Kind: jobTimeoutKindStaticCeiling, Reason: reason}
		return jobVerdict{finding: f, isStatic: true}
	}
	return jobVerdict{isStatic: true}
}

// applyExceptions formats workflow findings against live and unused job-timeout exceptions.
func applyExceptions(findings []jobTimeoutFinding, entries []config.Exception, today time.Time) []string {
	used := make([]bool, len(entries))
	byWorkflow := make(map[string][]jobTimeoutFinding)
	var wfOrder []string
	for _, f := range findings {
		if _, exists := byWorkflow[f.Workflow]; !exists {
			wfOrder = append(wfOrder, f.Workflow)
		}
		byWorkflow[f.Workflow] = append(byWorkflow[f.Workflow], f)
	}
	var lines []string
	for _, wf := range wfOrder {
		wFindings := byWorkflow[wf]
		live, _ := config.ExceptionFor(entries, wf, today, used)
		if live != nil {
			lines = append(lines, fmt.Sprintf("[PASS] %s: %s excepted until %s: %s; excuses %s",
				jobTimeoutGate, wf, live.Expires, live.Reason, formatExcusedFindings(wFindings)))
			continue
		}
		for _, f := range wFindings {
			lines = append(lines, fmt.Sprintf("[WARN] %s: %s:%d job %s: %s",
				jobTimeoutGate, f.Workflow, f.Line, auditJobID(f.JobID), f.Reason))
		}
	}
	for i := 0; i < len(entries) && i < config.MaxExceptions; i++ {
		if !used[i] {
			lines = append(lines, fmt.Sprintf("[WARN] %s: the exceptions entry (rule %s, %s) excuses no finding, because the workflow it names has none; remove it.",
				jobTimeoutGate, entries[i].Rule, entries[i].Target()))
		}
	}
	return lines
}

// auditJobID returns jobID with terminal control characters replaced so audit lines cannot be forged.
// IDs exceeding the workflow reader's byte limit produce a diagnostic marker.
func auditJobID(jobID string) string {
	if len(jobID) > contextopt.MaxSourceBytes {
		return "[oversized job ID]"
	}
	var b strings.Builder
	b.Grow(len(jobID))
	for i := 0; i < len(jobID) && i < contextopt.MaxSourceBytes; {
		r, size := utf8.DecodeRuneInString(jobID[i:])
		i += size
		if unicode.IsControl(r) {
			b.WriteByte('.')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// formatExcusedFindings formats wFindings as comma-separated "job <id> <kind>" entries in finding order.
func formatExcusedFindings(wFindings []jobTimeoutFinding) string {
	n := len(wFindings)
	if n > ghworkflow.MaxJobsPerFile {
		n = ghworkflow.MaxJobsPerFile
	}
	parts := make([]string, 0, n)
	for i := 0; i < len(wFindings) && i < ghworkflow.MaxJobsPerFile; i++ {
		f := wFindings[i]
		kind := f.Kind
		if kind == "" {
			kind = "unknown"
		}
		parts = append(parts, strings.TrimSpace(fmt.Sprintf("job %s %s", auditJobID(f.JobID), kind)))
	}
	return strings.Join(parts, ", ")
}

// readWorkflowSlowestJobs reads one run listing and keeps measurements from each jobs page read.
func readWorkflowSlowestJobs(ctx context.Context, reader JobTimeoutReader, workflow, branch string, spec *ghworkflow.Spec) workflowRunMetrics {
	if ctx.Err() != nil {
		return workflowRunMetrics{budgetExpired: true}
	}
	runs, err := reader.WorkflowCompletedRuns(ctx, workflow, branch)
	if err != nil {
		return workflowRunMetrics{readErr: err.Error(), budgetExpired: ctx.Err() != nil}
	}
	metrics := workflowRunMetrics{slowest: make(map[string]float64)}
	successfulCount := 0
	for i := 0; i < min(len(runs), workflowRunWindow) && successfulCount < maxWorkflowRuns; i++ {
		run := runs[i]
		if run.Conclusion != "success" {
			continue
		}
		successfulCount++
		if ctx.Err() != nil {
			metrics.budgetExpired = true
			break
		}
		readJobTimeoutRun(ctx, reader, run.ID, spec, &metrics)
	}
	return metrics
}

// readJobTimeoutRun adds measurements from one run and records the first read error.
func readJobTimeoutRun(ctx context.Context, reader JobTimeoutReader, runID int64, spec *ghworkflow.Spec, metrics *workflowRunMetrics) {
	if runID == 0 {
		if metrics.readErr == "" {
			metrics.readErr = "run without ID"
		}
		return
	}
	jobs, err := reader.WorkflowRunJobs(ctx, runID)
	if err != nil {
		metrics.budgetExpired = ctx.Err() != nil
		if metrics.readErr == "" {
			metrics.readErr = jobsReadError(err)
		}
		return
	}
	updateSlowestJobs(metrics.slowest, jobs, spec)
}

func jobsReadError(err error) string {
	msg := err.Error()
	if strings.Contains(msg, "read run jobs") {
		return msg
	}
	return "read run jobs: " + msg
}

func updateSlowestJobs(slowest map[string]float64, jobs []WorkflowJobRecord, spec *ghworkflow.Spec) {
	for i := 0; i < len(jobs) && i < maxWorkflowRunJobs; i++ {
		jobRec := jobs[i]
		if jobRec.Conclusion != "success" {
			continue
		}
		dur, ok := parseJobDuration(jobRec.StartedAt, jobRec.CompletedAt)
		if !ok {
			continue
		}
		matchSlowestJob(slowest, jobRec.Name, dur, spec)
	}
}

func matchSlowestJob(slowest map[string]float64, forgeName string, dur float64, spec *ghworkflow.Spec) {
	for jobID, job := range spec.Jobs {
		target := job.Name
		if target == "" {
			target = jobID
		}
		if jobMatches(target, forgeName) {
			if dur > slowest[jobID] {
				slowest[jobID] = dur
			}
		}
	}
}

func jobMatches(target, forgeName string) bool {
	if forgeName == target {
		return true
	}
	targetPrefix := matchJobPrefix(target)
	forgePrefix := matchJobPrefix(forgeName)
	return targetPrefix != "" && targetPrefix == forgePrefix
}

func matchJobPrefix(name string) string {
	if idx := strings.Index(name, "${{"); idx != -1 {
		name = name[:idx]
	}
	if idx := strings.Index(name, " ("); idx != -1 {
		name = name[:idx]
	}
	return strings.TrimSpace(name)
}

func parseJobDuration(startedAt, completedAt string) (float64, bool) {
	if startedAt == "" || completedAt == "" {
		return 0, false
	}
	start, err1 := time.Parse(time.RFC3339, startedAt)
	end, err2 := time.Parse(time.RFC3339, completedAt)
	if err1 != nil || err2 != nil || !end.After(start) {
		return 0, false
	}
	return end.Sub(start).Minutes(), true
}

func workflowJobKeyLines(data []byte) map[string]int {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil
	}
	lines := make(map[string]int)
	if document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return lines
	}
	jobs := util.YAMLMappingValue(document.Content[0], "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		return lines
	}
	for i := 0; i+1 < len(jobs.Content) && i < 2*ghworkflow.MaxJobsPerFile; i += 2 {
		lines[jobs.Content[i].Value] = jobs.Content[i].Line
	}
	return lines
}
