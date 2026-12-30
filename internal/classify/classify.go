// Package classify decides what a repository is, once.
//
// Four places used to answer that question independently and disagree. Measured on one copy of
// an adopter's OS image forge on 2026-09-15, the same repository was python-ml by flavor markers,
// app-service by description keywords, framework by adoption markers, and gitops-infra by its
// own declaration -- four answers, no arbitration, and nothing reading the declaration.
//
// The divergence was not a difference of opinion. Where two marker tables both had a rule they
// agreed on all nine overlapping markers; every disagreement came from one table lacking a rule
// the other had, or from a default that looked like a match. So this is one table, written once,
// with the union of the rules and a result that can say it matched nothing.
//
// A flavor (internal/flavor) is not a fifth answer. It names the stack within the archetype
// decided here, and flavor.Resolve picks it only among the flavors implementing that archetype,
// so adoption, flavor apply and the flavor audit agree with this package and with each other.
package classify

import (
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

// Source records what decided a classification. It is part of the result because "the repository
// says so" and "a file called go.mod exists" are not the same claim, and a caller that cannot
// tell them apart will overwrite the first with the second.
type Source string

const (
	// SourceDeclared is the repository's own .standards.yaml. It outranks every guess.
	SourceDeclared Source = "declared"
	// SourceExplicit is an operator-supplied profile, such as an --profile flag.
	SourceExplicit Source = "explicit"
	// SourceMarkers is a file present in the working tree.
	SourceMarkers Source = "markers"
	// SourceMetadata is remote repository language and description text, used where no working
	// tree is available. It is the weakest evidence: it reads prose.
	SourceMetadata Source = "metadata"
	// SourceNone means nothing matched. It is a representable answer rather than a default,
	// because "no profile fits this repository" is information the caller needs.
	SourceNone Source = "none"
)

// Result is one classification and the evidence behind it.
type Result struct {
	Archetype string
	Source    Source
}

// Matched reports whether anything actually decided this result.
func (r Result) Matched() bool {
	return r.Source != SourceNone && r.Archetype != ""
}

// FallbackArchetype is what callers that must name something use when nothing matched. It is
// exported so the substitution is visible at the call site rather than buried in a detector.
const FallbackArchetype = "template-seed"

// Or returns the archetype, or the given replacement when nothing matched.
func (r Result) Or(replacement string) string {
	if r.Matched() {
		return r.Archetype
	}
	return replacement
}

// maxRules bounds the table scan (HISS-02).
const maxRules = 32

// maxMarkers bounds one rule's marker scan (HISS-02).
const maxMarkers = 16

// kernelConfigFragments marks a kernel forge: the os-image archetype names kernels,
// initramfs and UKIs beside disk images (.config/archetypes/os-image.yaml), and a forge that
// builds a kernel keeps its Kconfig fragments, merged onto a base configuration, under kconfig/
// with no Packer template or mkosi.conf to mark it (#615). The first character may not be a dot:
// Go's "*" matches a leading dot, and kconfig/.config is the file Kconfig itself writes, not a
// fragment anyone declared. As with every glob marker, an empty kconfig/ matches nothing.
const kernelConfigFragments = "kconfig/[^.]*.config"

// rule maps the presence of any one marker to an archetype, or, for a rule with groups, the
// presence of markers from at least minGroups of them.
type rule struct {
	markers   []string
	archetype string
	groups    [][]string
	minGroups int
}

// maxInfraMarkerDepth is how many directory levels below the root an infrastructure marker is
// looked for (HISS-02): a cluster repository keeps its charts, roles and modules in
// subdirectories (charts/<name>/Chart.yaml), so a root-only probe missed them (#1074).
const maxInfraMarkerDepth = 3

// infraGroupsForGitOps is how many kinds of infrastructure a repository must hold to be a GitOps
// and infrastructure repository. One kind alone is a helper of something else: an image forge
// may keep a Terraform test environment, an application its Helm chart.
const infraGroupsForGitOps = 2

// infraMarkerGroups lists the kinds of infrastructure as code, each as the markers of one tool
// at the root and up to maxInfraMarkerDepth levels below it: Terraform modules, Ansible
// configuration and roles, Helm charts and helmfiles, and Kustomize overlays.
func infraMarkerGroups() [][]string {
	return [][]string{
		atDepths("*.tf"),
		atDepths("ansible.cfg", "roles/*/tasks/main.yml"),
		atDepths("Chart.yaml", "helmfile.yaml"),
		atDepths("kustomization.yaml"),
	}
}

// atDepths returns each marker at the root and below one to maxInfraMarkerDepth directories.
func atDepths(markers ...string) []string {
	out := make([]string, 0, len(markers)*(maxInfraMarkerDepth+1))
	for depth := 0; depth <= maxInfraMarkerDepth; depth++ {
		for _, marker := range markers {
			out = append(out, strings.Repeat("*/", depth)+marker)
		}
	}
	return out
}

// rules is the single ordered marker table, most specific first.
//
// The order is the one thing two tables genuinely disagreed about, so it is stated here with its
// reasoning rather than left implicit. A repository holding several markers is classified by the
// most specific one present: an agent harness or a Helm chart says what the repository is *for*,
// while a Dockerfile says only that it ships in a container, which is true of nearly everything.
// Dockerfile is therefore last, exactly where the adoption table already had it.
func rules() []rule {
	return []rule{
		{markers: []string{"harness.json"}, archetype: "framework"},
		// A repository is classified by what it deploys, not by one build helper. Two kinds
		// of infrastructure as code (Terraform, Ansible, Helm, Kustomize) make it a GitOps and
		// infrastructure repository, ahead of the image forge: a cluster repository that keeps
		// one Packer template for its node image was classified os-image and got that policy
		// and a .clang-tidy it has no use for (#1074).
		{archetype: "gitops-infra", groups: infraMarkerGroups(), minGroups: infraGroupsForGitOps},
		// An image forge is known by what it builds, and its Go, Python and shell content is
		// the tooling that builds it. Ahead of go.mod for that reason: an adopter's OS image forge
		// has a go.mod for its CLI and was classified framework by it, which described the tool
		// rather than the product.
		{markers: []string{"packer/*.pkr.hcl", "mkosi.conf", "build/mkosi.conf", kernelConfigFragments}, archetype: "os-image"},
		{markers: []string{"Chart.yaml", "kustomization.yaml", "helmfile.yaml"}, archetype: "container-image"},
		{markers: []string{"meson.build", "core/meson.build", "libvmaf/meson.build", "CMakeLists.txt"}, archetype: "native-gpu-systems"},
		{markers: []string{"Cargo.toml"}, archetype: "native-gpu-systems"},
		{markers: []string{"go.mod"}, archetype: "framework"},
		{markers: []string{"pubspec.yaml", "pom.xml", "build.gradle", "build.gradle.kts"}, archetype: "app-service"},
		{markers: []string{"package.json"}, archetype: "app-service"},
		{markers: []string{"pyproject.toml", "requirements.txt"}, archetype: "app-service"},
		{markers: []string{"Dockerfile"}, archetype: "container-image"},
	}
}

// ByMarkers classifies a working tree. An empty repoPath matches nothing rather than probing the
// process working directory, which would classify whatever happened to be current.
func ByMarkers(repoPath string) Result {
	if strings.TrimSpace(repoPath) == "" {
		return Result{Source: SourceNone}
	}
	table := rules()
	for i := 0; i < len(table) && i < maxRules; i++ {
		if ruleMatches(repoPath, table[i]) {
			return Result{Archetype: table[i].archetype, Source: SourceMarkers}
		}
	}
	return Result{Source: SourceNone}
}

// ruleMatches reports whether any of the rule's markers is present, or for a rule with groups,
// whether markers of at least minGroups groups are.
func ruleMatches(repoPath string, r rule) bool {
	if len(r.groups) == 0 {
		return util.AnyMarkerExists(repoPath, r.markers)
	}
	present := 0
	for i := 0; i < len(r.groups) && i < maxRules; i++ {
		if util.AnyMarkerExists(repoPath, r.groups[i]) {
			present++
		}
	}
	return present >= r.minGroups
}

// HasMarkerOf reports whether the working tree holds any marker the table maps to archetype,
// whatever the more specific rules ahead of it say. A flavor whose detection is exactly its
// archetype's markers calls this rather than restating them: os-image once kept its own copy of
// this rule's list, and the two had to be widened together to recognise a kernel forge (#615).
// An empty repoPath matches nothing, as in ByMarkers.
func HasMarkerOf(repoPath, archetype string) bool {
	if strings.TrimSpace(repoPath) == "" {
		return false
	}
	table := rules()
	for i := 0; i < len(table) && i < maxRules; i++ {
		if table[i].archetype == archetype && ruleMatches(repoPath, table[i]) {
			return true
		}
	}
	return false
}

// ArchetypeFor returns the archetype a marker implies, so other packages can check their own
// detection against this table instead of restating it.
func ArchetypeFor(marker string) (string, bool) {
	table := rules()
	for i := 0; i < len(table) && i < maxRules; i++ {
		for j := 0; j < len(table[i].markers) && j < maxMarkers; j++ {
			if table[i].markers[j] == marker {
				return table[i].archetype, true
			}
		}
	}
	return "", false
}

// FromDeclaration classifies from a repository's declared profiles. The first declared profile is
// the primary one; additional profiles layer on top of it and do not change what the repository
// fundamentally is.
func FromDeclaration(profiles []string) Result {
	for i := 0; i < len(profiles) && i < maxRules; i++ {
		if declared := strings.TrimSpace(profiles[i]); declared != "" {
			return Result{Archetype: declared, Source: SourceDeclared}
		}
	}
	return Result{Source: SourceNone}
}

// Explicit classifies from an operator-supplied profile.
func Explicit(profile string) Result {
	if trimmed := strings.TrimSpace(profile); trimmed != "" {
		return Result{Archetype: trimmed, Source: SourceExplicit}
	}
	return Result{Source: SourceNone}
}

// metadataRule maps remote repository metadata to an archetype.
type metadataRule struct {
	keywords  []string
	languages []string
	archetype string
}

// metadataRules classifies where there is no working tree to inspect, from a repository's
// language and description. It is deliberately the weakest evidence in the precedence chain.
//
// The word "kernel" is absent on purpose. It used to map to native-gpu-systems as a bare
// substring, which classified an adopter's Linux kernel build forge as a
// GPU compute engine. A genuine GPU repository still matches on gpu, vulkan, cuda or sycl, so
// the ambiguous term bought nothing and cost a wrong answer.
func metadataRules() []metadataRule {
	return []metadataRule{
		{keywords: []string{"gpu", "vulkan", "ffmpeg", "sycl", "cuda"}, archetype: "native-gpu-systems"},
		{keywords: []string{"kubernetes", "argocd", "terraform", "gitops", "helm"}, archetype: "gitops-infra"},
		{keywords: []string{"framework", "composable"}, archetype: "framework"},
		{keywords: []string{"client", "sdk", "modules"}, archetype: "library-client"},
		{keywords: []string{"static", "pages"}, languages: []string{"astro"}, archetype: "pages-site"},
		{languages: []string{"rust", "go", "python", "typescript", "dart", "flutter", "java", "kotlin"}, archetype: "app-service"},
	}
}

// ByMetadata classifies from a repository's language and description.
func ByMetadata(language, description string) Result {
	words := descriptionWords(description)
	lowerLang := strings.ToLower(strings.TrimSpace(language))
	table := metadataRules()
	for i := 0; i < len(table) && i < maxRules; i++ {
		if metadataMatches(table[i], words, lowerLang) {
			return Result{Archetype: table[i].archetype, Source: SourceMetadata}
		}
	}
	return Result{Source: SourceNone}
}

// metadataMatches reports whether one rule applies to the words and language.
func metadataMatches(r metadataRule, words map[string]struct{}, lowerLang string) bool {
	for i := 0; i < len(r.keywords) && i < maxMarkers; i++ {
		if _, ok := words[r.keywords[i]]; ok {
			return true
		}
	}
	for i := 0; i < len(r.languages) && i < maxMarkers; i++ {
		if lowerLang == r.languages[i] {
			return true
		}
	}
	return false
}

// maxDescriptionWords bounds the description scan (HISS-02).
const maxDescriptionWords = 512

// descriptionWords splits a description into lower-cased words.
//
// Whole words, not substrings. Substring matching made every rule fire on any longer word that
// happened to contain it, which is how a description mentioning the Linux kernel matched a GPU
// rule. Splitting on anything that is not a letter or digit also means hyphenated and punctuated
// text is matched the way a reader would read it.
func descriptionWords(description string) map[string]struct{} {
	fields := strings.FieldsFunc(strings.ToLower(description), func(r rune) bool {
		return !isWordRune(r)
	})
	words := make(map[string]struct{}, len(fields))
	for i := 0; i < len(fields) && i < maxDescriptionWords; i++ {
		words[fields[i]] = struct{}{}
	}
	return words
}

// isWordRune reports whether r can appear inside a matched word.
func isWordRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
}

// Resolve applies the precedence the engine was missing: what the repository declares outranks
// what an operator passes, which outranks what the working tree looks like, which outranks what
// the description says. The first matched candidate wins; if none match, the result says so.
func Resolve(candidates ...Result) Result {
	for i := 0; i < len(candidates) && i < maxRules; i++ {
		if candidates[i].Matched() {
			return candidates[i]
		}
	}
	return Result{Source: SourceNone}
}
