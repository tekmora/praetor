// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package supplychain

import (
	"regexp"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

var (
	// digestPinPattern matches a valid sha256 digest suffix on a container image reference.
	digestPinPattern = regexp.MustCompile(`@sha256:[0-9a-f]{64}(?:$|\s)`)

	// substitutionTokenPattern matches "@NAME@" substitution tokens filled at deploy time.
	substitutionTokenPattern = regexp.MustCompile(`@[A-Za-z_][A-Za-z0-9_]*@`)

	// ociRepoPattern matches a lowercase OCI repository path ("library/golang", "org/runner").
	ociRepoPattern = regexp.MustCompile(`^[a-z0-9]+(?:[._/-][a-z0-9]+)*$`)

	// ociTagPattern matches an OCI tag token ("1.4.2", "latest", "1.27-alpine").
	ociTagPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
)

// newImageRefFinding constructs an ImageRefFinding for an unpinned or unresolvable image reference.
func newImageRefFinding(file string, line int, ref string, unresolvable bool) ImageRefFinding {
	trimmed := strings.TrimSpace(ref)
	return ImageRefFinding{
		File:         util.NormalizeSlashes(file),
		Line:         line,
		Reference:    trimmed,
		RuleID:       ImageRefRuleID,
		Fingerprint:  ImageRefFingerprint(file, trimmed),
		Unresolvable: unresolvable,
	}
}

// hasDigestPin reports whether the container image reference includes a valid sha256 digest pin.
func hasDigestPin(ref string) bool {
	return digestPinPattern.MatchString(strings.TrimSpace(ref))
}

// isUnresolvableImageRef reports whether the reference contains template variables or deployment substitution tokens.
func isUnresolvableImageRef(ref string) bool {
	return strings.Contains(ref, "$") || strings.Contains(ref, "{{") || substitutionTokenPattern.MatchString(ref)
}

// isInvalidRegistryHost reports whether the reference targets an RFC 2606 reserved .invalid domain.
func isInvalidRegistryHost(ref string) bool {
	trimmed := strings.TrimPrefix(strings.TrimSpace(ref), "docker://")
	host, _, ok := strings.Cut(trimmed, "/")
	if !ok {
		return false
	}
	hostname, port, hasPort := strings.Cut(host, ":")
	if (hasPort && !isNumericPort(port)) || !isHostnameToken(hostname) {
		return false
	}
	lower := strings.ToLower(hostname)
	return lower == "invalid" || strings.HasSuffix(lower, ".invalid")
}

// appendImageRefFinding validates ref and appends a finding if the image is unpinned and not in an invalid host domain.
func appendImageRefFinding(findings []ImageRefFinding, file string, line int, ref string) []ImageRefFinding {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" || isInvalidRegistryHost(trimmed) || hasDigestPin(trimmed) {
		return findings
	}
	return append(findings, newImageRefFinding(file, line, trimmed, isUnresolvableImageRef(trimmed)))
}

// isUnpinnedQualifiedImageLiteral reports whether lit is a fully qualified container image
// reference ("<registry-host>/<repo>:<tag>") lacking an @sha256: digest pin. Plain host:port
// values without "/<repo>:<tag>" never match, and neither does "localhost/<repo>:<tag>": podman build
// gives that name to an image without a registry (podman-build(1), --tag), so a literal of it names an
// image of the machine, which has no digest to pin. Where a file has an image pulled, as a workflow, a
// manifest or a FROM line does, the same name asks a registry on port 443 and appendImageRefFinding flags it.
func isUnpinnedQualifiedImageLiteral(lit string) bool {
	if lit == "" || strings.ContainsAny(lit, " \t\r\n") || strings.Contains(lit, "://") {
		return false
	}
	host, rest, ok := strings.Cut(lit, "/")
	if !ok || !isRegistryHost(host) || isInvalidRegistryHost(lit) || hasDigestPin(rest) {
		return false
	}
	repo, tag, hasTag := strings.Cut(rest, ":")
	if !hasTag {
		return false
	}
	return ociRepoPattern.MatchString(repo) && ociTagPattern.MatchString(tag)
}

// isRegistryHost reports whether host conforms to a container registry hostname or host:port address.
func isRegistryHost(host string) bool {
	if host == "" {
		return false
	}
	hostname, port, hasPort := strings.Cut(host, ":")
	if hasPort && !isNumericPort(port) {
		return false
	}
	if !isHostnameToken(hostname) {
		return false
	}
	return strings.Contains(hostname, ".") || hasPort
}

// isNumericPort reports whether port consists of 1 to 5 decimal digit characters.
func isNumericPort(port string) bool {
	if len(port) == 0 || len(port) > 5 {
		return false
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	return true
}

// isHostnameToken reports whether h is a syntactically valid hostname token.
func isHostnameToken(h string) bool {
	if len(h) == 0 || h[0] == '.' || h[0] == '-' || h[len(h)-1] == '.' || h[len(h)-1] == '-' {
		return false
	}
	for i := 0; i < len(h) && i < maxLineLiterals; i++ {
		if !isHostnameByte(h[i]) {
			return false
		}
	}
	return true
}

// isHostnameByte reports whether byte c is an alphanumeric character, dot, or hyphen.
func isHostnameByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-'
}
