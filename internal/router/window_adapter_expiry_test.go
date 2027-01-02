package router

import (
	"runtime/debug"
	"testing"
)

const epitropModule = "github.com/tekmora/epitrop"

// nullRecordsProducer is the last epitrop release known to marshal empty snapshot records as null,
// which normalizeSkippedRecords adapts (CodeRabbit review 6106216797 on PR 2074).
const nullRecordsProducer = "v0.3.0-rc.1"

// TestNullRecordsAdapterExpiresWithTheProducer keeps the null-records adapter from outliving the
// producer fix: a pin past nullRecordsProducer fails until someone checks the new release.
func TestNullRecordsAdapterExpiresWithTheProducer(t *testing.T) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("test binary carries no build info")
	}
	version, found := epitropVersion(info)
	if !found {
		t.Fatalf("%s is not a dependency of the test binary", epitropModule)
	}
	if version != nullRecordsProducer {
		t.Fatalf("epitrop pinned at %s, not %s: if the new release writes \"records\": [] for zero records, "+
			"remove normalizeSkippedRecords and this test; otherwise move nullRecordsProducer to %s",
			version, nullRecordsProducer, version)
	}
}

// epitropVersion returns the epitrop version the build resolved, following a replace directive.
func epitropVersion(info *debug.BuildInfo) (string, bool) {
	for _, dep := range info.Deps {
		if dep == nil || dep.Path != epitropModule {
			continue
		}
		if dep.Replace != nil {
			return dep.Replace.Version, true
		}
		return dep.Version, true
	}
	return "", false
}

// TestEpitropVersionLookup covers a present, an absent and a replaced epitrop dependency.
func TestEpitropVersionLookup(t *testing.T) {
	cases := []struct {
		name    string
		deps    []*debug.Module
		version string
		found   bool
	}{
		{"present", []*debug.Module{{Path: epitropModule, Version: "v0.3.0-rc.1"}}, "v0.3.0-rc.1", true},
		{"absent", []*debug.Module{{Path: "example.org/other", Version: "v1.0.0"}}, "", false},
		{"replaced", []*debug.Module{{Path: epitropModule, Version: "v0.3.0-rc.1",
			Replace: &debug.Module{Path: epitropModule, Version: "v0.3.0-rc.2"}}}, "v0.3.0-rc.2", true},
		{"nil entry skipped", []*debug.Module{nil, {Path: epitropModule, Version: "v0.2.0"}}, "v0.2.0", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			version, found := epitropVersion(&debug.BuildInfo{Deps: tc.deps})
			if version != tc.version || found != tc.found {
				t.Fatalf("epitropVersion = %q, %t; want %q, %t", version, found, tc.version, tc.found)
			}
		})
	}
}
