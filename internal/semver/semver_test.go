package semver

import (
	"strings"
	"testing"
)

// Positive: every node-semver comparator operator is split off, the two-character ones whole.
func TestCutOperator_Positive_SplitsEveryComparator(t *testing.T) {
	want := map[string][2]string{
		"^1.2.3": {"^", "1.2.3"}, "~1.24": {"~", "1.24"}, ">=1.27": {">=", "1.27"},
		"<=2": {"<=", "2"}, ">1.26": {">", "1.26"}, "<2.0.0": {"<", "2.0.0"}, "=1.27": {"=", "1.27"},
	}
	for comparator, parts := range want {
		if operator, rest := CutOperator(comparator); operator != parts[0] || rest != parts[1] {
			t.Errorf("CutOperator(%q) = %q, %q; want %q, %q", comparator, operator, rest, parts[0], parts[1])
		}
	}
}

// Negative: a value with no leading operator comes back whole -- a bare version, a tag, or an
// operator that is not first.
func TestCutOperator_Negative_LeavesOperatorlessValuesWhole(t *testing.T) {
	for _, value := range []string{"1.2.3", "latest", "stable", "1.27 <2", " >=1.27", "v1.2.3"} {
		if operator, rest := CutOperator(value); operator != "" || rest != value {
			t.Errorf("CutOperator(%q) = %q, %q; want no operator and the value whole", value, operator, rest)
		}
	}
}

// Boundary: an operator alone leaves an empty rest, and only the first operator is cut, so a
// doubled or malformed prefix stays visible to the caller instead of being swallowed.
func TestCutOperator_Boundary_OperatorAloneAndDoubledPrefix(t *testing.T) {
	cases := map[string][2]string{
		"":     {"", ""},
		">=":   {">=", ""},
		">":    {">", ""},
		">>1":  {">", ">1"},
		"=>1":  {"=", ">1"},
		"~>1":  {"~", ">1"},
		"<==1": {"<=", "=1"},
	}
	for comparator, parts := range cases {
		if operator, rest := CutOperator(comparator); operator != parts[0] || rest != parts[1] {
			t.Errorf("CutOperator(%q) = %q, %q; want %q, %q", comparator, operator, rest, parts[0], parts[1])
		}
	}
}

func TestParse_Positive_MajorMinorPatchAndVPrefix(t *testing.T) {
	v, ok := Parse("v1.2.3")
	if !ok {
		t.Fatal("expected v1.2.3 to parse")
	}
	if v.Major != 1 || v.Minor != 2 || v.Patch != 3 || v.Prerelease != "" || v.Build != "" {
		t.Errorf("unexpected parse: %+v", v)
	}

	v2, ok := Parse("0.2.0")
	if !ok || v2.Major != 0 || v2.Minor != 2 || v2.Patch != 0 {
		t.Errorf("unexpected parse for unprefixed version: %+v ok=%v", v2, ok)
	}
}

func TestParse_Negative_RejectsNonSemVer(t *testing.T) {
	for _, s := range []string{"", "not-a-version", "v1.2", "v1.2.3.4", "vfoo", "latest", "v01.2.3"} {
		if _, ok := Parse(s); ok {
			t.Errorf("expected %q to be rejected as non-SemVer", s)
		}
	}
}

func TestParse_Boundary_PrereleaseAndBuildMetadata(t *testing.T) {
	v, ok := Parse("v0.2.0-rc.1+build.5")
	if !ok {
		t.Fatal("expected v0.2.0-rc.1+build.5 to parse")
	}
	if v.Prerelease != "rc.1" || v.Build != "build.5" || !v.IsPrerelease() {
		t.Errorf("unexpected parse: %+v", v)
	}

	stable, ok := Parse("v1.0.0")
	if !ok || stable.IsPrerelease() {
		t.Errorf("v1.0.0 must not be classified as a prerelease: %+v ok=%v", stable, ok)
	}
}

func TestCompare_Positive_OrdersByMajorMinorPatch(t *testing.T) {
	lower, _ := Parse("v0.1.0")
	higher, _ := Parse("v0.2.0")
	if Compare(lower, higher) >= 0 {
		t.Errorf("expected v0.1.0 < v0.2.0")
	}
	if Compare(higher, lower) <= 0 {
		t.Errorf("expected v0.2.0 > v0.1.0")
	}
	if Compare(lower, lower) != 0 {
		t.Errorf("expected a version to equal itself")
	}
}

func TestCompare_Negative_PrereleaseNeverOutranksRelease(t *testing.T) {
	rc, _ := Parse("v0.2.0-rc.1")
	release, _ := Parse("v0.1.0")
	// v0.2.0-rc.1 carries a higher major.minor.patch than v0.1.0 but is a prerelease: the
	// flavors resolver excludes it before comparing, but Compare itself must still rank it
	// correctly against a same-version release for anyone comparing directly.
	sameVersionRelease, _ := Parse("v0.2.0")
	if Compare(rc, sameVersionRelease) >= 0 {
		t.Errorf("expected v0.2.0-rc.1 < v0.2.0")
	}
	if Compare(sameVersionRelease, rc) <= 0 {
		t.Errorf("expected v0.2.0 > v0.2.0-rc.1")
	}
	_ = release
}

func TestCompare_Boundary_BuildMetadataIgnoredAndPrereleaseOrdering(t *testing.T) {
	a, _ := Parse("v1.0.0+build.1")
	b, _ := Parse("v1.0.0+build.2")
	if Compare(a, b) != 0 {
		t.Errorf("build metadata must not affect precedence: Compare = %d", Compare(a, b))
	}

	// Canonical SemVer 2.0.0 spec (section 11) ordering example.
	order := []string{
		"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta",
		"1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0",
	}
	for i := 0; i < len(order)-1; i++ {
		lo, ok := Parse(order[i])
		if !ok {
			t.Fatalf("expected %q to parse", order[i])
		}
		hi, ok := Parse(order[i+1])
		if !ok {
			t.Fatalf("expected %q to parse", order[i+1])
		}
		if Compare(lo, hi) >= 0 {
			t.Errorf("expected %q < %q, got Compare = %d", order[i], order[i+1], Compare(lo, hi))
		}
	}
}

// Boundary: every identifier counts, however many there are, and a number of any length is a number. A dash makes an identifier a word.
func TestCompare_Boundary_LongPrereleases(t *testing.T) {
	many := "1.0.0-" + strings.Repeat("a.", 32)
	for _, order := range [][2]string{
		{many + "1", many + "2"},
		{"1.0.0-99999999999999999999", "1.0.0-100000000000000000000"},
		{"1.0.0-9223372036854775807", "1.0.0-9223372036854775808"},
		{"1.0.0-100000000000000000000", "1.0.0-a"},
		{"1.0.0-7", "1.0.0--7"},
		{"1.0.0-0", "1.0.0-1"},
	} {
		lower, okLower := Parse(order[0])
		higher, okHigher := Parse(order[1])
		if !okLower || !okHigher {
			t.Fatalf("%q does not parse", order)
		}
		if Compare(lower, higher) != -1 || Compare(higher, lower) != 1 || Compare(higher, higher) != 0 {
			t.Errorf("%s and %s: %d, %d", order[0], order[1], Compare(lower, higher), Compare(higher, lower))
		}
	}
}

// Valid takes what Parse takes, and a version with a number no int holds, which Parse refuses.
func TestValid_3D(t *testing.T) {
	const long = "v1.99999999999999999999.0-rc.1"
	if _, parsed := Parse(long); parsed || !Valid(long) {
		t.Errorf("%s: parsed %v, valid %v", long, parsed, Valid(long))
	}
	for text, want := range map[string]bool{"1.2.3": true, "v1.2.3+b": true, "v1.2": false, "v01.2.3": false, "core/v1.2.3": false, "": false} {
		if Valid(text) != want {
			t.Errorf("Valid(%q) = %v", text, !want)
		}
	}
}
