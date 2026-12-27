package cavemansource

import "testing"

// Positive: strings are emptied and comments removed, the code and its line breaks stay. Boundary:
// empty text, a comment on the last line, a raw prefix, an escaped quote and a hash inside a string.
func TestPythonCode(t *testing.T) {
	for text, want := range map[string]string{
		"":                              "",
		"import os\n":                   "import os\n",
		"import os  # note\nx = 1\n":    "import os  \nx = 1\n",
		"x = 1 # last":                  "x = 1 ",
		"x = '# no comment'\n":          "x = \"\"\n",
		"x = r'a\\'b' + \"c\"\n":        "x = \"\" + \"\"\n",
		"\"\"\"One\n# two\n\"\"\"\ny\n": "\"\"\ny\n",
	} {
		got, err := PythonCode(text)
		if err != nil || got != want {
			t.Errorf("PythonCode(%q) = %q, %v, want %q", text, got, err, want)
		}
	}
}

// Negative: a string without an end is an error, not a silently shortened text.
func TestPythonCode_Negative_UnterminatedString(t *testing.T) {
	for _, text := range []string{"x = 'open", "\"\"\"open\n\"\""} {
		if got, err := PythonCode(text); err == nil {
			t.Errorf("PythonCode(%q) = %q, want an error", text, got)
		}
	}
}
