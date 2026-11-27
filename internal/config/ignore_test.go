package config

import "testing"

func TestIgnoreMatcher(t *testing.T) {
	m := NewIgnoreMatcher([]string{
		"# comment line",
		"*.log",
		"generated/",
		"secrets/**/fixtures/*.txt",
		"!important.log",
	})

	if !m.ShouldIgnoreDir(".git") {
		t.Fatal("expected .git directory to be ignored by default")
	}
	if !m.ShouldIgnoreDir("node_modules") {
		t.Fatal("expected node_modules directory to be ignored by default")
	}
	if !m.ShouldIgnoreFile("package-lock.json") {
		t.Fatal("expected package-lock.json to be ignored by default")
	}
	if !m.ShouldIgnoreFile("assets/bundle.min.js") {
		t.Fatal("expected minified js bundle to be ignored by default")
	}
	if !m.ShouldIgnoreFile("debug.log") {
		t.Fatal("expected *.log pattern to ignore debug.log")
	}
	if m.ShouldIgnoreFile("important.log") {
		t.Fatal("expected negated !important.log rule to un-ignore important.log")
	}
	if !m.ShouldIgnoreDir("generated") {
		t.Fatal("expected generated/ rule to ignore generated directory")
	}
	if !m.ShouldIgnoreFile("generated/output.go") {
		t.Fatal("expected generated/ rule to ignore files inside generated/")
	}
	if !m.ShouldIgnoreFile("secrets/v1/fixtures/sample.txt") {
		t.Fatal("expected globstar ** rule to match nested path")
	}
	if m.ShouldIgnoreFile("src/main.go") {
		t.Fatal("expected src/main.go not to be ignored")
	}
}
