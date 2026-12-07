// Package docs holds no code: its test keeps the Go snippets in
// integration.md the same as the examples they are copied from.
package docs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// marker precedes each Go snippet in the guide and names its source file,
// relative to the repository root.
const marker = "<!-- snippet: "

// lines splits s into lines with indentation and blank lines dropped, so a
// snippet may be indented differently from its source.
func lines(s string) []string {
	var out []string
	for l := range strings.SplitSeq(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// contains reports whether part appears in whole as a run of adjacent lines.
func contains(whole, part []string) bool {
	for i := 0; i+len(part) <= len(whole); i++ {
		match := true
		for j := range part {
			if whole[i+j] != part[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// TestIntegrationSnippets fails if a Go snippet in integration.md isn't
// found, line for line, in the example file its marker names. Those files
// are compiled and run by go test, so every snippet in the guide is too.
func TestIntegrationSnippets(t *testing.T) {
	doc, err := os.ReadFile("integration.md")
	if err != nil {
		t.Fatal(err)
	}
	sources := map[string][]string{}
	var source string // the file the last marker named
	var snippet []string
	var in, other bool // inside a Go fence, or a fence of another language
	var opened, checked int
	for i, l := range strings.Split(string(doc), "\n") {
		l = strings.TrimSuffix(l, "\r") // a CRLF checkout
		trimmed := strings.TrimSpace(l)
		fence := strings.HasPrefix(trimmed, "```")
		switch {
		case other:
			other = !fence
		case in && fence:
			in = false
			part := lines(strings.Join(snippet, "\n"))
			if len(part) == 0 {
				t.Errorf("integration.md:%d: an empty snippet", i+1)
			} else if !contains(sources[source], part) {
				t.Errorf("integration.md:%d: snippet isn't in %s:\n%s", i+1, source, strings.Join(snippet, "\n"))
			}
			checked++
			source, snippet = "", nil
		case in:
			snippet = append(snippet, l)
		case strings.HasPrefix(trimmed, "~~~"):
			t.Fatalf("integration.md:%d: a ~~~ fence, which this test doesn't read: use ```", i+1)
		case fence && l != trimmed:
			t.Fatalf("integration.md:%d: an indented fence, which this test doesn't read", i+1)
		case fence && strings.TrimSpace(strings.TrimPrefix(l, "```")) != "go":
			if source != "" {
				t.Fatalf("integration.md:%d: a marker for %s above a fence that isn't Go", i+1, source)
			}
			other, opened = true, i+1
		case fence:
			if source == "" {
				t.Fatalf("integration.md:%d: a Go snippet with no %q line before it", i+1, marker)
			}
			in, opened = true, i+1
		case strings.HasPrefix(l, marker):
			source = strings.TrimSuffix(strings.TrimPrefix(l, marker), " -->")
			if !strings.HasSuffix(source, "_test.go") {
				t.Fatalf("integration.md:%d: %s isn't a test file, so nothing runs it", i+1, source)
			}
			if _, ok := sources[source]; !ok {
				b, err := os.ReadFile(filepath.Join("..", filepath.FromSlash(source)))
				if err != nil {
					t.Fatalf("integration.md:%d: %v", i+1, err)
				}
				sources[source] = lines(string(b))
			}
		case trimmed != "":
			source = "" // a marker must sit right above its snippet
		}
	}
	if in || other {
		t.Fatalf("integration.md:%d: this fence is never closed, so what follows it wasn't checked", opened)
	}
	if checked == 0 {
		t.Fatal("no snippets found")
	}
}
