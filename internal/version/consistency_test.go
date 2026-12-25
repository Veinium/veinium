package version

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// repoPath is where the source is published. The module path must equal it, so that
// "go install github.com/Veinium/veinium/cmd/...@version" and outside imports resolve.
const repoPath = "github.com/Veinium/veinium"

func readRoot(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(b)
}

// TestModulePathMatchesRepository fails when go.mod names another module path than the public repository.
func TestModulePathMatchesRepository(t *testing.T) {
	m := regexp.MustCompile(`(?m)^module\s+(\S+)\s*$`).FindStringSubmatch(readRoot(t, "go.mod"))
	if m == nil {
		t.Fatal("go.mod has no module line")
	}
	if m[1] != repoPath {
		t.Fatalf("go.mod module path is %q, want %q", m[1], repoPath)
	}
}

// TestDocumentedGoVersionMatchesGoMod fails when a document states another minimum Go version than go.mod requires.
func TestDocumentedGoVersionMatchesGoMod(t *testing.T) {
	m := regexp.MustCompile(`(?m)^go\s+(\d+\.\d+(?:\.\d+)?)\s*$`).FindStringSubmatch(readRoot(t, "go.mod"))
	if m == nil {
		t.Fatal("go.mod has no go line")
	}
	want := m[1]
	docs := map[string]string{
		"README.md":       "Go " + want + " or newer",
		"README.fr.md":    "Go " + want + " ou plus récent",
		"CONTRIBUTING.md": "Go " + want + " or newer",
	}
	for name, phrase := range docs {
		if !strings.Contains(readRoot(t, name), phrase) {
			t.Errorf("%s does not state %q (go.mod requires go %s)", name, phrase, want)
		}
	}
}
