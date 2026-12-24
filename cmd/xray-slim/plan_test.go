package main

import (
	"bytes"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestPlan_Shape(t *testing.T) {
	for flavor, plan := range flavors {
		t.Run(flavor, func(t *testing.T) { checkPlanShape(t, plan) })
	}
}

func checkPlanShape(t *testing.T, plan []step) {
	names := map[string]bool{}
	removed := map[string]string{}
	for _, st := range plan {
		if st.Name == "" || st.Why == "" {
			t.Errorf("step %+v needs a name and a reason", st.Name)
		}
		if names[st.Name] {
			t.Errorf("duplicate step name %q", st.Name)
		}
		names[st.Name] = true
		if len(st.Prune)+len(st.Remove)+len(st.Write) == 0 {
			t.Errorf("step %s does nothing", st.Name)
		}

		check := func(rel string) {
			t.Helper()
			if rel == "" || filepath.IsAbs(rel) || strings.Contains(rel, `\`) || strings.Contains(rel, "..") || !strings.HasSuffix(rel, ".go") {
				t.Errorf("step %s: %q must be a relative, slash-separated .go path inside the checkout", st.Name, rel)
			}
		}
		for _, fp := range st.Prune {
			check(fp.File)
			if fp.Ops.size() == 0 {
				t.Errorf("step %s: %s has no needles", st.Name, fp.File)
			}
			if by, gone := removed[fp.File]; gone {
				t.Errorf("step %s prunes %s, which step %s already removed", st.Name, fp.File, by)
			}
			for kind, needles := range map[string][]string{
				"decl": fp.Ops.Decl, "field": fp.Ops.Field, "if": fp.Ops.If, "else": fp.Ops.Else, "stmt": fp.Ops.Stmt,
				"case": fp.Ops.Case, "key": fp.Ops.Key, "elem": fp.Ops.Elem, "import": fp.Ops.Import, "rename": slices.Sorted(maps.Keys(fp.Ops.Rename)),
			} {
				seen := map[string]bool{}
				for _, n := range needles {
					if n == "" {
						t.Errorf("step %s: %s has an empty %s needle", st.Name, fp.File, kind)
					}
					if seen[n] {
						t.Errorf("step %s: %s lists the %s needle %q twice", st.Name, fp.File, kind, n)
					}
					seen[n] = true
				}
			}
			for from, to := range fp.Ops.Rename {
				if !token.IsIdentifier(to) || strings.HasSuffix("."+from, "."+to) {
					t.Errorf("step %s: %s renames %q to %q, want another plain name", st.Name, fp.File, from, to)
				}
			}
		}
		for _, rel := range st.Remove {
			check(rel)
			if by, dup := removed[rel]; dup {
				t.Errorf("%s is removed by step %s and again by %s", rel, by, st.Name)
			}
			removed[rel] = st.Name
		}
		for _, w := range st.Write {
			check(w.File)
			if _, err := parser.ParseFile(token.NewFileSet(), w.File, w.Content, parser.AllErrors); err != nil {
				t.Errorf("step %s: replacement for %s does not parse: %v", st.Name, w.File, err)
			}
		}
	}
}

// The plan is written against one upstream layout. Bumping the pinned core
// without looking at it would publish a lite build nobody checked, so the pin
// and the plan move together: re-run the "Xray-core lite check" workflow, fix
// plan.go if it complains, then bump planTag.
func TestPlanTag_MatchesTheCorePin(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "packaging", "xray-core", "version"))
	if err != nil {
		t.Fatal(err)
	}
	pin := strings.TrimSpace(string(data))
	if pin != planTag {
		t.Errorf("packaging/xray-core/version is %s but cmd/xray-slim/plan.go is written for %s: "+
			"run the lite check workflow on the new tag, adapt the plan if it reports drift, then bump planTag", pin, planTag)
	}
}

// The superlite plan is the lite one plus more cuts, never a tree of its own:
// a fix to a lite step reaches both.
func TestPlans_SuperliteExtendsLite(t *testing.T) {
	lite, superlite := flavors["lite"], flavors["superlite"]
	if len(superlite) <= len(lite) {
		t.Fatalf("superlite has %d steps, lite %d", len(superlite), len(lite))
	}
	for i, st := range lite {
		if superlite[i].Name != st.Name {
			t.Errorf("step %d is %q in superlite and %q in lite", i, superlite[i].Name, st.Name)
		}
	}
}

// ---- applyPlan on a throwaway tree ----------------------------------------

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func read(t *testing.T, root, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const fixtureA = "package a\n\nfunc Keep() {}\nfunc Gone() {}\n"

func TestApplyPlan_PrunesRemovesWritesAndListsTouched(t *testing.T) {
	root := writeTree(t, map[string]string{
		"a/a.go":     fixtureA,
		"a/dead.go":  "package a\n",
		"b/stub.go":  "package b\n\nfunc Real() {}\n",
		"b/other.go": "package b\n",
	})
	p := []step{{
		Name:   "one",
		Prune:  []filePrune{{File: "a/a.go", Ops: pruneOps{Decl: []string{"Gone"}}}},
		Remove: []string{"a/dead.go"},
		Write:  []fileWrite{{File: "b/stub.go", Content: "package b\n\nfunc Stub() {}\n"}, {File: "c/new.go", Content: "package c\n"}},
	}}
	var log bytes.Buffer
	files, err := applyPlan(root, p, &log)
	if err != nil {
		t.Fatalf("applyPlan: %v", err)
	}
	if got := read(t, root, "a/a.go"); strings.Contains(got, "Gone") || !strings.Contains(got, "Keep") {
		t.Errorf("a/a.go = %q", got)
	}
	if _, err := os.Stat(filepath.Join(root, "a", "dead.go")); !os.IsNotExist(err) {
		t.Errorf("a/dead.go should be removed (stat err %v)", err)
	}
	if got := read(t, root, "b/stub.go"); !strings.Contains(got, "Stub") || strings.Contains(got, "Real") {
		t.Errorf("b/stub.go = %q, want the replacement", got)
	}
	if got := read(t, root, "b/other.go"); got != "package b\n" {
		t.Errorf("b/other.go was touched: %q", got)
	}
	want := []string{"a/a.go", "b/stub.go", "c/new.go"} // sorted; the removed file is not listed
	if strings.Join(files, ",") != strings.Join(want, ",") {
		t.Errorf("touched = %v, want %v", files, want)
	}
	if !strings.Contains(log.String(), "step one") {
		t.Errorf("log lacks the step name: %q", log.String())
	}
}

func TestApplyPlan_AFileRemovedAfterBeingPrunedIsNotTouched(t *testing.T) {
	root := writeTree(t, map[string]string{"a/a.go": fixtureA})
	p := []step{
		{Name: "one", Prune: []filePrune{{File: "a/a.go", Ops: pruneOps{Decl: []string{"Gone"}}}}},
		{Name: "two", Remove: []string{"a/a.go"}},
	}
	files, err := applyPlan(root, p, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 0 {
		t.Errorf("touched = %v, want none: the file is gone", files)
	}
}

func TestApplyPlan_ReportsEveryProblemAtOnce(t *testing.T) {
	root := writeTree(t, map[string]string{"a/a.go": fixtureA})
	p := []step{{
		Name: "drift",
		Prune: []filePrune{
			{File: "a/a.go", Ops: pruneOps{Decl: []string{"Gone", "Vanished"}, Field: []string{"NoSuchField"}}},
			{File: "a/missing.go", Ops: pruneOps{Decl: []string{"X"}}},
		},
		Remove: []string{"a/also-missing.go"},
	}}
	files, err := applyPlan(root, p, &bytes.Buffer{})
	if err == nil {
		t.Fatal("applyPlan should fail on a plan that no longer fits")
	}
	msg := err.Error()
	for _, want := range []string{
		`a/a.go [drift]: nothing matches decl "Vanished"`,
		`a/a.go [drift]: nothing matches field "NoSuchField"`,
		"a/missing.go [drift]",
		"a/also-missing.go [drift]",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("error lacks %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, `decl "Gone"`) {
		t.Errorf("a needle that matched must not be reported:\n%s", msg)
	}
	if len(files) != 1 || files[0] != "a/a.go" {
		t.Errorf("touched = %v, want the one file that was edited", files)
	}
}

func TestApplyPlan_RejectsAReplacementThatDoesNotParse(t *testing.T) {
	root := writeTree(t, map[string]string{"a/a.go": fixtureA})
	p := []step{{Name: "bad", Write: []fileWrite{{File: "a/a.go", Content: "this is not go"}}}}
	if _, err := applyPlan(root, p, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "does not parse") {
		t.Errorf("err = %v, want a does-not-parse problem", err)
	}
	if got := read(t, root, "a/a.go"); got != fixtureA {
		t.Errorf("a bad replacement must not overwrite the file: %q", got)
	}
}
