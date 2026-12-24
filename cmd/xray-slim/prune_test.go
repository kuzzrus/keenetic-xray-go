package main

import (
	"go/format"
	"go/parser"
	"go/token"
	"reflect"
	"strings"
	"testing"
)

func prune(t *testing.T, src string, ops pruneOps) (string, []string) {
	t.Helper()
	out, unmatched, err := pruneSource("x.go", []byte(src), ops)
	if err != nil {
		t.Fatalf("pruneSource: %v", err)
	}
	// Whatever was cut, the result has to be valid, gofmt-stable Go.
	if _, err := parser.ParseFile(token.NewFileSet(), "out.go", out, parser.ParseComments); err != nil {
		t.Fatalf("output does not parse: %v\n%s", err, out)
	}
	again, err := format.Source(out)
	if err != nil || string(again) != string(out) {
		t.Fatalf("output is not gofmt-stable (err %v):\n%s", err, out)
	}
	return string(out), unmatched
}

func has(s, sub string) bool { return strings.Contains(s, sub) }

func mustHave(t *testing.T, out string, subs ...string) {
	t.Helper()
	for _, s := range subs {
		if !has(out, s) {
			t.Errorf("output should contain %q:\n%s", s, out)
		}
	}
}

func mustLack(t *testing.T, out string, subs ...string) {
	t.Helper()
	for _, s := range subs {
		if has(out, s) {
			t.Errorf("output should NOT contain %q:\n%s", s, out)
		}
	}
}

const declSrc = `package p

import "fmt"

// Keep stays.
func Keep() { fmt.Println("keep") }

// Gone goes, with this doc comment.
func Gone() {
	// a comment inside the gone body
	fmt.Println("gone")
}

type T struct{}

func (t *T) M1() {}
func (t T) M2()   {}

type U struct{}

func (u *U) M1() {}

type G[K comparable] struct{}

func (g *G[K]) Do() {}

var V1, V2 = 1, 2
var V3 = 3

const K = 4

type (
	A int
	B int
)
`

func TestPrune_DeclFunc(t *testing.T) {
	out, un := prune(t, declSrc, pruneOps{Decl: []string{"Gone"}})
	if len(un) != 0 {
		t.Fatalf("unmatched: %v", un)
	}
	mustHave(t, out, "func Keep()", "// Keep stays.")
	mustLack(t, out, "func Gone()", "Gone goes", "a comment inside the gone body")
}

func TestPrune_DeclMethodVersusFunction(t *testing.T) {
	out, un := prune(t, declSrc, pruneOps{Decl: []string{"T.M1"}})
	if len(un) != 0 {
		t.Fatalf("unmatched: %v", un)
	}
	mustLack(t, out, "func (t *T) M1()")
	mustHave(t, out, "func (t T) M2()", "func (u *U) M1()") // U.M1 is another method, M2 another name
}

func TestPrune_DeclAllMethodsOfAType(t *testing.T) {
	out, un := prune(t, declSrc, pruneOps{Decl: []string{"T.*"}})
	if len(un) != 0 {
		t.Fatalf("unmatched: %v", un)
	}
	mustLack(t, out, "func (t *T) M1()", "func (t T) M2()")
	mustHave(t, out, "type T struct{}", "func (u *U) M1()") // the type itself and other types' methods stay
}

func TestPrune_DeclGenericReceiver(t *testing.T) {
	out, un := prune(t, declSrc, pruneOps{Decl: []string{"G.*"}})
	if len(un) != 0 {
		t.Fatalf("unmatched: %v", un)
	}
	mustLack(t, out, "func (g *G[K]) Do()")
	mustHave(t, out, "type G[K comparable] struct{}")
}

func TestPrune_DeclTypeVarConst(t *testing.T) {
	out, un := prune(t, declSrc, pruneOps{Decl: []string{"U", "V1", "V2", "K", "A"}})
	if len(un) != 0 {
		t.Fatalf("unmatched: %v", un)
	}
	mustLack(t, out, "type U struct{}", "V1", "V2", "const K", "A int")
	mustHave(t, out, "var V3 = 3", "B int", "type T struct{}") // V1's spec also carried V2: a spec goes whole
}

func TestPrune_DeclLastSpecDropsTheGroup(t *testing.T) {
	out, _ := prune(t, "package p\n\ntype (\n\tA int\n)\n\nfunc F() {}\n", pruneOps{Decl: []string{"A"}})
	mustLack(t, out, "type")
	mustHave(t, out, "func F()")
}

const fieldSrc = `package p

type T struct {
	A int
	B, C string
	D bool // trailing comment
	In struct {
		A string
		Z int
	}
}
`

// squash collapses runs of whitespace: gofmt aligns struct fields in columns
// ("B  string"), and what these tests care about is which fields are left.
func squash(s string) string { return strings.Join(strings.Fields(s), " ") }

func TestPrune_Field(t *testing.T) {
	out, un := prune(t, fieldSrc, pruneOps{Field: []string{"A", "C"}})
	if len(un) != 0 {
		t.Fatalf("unmatched: %v", un)
	}
	// A goes from the outer AND the nested struct; C leaves B behind alone.
	flat := squash(out)
	if strings.Contains(flat, "A int") || strings.Contains(flat, "A string") {
		t.Errorf("A should be gone everywhere:\n%s", out)
	}
	mustHave(t, flat, "B string", "D bool", "Z int")
	mustLack(t, flat, "B, C")
}

func TestPrune_FieldEveryNameOfAGroup(t *testing.T) {
	out, un := prune(t, fieldSrc, pruneOps{Field: []string{"B", "C"}})
	if len(un) != 0 {
		t.Fatalf("unmatched: %v", un)
	}
	// "B, C string" is one field declaration: with both names matched it goes
	// whole. The nested struct's own `A string` is another field and stays.
	flat := squash(out)
	mustHave(t, flat, "A int", "D bool", "A string", "Z int")
	mustLack(t, flat, "B", "C string")
	// only the nested struct's `A string` may mention string: a leftover would
	// be an orphaned embedded field, valid Go that means something else
	if n := strings.Count(flat, "string"); n != 1 {
		t.Errorf("found %d string tokens, want 1:\n%s", n, out)
	}
}

const stmtSrc = `package p

func f(c *cfg, o *cfg, ch chan int) {
	if c.X != nil {
		use(c.X)
	}
	if c.Y != nil {
		use(c.Y)
	}
	if err := load(); err != nil {
		return
	}
	var gone bool
	gone = true
	keep()
	multi(
		"gone-on-the-second-line",
	)
	switch {
	case o.X != nil:
		if o.X != nil {
			use(o.X)
		}
		keep2()
	}
	select {
	case <-ch:
		if c.X != nil {
			use(c.X)
		}
	}
}
`

func TestPrune_If(t *testing.T) {
	out, un := prune(t, stmtSrc, pruneOps{If: []string{"c.X != nil", "o.X != nil"}})
	if len(un) != 0 {
		t.Fatalf("unmatched: %v", un)
	}
	mustLack(t, out, "use(c.X)", "use(o.X)")
	mustHave(t, out, "use(c.Y)", "keep()", "keep2()")
}

func TestPrune_IfMatchesTheConditionNotTheBody(t *testing.T) {
	_, un := prune(t, stmtSrc, pruneOps{If: []string{"use(c.Y)"}})
	if want := []string{`if "use(c.Y)"`}; !reflect.DeepEqual(un, want) {
		t.Errorf("unmatched = %v, want %v (a needle inside the body is not a condition)", un, want)
	}
}

func TestPrune_Stmt(t *testing.T) {
	out, un := prune(t, stmtSrc, pruneOps{Stmt: []string{"var gone bool", "gone = true", "load("}})
	if len(un) != 0 {
		t.Fatalf("unmatched: %v", un)
	}
	mustLack(t, out, "var gone", "gone = true", "load()")
	mustHave(t, out, "keep()", "multi(")
}

func TestPrune_StmtMatchesTheFirstLineOnly(t *testing.T) {
	_, un := prune(t, stmtSrc, pruneOps{Stmt: []string{"gone-on-the-second-line"}})
	if len(un) != 1 {
		t.Errorf("a needle on a later line of a statement must not match; unmatched = %v", un)
	}
}

const elseSrc = `package p

func f(c *cfg) {
	before()
	// about the choice
	if c.X != nil {
		// about X
		use(c.X)
	} else {
		// about plain
		plain()
		if c.X.Deep {
			never()
		} else {
			deep()
		}
	}
	if c.Y {
		first()
	} else if c.Z {
		second()
	} else {
		third()
	}
	if c.W {
		alone()
	}
	after()
}
`

func TestPrune_ElseLeavesTheElseBranchInPlace(t *testing.T) {
	out, un := prune(t, elseSrc, pruneOps{Else: []string{"c.X"}})
	if len(un) != 0 {
		t.Fatalf("unmatched: %v", un)
	}
	mustLack(t, out, "use(c.X)", "about X", "never()", "c.X")
	mustHave(t, out, "about plain", "alone()", "after()")
	// in the order they had, directly in the function's body
	flat := squash(out)
	if !strings.Contains(flat, "plain() deep() if c.Y {") || !strings.Contains(flat, "{ before()") {
		t.Errorf("the else branch should stand where the if was:\n%s", out)
	}
}

func TestPrune_ElseKeepsTheRestOfAChain(t *testing.T) {
	out, un := prune(t, elseSrc, pruneOps{Else: []string{"c.Y"}})
	if len(un) != 0 {
		t.Fatalf("unmatched: %v", un)
	}
	mustLack(t, out, "first()", "c.Y")
	if flat := squash(out); !strings.Contains(flat, "if c.Z { second() } else { third() }") {
		t.Errorf("the else-if should become the if:\n%s", out)
	}
}

func TestPrune_ElseNeedsAnElse(t *testing.T) {
	out, un := prune(t, elseSrc, pruneOps{Else: []string{"c.W"}})
	if want := []string{`else "c.W"`}; !reflect.DeepEqual(un, want) {
		t.Errorf("unmatched = %q, want %q: that if has no else branch to keep", un, want)
	}
	mustHave(t, out, "alone()")
}

func TestPrune_RenameFuncAndMethod(t *testing.T) {
	out, un := prune(t, declSrc, pruneOps{Rename: map[string]string{"Keep": "keep", "T.M1": "m1"}})
	if len(un) != 0 {
		t.Fatalf("unmatched: %v", un)
	}
	mustHave(t, out, "func keep()", "func (t *T) m1()", "func (u *U) M1()") // U.M1 is another method
	mustLack(t, out, "func Keep()", "func (t *T) M1()")
}

func TestPrune_RenamePlainNameNeverTouchesAMethod(t *testing.T) {
	out, un := prune(t, declSrc, pruneOps{Rename: map[string]string{"M1": "m1"}})
	if want := []string{`rename "M1"`}; !reflect.DeepEqual(un, want) {
		t.Errorf("unmatched = %q, want %q: M1 only exists as a method", un, want)
	}
	mustHave(t, out, "func (t *T) M1()", "func (u *U) M1()")
}

const caseSrc = `package p

func f(s string, v any) {
	switch s {
	case "a", "b":
		one()
	case "c":
		two()
	default:
		three()
	}
	switch v.(type) {
	case *X:
		four()
	case Y, *Z:
		five()
	}
}
`

func TestPrune_Case(t *testing.T) {
	out, un := prune(t, caseSrc, pruneOps{Case: []string{`"a"`, `*Z`}})
	if len(un) != 0 {
		t.Fatalf("unmatched: %v", un)
	}
	// a clause goes whole, even when it lists other values too.
	mustLack(t, out, "one()", "five()", `"b"`)
	mustHave(t, out, "two()", "three()", "four()", "default:")
}

func TestPrune_CaseNeedsAnExactMatch(t *testing.T) {
	_, un := prune(t, caseSrc, pruneOps{Case: []string{"a", `"ab"`}})
	if len(un) != 2 {
		t.Errorf("unquoted or partial needles must not match; unmatched = %v", un)
	}
}

func TestPrune_Key(t *testing.T) {
	src := `package p

var m = map[string]func(){
	"keep": a,
	"gone": b,
	"also": c,
}

var s = []int{1, 2}
`
	out, un := prune(t, src, pruneOps{Key: []string{`"gone"`, `"also"`}})
	if len(un) != 0 {
		t.Fatalf("unmatched: %v", un)
	}
	mustHave(t, out, `"keep": a`, "[]int{1, 2}")
	mustLack(t, out, `"gone"`, `"also"`)
}

const elemSrc = `package p

var in = map[string]func() any{
	"a": func() any { return &A{Client: false} },
	"b": func() any { return &B{} },
}

var out = map[string]func() any{
	"a": func() any { return &A{Client: true} },
	"b": creator(func() any {
		return newB(Client)
	}),
}
`

func TestPrune_ElemTakesOneOfTwoTablesWithTheSameKey(t *testing.T) {
	out, un := prune(t, elemSrc, pruneOps{Elem: []string{"A{Client: true}"}})
	if len(un) != 0 {
		t.Fatalf("unmatched: %v", un)
	}
	mustLack(t, out, "Client: true")
	mustHave(t, out, `"a": func() any { return &A{Client: false} }`, `"b": func() any { return &B{} }`, "return newB(Client)")
}

func TestPrune_ElemMatchesTheFirstLineOnly(t *testing.T) {
	_, un := prune(t, elemSrc, pruneOps{Elem: []string{"newB("}})
	if want := []string{`elem "newB("`}; !reflect.DeepEqual(un, want) {
		t.Errorf("unmatched = %q, want %q", un, want)
	}
}

func TestPrune_Import(t *testing.T) {
	src := `package p

import (
	_ "a/keep"
	_ "a/gone"
	"fmt"
)

import _ "only/one"

func F() { fmt.Println() }
`
	out, un := prune(t, src, pruneOps{Import: []string{"a/gone", "only/one"}})
	if len(un) != 0 {
		t.Fatalf("unmatched: %v", un)
	}
	mustHave(t, out, `_ "a/keep"`, `"fmt"`)
	mustLack(t, out, "a/gone", "only/one")
}

func TestPrune_ReportsEveryUnmatchedNeedle(t *testing.T) {
	_, un := prune(t, declSrc, pruneOps{
		Decl:   []string{"Missing"},
		Field:  []string{"Nope"},
		If:     []string{"never"},
		Else:   []string{"neither"},
		Stmt:   []string{"nothing"},
		Case:   []string{`"x"`},
		Key:    []string{`"y"`},
		Import: []string{"not/there"},
		Rename: map[string]string{"T.Nobody": "somebody", "Absent": "present"},
	})
	want := []string{
		`decl "Missing"`, `field "Nope"`, `if "never"`, `else "neither"`, `stmt "nothing"`,
		`case "\"x\""`, `key "\"y\""`, `import "not/there"`, `rename "Absent"`, `rename "T.Nobody"`,
	}
	if !reflect.DeepEqual(un, want) {
		t.Errorf("unmatched = %q, want %q", un, want)
	}
}

func TestPrune_CommentsOfRemovedCodeDoNotFloat(t *testing.T) {
	src := `package p

func A() {}

// doc of B
func B() {
	// inside B
	x := 1
	_ = x
}

// doc of C
func C() {}
`
	out, _ := prune(t, src, pruneOps{Decl: []string{"B"}})
	mustLack(t, out, "doc of B", "inside B")
	mustHave(t, out, "func A()", "// doc of C", "func C()")
}

func TestPrune_ParseErrorNamesTheFile(t *testing.T) {
	_, _, err := pruneSource("broken.go", []byte("package p\nfunc ("), pruneOps{Decl: []string{"X"}})
	if err == nil || !strings.Contains(err.Error(), "broken.go") {
		t.Errorf("err = %v, want one naming broken.go", err)
	}
}

func TestPruneOps_Size(t *testing.T) {
	o := pruneOps{Decl: []string{"a"}, Field: []string{"b", "c"}, If: []string{"d"}, Stmt: []string{"e"}, Case: []string{"f"}, Key: []string{"g"}, Import: []string{"h"},
		Else: []string{"i"}, Rename: map[string]string{"j": "k"}}
	if o.size() != 10 {
		t.Errorf("size = %d, want 10", o.size())
	}
}

func TestPrune_KeyNeedsAnExactMatch(t *testing.T) {
	src := "package p\n\nvar m = map[string]int{\n\t\"gone\": 1,\n\t\"gone2\": 2,\n}\n"
	out, un := prune(t, src, pruneOps{Key: []string{`"gone"`, `gone`, `"one"`}})
	// only the full quoted text matches; a bare or partial needle is "nothing matches"
	if want := []string{`key "gone"`, `key "\"one\""`}; !reflect.DeepEqual(un, want) {
		t.Errorf("unmatched = %q, want %q", un, want)
	}
	mustHave(t, out, `"gone2": 2`)
	mustLack(t, out, `"gone": 1`)
}

func TestPrune_IfNeedleIsASubstringOfTheCondition(t *testing.T) {
	src := "package p\n\nfunc f(a bool, c *cfg) {\n\tif a && c.X != nil {\n\t\tuse()\n\t}\n\tif a {\n\t\tkeep()\n\t}\n}\n"
	out, un := prune(t, src, pruneOps{If: []string{"c.X != nil"}})
	if len(un) != 0 {
		t.Fatalf("unmatched: %v", un)
	}
	mustLack(t, out, "use()")
	mustHave(t, out, "keep()")
}

func TestPrune_ImportPathIsExact(t *testing.T) {
	src := "package p\n\nimport (\n\t_ \"a/gone\"\n\t_ \"a/gone/sub\"\n\t_ \"b/a/gone\"\n)\n"
	out, un := prune(t, src, pruneOps{Import: []string{"a/gone"}})
	if len(un) != 0 {
		t.Fatalf("unmatched: %v", un)
	}
	mustHave(t, out, `"a/gone/sub"`, `"b/a/gone"`)
	if strings.Count(out, `"a/gone"`) != 0 {
		t.Errorf("a/gone should be gone:\n%s", out)
	}
}

func TestPrune_APlainNameNeverTouchesAMethod(t *testing.T) {
	out, un := prune(t, declSrc, pruneOps{Decl: []string{"M1"}})
	if want := []string{`decl "M1"`}; !reflect.DeepEqual(un, want) {
		t.Errorf("unmatched = %q, want %q: M1 only exists as a method", un, want)
	}
	mustHave(t, out, "func (t *T) M1()", "func (u *U) M1()")
}

func TestPrune_FieldNeedsAnExactName(t *testing.T) {
	src := "package p\n\ntype T struct {\n\tA     int\n\tAlpha int\n\tBeta  int\n}\n"
	out, un := prune(t, src, pruneOps{Field: []string{"A"}})
	if len(un) != 0 {
		t.Fatalf("unmatched: %v", un)
	}
	flat := squash(out)
	mustHave(t, flat, "Alpha int", "Beta int")
	mustLack(t, flat, "A int")
}

func TestPrune_APartlyMatchedVarSpecStaysAndIsReported(t *testing.T) {
	out, un := prune(t, declSrc, pruneOps{Decl: []string{"V1"}})
	if want := []string{`decl "V1"`}; !reflect.DeepEqual(un, want) {
		t.Errorf("unmatched = %q, want %q: `var V1, V2` cannot lose only V1", un, want)
	}
	mustHave(t, out, "V1", "V2")
}

func TestPrune_ARemovedFieldTakesItsDocComment(t *testing.T) {
	src := "package p\n\ntype T struct {\n\t// Gone is documented.\n\tGone int\n\t// Keep is documented.\n\tKeep int\n}\n"
	out, _ := prune(t, src, pruneOps{Field: []string{"Gone"}})
	mustLack(t, out, "Gone is documented")
	mustHave(t, out, "Keep is documented", "Keep int")
}
