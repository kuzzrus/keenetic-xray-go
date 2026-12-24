package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/printer"
	"go/token"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// pruneOps lists what to cut out of ONE Go source file. Every needle has to
// match at least once: a needle that matches nothing means the upstream source
// moved under the plan, and pruneSource reports it instead of shrugging.
type pruneOps struct {
	// Decl removes top-level declarations: "Name" (a func, type, var or const),
	// "Type.Method", or "Type.*" (every method of Type).
	Decl []string
	// Field removes struct fields by name, in any struct type of the file.
	Field []string
	// If removes if-statements whose condition text contains the needle.
	If []string
	// Else replaces if-statements whose condition text contains the needle by
	// their else branch. An if without one is not a match.
	Else []string
	// Stmt removes statements of any kind whose FIRST source line contains
	// the needle (an `if x := f(); ok {` is matched by "f(").
	Stmt []string
	// Case removes switch / type-switch clauses that list an expression whose
	// text equals the needle exactly, quotes included (`"kcp"`).
	Case []string
	// Key removes composite-literal key: value elements whose key text equals
	// the needle exactly, quotes included (`"vmess"`).
	Key []string
	// Elem removes composite-literal elements whose FIRST source line contains
	// the needle: for a key that two tables of the file have, one of which keeps
	// its entry.
	Elem []string
	// Import removes imports by path.
	Import []string
	// Rename gives a top-level func ("Name") or method ("Type.Method") another
	// name, so that a file of step.Write can wrap it: every caller then goes
	// through the wrapper. Old name -> new name.
	Rename map[string]string
}

func (o pruneOps) size() int {
	return len(o.Decl) + len(o.Field) + len(o.If) + len(o.Else) + len(o.Stmt) + len(o.Case) + len(o.Key) + len(o.Elem) + len(o.Import) + len(o.Rename)
}

type span struct{ pos, end token.Pos }

type pruner struct {
	fset *token.FileSet
	ops  pruneOps
	hits map[string]int
	gone []span // source ranges of everything removed, to drop their comments too
}

func (p *pruner) hit(kind, needle string) { p.hits[kind+"\x00"+needle]++ }

func (p *pruner) drop(n ast.Node) { p.gone = append(p.gone, span{n.Pos(), n.End()}) }

func (p *pruner) dropDoc(g *ast.CommentGroup) {
	if g != nil {
		p.gone = append(p.gone, span{g.Pos(), g.End()})
	}
}

func (p *pruner) text(n ast.Node) string {
	var b bytes.Buffer
	_ = printer.Fprint(&b, p.fset, n) // only fails on an unwritable buffer
	return b.String()
}

func (p *pruner) firstLine(n ast.Node) string {
	first, _, _ := strings.Cut(p.text(n), "\n")
	return first
}

// pruneSource applies ops to one file and returns the new (gofmt'd) source.
// unmatched lists the needles that matched nothing, as `kind "needle"`.
// Imports the removals leave unused are NOT cleaned up here -- that is
// goimports' job, run over the touched files afterwards.
func pruneSource(filename string, src []byte, ops pruneOps) (out []byte, unmatched []string, err error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, src, parser.ParseComments)
	if err != nil {
		return nil, nil, err
	}
	p := &pruner{fset: fset, ops: ops, hits: map[string]int{}}

	p.decls(f)
	p.renames(f)
	p.walk(f)
	p.imports(f)
	p.comments(f)

	var buf bytes.Buffer
	if err := format.Node(&buf, fset, f); err != nil {
		return nil, nil, fmt.Errorf("%s: formatting the pruned file: %w", filename, err)
	}

	check := func(kind string, needles []string) {
		for _, w := range needles {
			if p.hits[kind+"\x00"+w] == 0 {
				unmatched = append(unmatched, kind+" "+strconv.Quote(w))
			}
		}
	}
	check("decl", ops.Decl)
	check("field", ops.Field)
	check("if", ops.If)
	check("else", ops.Else)
	check("stmt", ops.Stmt)
	check("case", ops.Case)
	check("key", ops.Key)
	check("elem", ops.Elem)
	check("import", ops.Import)
	check("rename", slices.Sorted(maps.Keys(ops.Rename)))
	return buf.Bytes(), unmatched, nil
}

func recvTypeName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return ""
	}
	t := fd.Recv.List[0].Type
	if s, ok := t.(*ast.StarExpr); ok {
		t = s.X
	}
	switch x := t.(type) { // a generic receiver: T[K, V]
	case *ast.IndexExpr:
		t = x.X
	case *ast.IndexListExpr:
		t = x.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func (p *pruner) decls(f *ast.File) {
	if len(p.ops.Decl) == 0 {
		return
	}
	var kept []ast.Decl
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			if p.matchFunc(d) {
				p.drop(d)
				p.dropDoc(d.Doc)
				continue
			}
		case *ast.GenDecl:
			if d.Tok == token.TYPE || d.Tok == token.VAR || d.Tok == token.CONST {
				var specs []ast.Spec
				for _, s := range d.Specs {
					if p.matchSpec(s) {
						p.drop(s)
						continue
					}
					specs = append(specs, s)
				}
				if len(specs) == 0 {
					p.drop(d)
					p.dropDoc(d.Doc)
					continue
				}
				d.Specs = specs
			}
		}
		kept = append(kept, d)
	}
	f.Decls = kept
}

func (p *pruner) renames(f *ast.File) {
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok {
			continue
		}
		name := fd.Name.Name
		if fd.Recv != nil {
			name = recvTypeName(fd) + "." + name
		}
		if to, ok := p.ops.Rename[name]; ok {
			p.hit("rename", name)
			fd.Name.Name = to
		}
	}
}

func (p *pruner) matchFunc(d *ast.FuncDecl) bool {
	rn := recvTypeName(d)
	matched := false
	for _, w := range p.ops.Decl {
		switch {
		case d.Recv == nil && w == d.Name.Name:
		case d.Recv != nil && rn != "" && (w == rn+"."+d.Name.Name || w == rn+".*"):
		default:
			continue
		}
		p.hit("decl", w)
		matched = true
	}
	return matched
}

func (p *pruner) matchSpec(s ast.Spec) bool {
	matched := false
	hitName := func(name string) {
		for _, w := range p.ops.Decl {
			if w == name {
				p.hit("decl", w)
				matched = true
			}
		}
	}
	switch sp := s.(type) {
	case *ast.TypeSpec:
		hitName(sp.Name.Name)
	case *ast.ValueSpec:
		// `var A, B = 1, 2` cannot lose just A: all its names must be needles, or
		// the spec stays and the half-matched needle is reported as unmatched
		all := true
		for _, n := range sp.Names {
			found := false
			for _, w := range p.ops.Decl {
				found = found || w == n.Name
			}
			all = all && found
		}
		if all {
			for _, n := range sp.Names {
				hitName(n.Name)
			}
		}
	}
	return matched
}

// walk handles everything that lives inside declarations.
func (p *pruner) walk(f *ast.File) {
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.StructType:
			p.structFields(x)
		case *ast.BlockStmt:
			x.List = p.stmts(x.List)
		case *ast.CaseClause:
			x.Body = p.stmts(x.Body)
		case *ast.CommClause:
			x.Body = p.stmts(x.Body)
		case *ast.SwitchStmt:
			x.Body.List = p.clauses(x.Body.List)
		case *ast.TypeSwitchStmt:
			x.Body.List = p.clauses(x.Body.List)
		case *ast.CompositeLit:
			x.Elts = p.elements(x.Elts)
		}
		return true
	})
}

func (p *pruner) structFields(st *ast.StructType) {
	if st.Fields == nil || len(p.ops.Field) == 0 {
		return
	}
	var kept []*ast.Field
	for _, fl := range st.Fields.List {
		var names []*ast.Ident
		for _, nm := range fl.Names {
			gone := false
			for _, w := range p.ops.Field {
				if nm.Name == w {
					p.hit("field", w)
					gone = true
				}
			}
			if !gone {
				names = append(names, nm)
			}
		}
		if len(fl.Names) > 0 && len(names) == 0 { // every name of the field matched
			p.drop(fl)
			p.dropDoc(fl.Doc)
			continue
		}
		fl.Names = names
		kept = append(kept, fl)
	}
	st.Fields.List = kept
}

func (p *pruner) stmts(in []ast.Stmt) []ast.Stmt {
	if len(p.ops.If) == 0 && len(p.ops.Else) == 0 && len(p.ops.Stmt) == 0 {
		return in
	}
	var out []ast.Stmt
	for _, s := range in {
		gone := false
		if is, ok := s.(*ast.IfStmt); ok && len(p.ops.If)+len(p.ops.Else) > 0 {
			cond := p.text(is.Cond)
			for _, w := range p.ops.If {
				if strings.Contains(cond, w) {
					p.hit("if", w)
					gone = true
				}
			}
			if !gone && p.matchElse(is, cond) {
				out = append(out, p.stmts(p.elseBranch(is))...)
				continue
			}
		}
		if len(p.ops.Stmt) > 0 {
			first := p.firstLine(s)
			for _, w := range p.ops.Stmt {
				if strings.Contains(first, w) {
					p.hit("stmt", w)
					gone = true
				}
			}
		}
		if gone {
			p.drop(s)
			continue
		}
		out = append(out, s)
	}
	return out
}

func (p *pruner) matchElse(is *ast.IfStmt, cond string) bool {
	matched := false
	for _, w := range p.ops.Else {
		if is.Else != nil && strings.Contains(cond, w) {
			p.hit("else", w)
			matched = true
		}
	}
	return matched
}

// elseBranch returns the statements an else branch holds -- one of them, the
// next if, for an `else if` -- and marks everything before it as removed.
func (p *pruner) elseBranch(is *ast.IfStmt) []ast.Stmt {
	p.gone = append(p.gone, span{is.Pos(), is.Else.Pos()})
	if b, ok := is.Else.(*ast.BlockStmt); ok {
		return b.List
	}
	return []ast.Stmt{is.Else}
}

func (p *pruner) clauses(in []ast.Stmt) []ast.Stmt {
	if len(p.ops.Case) == 0 {
		return in
	}
	var out []ast.Stmt
	for _, s := range in {
		gone := false
		if cc, ok := s.(*ast.CaseClause); ok {
			for _, e := range cc.List {
				t := p.text(e)
				for _, w := range p.ops.Case {
					if t == w {
						p.hit("case", w)
						gone = true
					}
				}
			}
		}
		if gone {
			p.drop(s)
			continue
		}
		out = append(out, s)
	}
	return out
}

func (p *pruner) elements(in []ast.Expr) []ast.Expr {
	if len(p.ops.Key)+len(p.ops.Elem) == 0 {
		return in
	}
	var out []ast.Expr
	for _, e := range in {
		gone := false
		if kv, ok := e.(*ast.KeyValueExpr); ok {
			k := p.text(kv.Key)
			for _, w := range p.ops.Key {
				if k == w {
					p.hit("key", w)
					gone = true
				}
			}
		}
		if len(p.ops.Elem) > 0 {
			first := p.firstLine(e)
			for _, w := range p.ops.Elem {
				if strings.Contains(first, w) {
					p.hit("elem", w)
					gone = true
				}
			}
		}
		if gone {
			p.drop(e)
			continue
		}
		out = append(out, e)
	}
	return out
}

func (p *pruner) imports(f *ast.File) {
	if len(p.ops.Import) == 0 {
		return
	}
	var decls []ast.Decl
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.IMPORT {
			decls = append(decls, d)
			continue
		}
		var specs []ast.Spec
		for _, s := range gd.Specs {
			is := s.(*ast.ImportSpec)
			path, _ := strconv.Unquote(is.Path.Value)
			gone := false
			for _, w := range p.ops.Import {
				if path == w {
					p.hit("import", w)
					gone = true
				}
			}
			if gone {
				p.drop(is)
				continue
			}
			specs = append(specs, s)
		}
		if len(specs) == 0 {
			p.drop(gd)
			continue
		}
		gd.Specs = specs
		decls = append(decls, gd)
	}
	f.Decls = decls

	var imps []*ast.ImportSpec
	for _, is := range f.Imports {
		path, _ := strconv.Unquote(is.Path.Value)
		gone := false
		for _, w := range p.ops.Import {
			if path == w {
				gone = true
			}
		}
		if !gone {
			imps = append(imps, is)
		}
	}
	f.Imports = imps
}

// comments drops the comment groups that sat inside removed code, so a
// deleted function's body comments don't float into the next declaration.
func (p *pruner) comments(f *ast.File) {
	if len(p.gone) == 0 {
		return
	}
	var kept []*ast.CommentGroup
	for _, cg := range f.Comments {
		inside := false
		for _, s := range p.gone {
			if cg.Pos() >= s.pos && cg.Pos() < s.end {
				inside = true
				break
			}
		}
		if !inside {
			kept = append(kept, cg)
		}
	}
	f.Comments = kept
}
