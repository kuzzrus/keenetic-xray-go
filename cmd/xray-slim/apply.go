package main

import (
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// applyPlan runs plan against the Xray-core checkout at root and returns the
// .go files it changed or created (slash-separated, relative to root, sorted)
// for goimports/gofmt. It does not stop at the first problem: every needle
// that matched nothing and every missing file is collected, so one run shows
// the whole drift against a new upstream tag instead of one error at a time.
// The tree is left half-edited on error -- it is a throwaway CI checkout.
func applyPlan(root string, plan []step, w io.Writer) ([]string, error) {
	touched := map[string]bool{}
	var problems []string

	path := func(rel string) string { return filepath.Join(root, filepath.FromSlash(rel)) }

	for _, st := range plan {
		fmt.Fprintf(w, "step %s\n", st.Name)

		for _, fp := range st.Prune {
			src, err := os.ReadFile(path(fp.File))
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s [%s]: %v", fp.File, st.Name, err))
				continue
			}
			out, unmatched, err := pruneSource(fp.File, src, fp.Ops)
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s [%s]: %v", fp.File, st.Name, err))
				continue
			}
			for _, u := range unmatched {
				problems = append(problems, fmt.Sprintf("%s [%s]: nothing matches %s", fp.File, st.Name, u))
			}
			if err := os.WriteFile(path(fp.File), out, 0o644); err != nil {
				problems = append(problems, fmt.Sprintf("%s [%s]: %v", fp.File, st.Name, err))
				continue
			}
			touched[fp.File] = true
			fmt.Fprintf(w, "  pruned  %s (%d needles)\n", fp.File, fp.Ops.size())
		}

		for _, rel := range st.Remove {
			if err := os.Remove(path(rel)); err != nil {
				problems = append(problems, fmt.Sprintf("%s [%s]: %v", rel, st.Name, err))
				continue
			}
			delete(touched, rel)
			fmt.Fprintf(w, "  removed %s\n", rel)
		}

		for _, wr := range st.Write {
			if _, err := parser.ParseFile(token.NewFileSet(), wr.File, wr.Content, parser.PackageClauseOnly); err != nil {
				problems = append(problems, fmt.Sprintf("%s [%s]: replacement does not parse: %v", wr.File, st.Name, err))
				continue
			}
			if err := os.MkdirAll(filepath.Dir(path(wr.File)), 0o755); err != nil {
				problems = append(problems, fmt.Sprintf("%s [%s]: %v", wr.File, st.Name, err))
				continue
			}
			if err := os.WriteFile(path(wr.File), []byte(wr.Content), 0o644); err != nil {
				problems = append(problems, fmt.Sprintf("%s [%s]: %v", wr.File, st.Name, err))
				continue
			}
			touched[wr.File] = true
			fmt.Fprintf(w, "  wrote   %s\n", wr.File)
		}
	}

	var list []string
	for f := range touched {
		if strings.HasSuffix(f, ".go") {
			list = append(list, f)
		}
	}
	sort.Strings(list)

	if len(problems) > 0 {
		return list, errors.New("the lite plan no longer fits this source tree:\n  " + strings.Join(problems, "\n  "))
	}
	return list, nil
}
