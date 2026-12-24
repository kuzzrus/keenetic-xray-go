// Command xray-slim cuts an Xray-core source checkout down to one of our
// smaller flavors: "lite", the same core minus everything keenetic-xray never
// asks of it (lite.go), or "superlite", VLESS over TCP and XHTTP only
// (superlite.go).
// It is a CI-only helper like cmd/geo-gen -- not part of any router or server
// binary.
//
// Run it on a checkout that already carries the AmneziaWG patch, then fix the
// imports the cuts left unused (goimports) and build:
//
//	go run ./cmd/xray-slim -flavor lite -src ../xray-core -touched touched.txt
//	xargs goimports -w < touched.txt        # from inside ../xray-core
//	go build -tags grpcnotrace -ldflags "-X github.com/xtls/xray-core/core.build=lite-<rev>" ./main
//
// packaging/xray-core/build-lite.sh does all of it. The tool exits 1 when the
// plan no longer fits the tree (a needle matched nothing, a file is gone).
package main

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
)

func main() {
	src := flag.String("src", "", "Xray-core checkout to cut down (required unless -list)")
	flavor := flag.String("flavor", "lite", "which plan to apply: "+strings.Join(flavorNames(), " or "))
	touched := flag.String("touched", "", "write the changed/created .go files, one per line, relative to -src")
	list := flag.Bool("list", false, "print the plan and exit")
	flag.Parse()

	plan, ok := flavors[*flavor]
	if !ok {
		fmt.Fprintf(os.Stderr, "xray-slim: unknown flavor %q: want %s\n", *flavor, strings.Join(flavorNames(), " or "))
		os.Exit(2)
	}
	if *list {
		printPlan(*flavor, plan)
		return
	}
	if *src == "" {
		fmt.Fprintln(os.Stderr, "xray-slim: -src is required")
		flag.Usage()
		os.Exit(2)
	}
	if _, err := os.Stat(*src + "/main/distro/all/all.go"); err != nil {
		fmt.Fprintf(os.Stderr, "xray-slim: %s does not look like an Xray-core checkout: %v\n", *src, err)
		os.Exit(2)
	}

	files, err := applyPlan(*src, plan, os.Stdout)
	if *touched != "" {
		data := strings.Join(files, "\n")
		if data != "" {
			data += "\n"
		}
		if werr := os.WriteFile(*touched, []byte(data), 0o644); werr != nil {
			fmt.Fprintf(os.Stderr, "xray-slim: %v\n", werr)
			os.Exit(1)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "xray-slim: %v\n", err)
		fmt.Fprintf(os.Stderr, "xray-slim: the plans are written for Xray-core %s; adapt cmd/xray-slim to the tag being built\n", planTag)
		os.Exit(1)
	}
	fmt.Printf("xray-slim: %s, done, %d files changed\n", *flavor, len(files))
}

func flavorNames() []string {
	var out []string
	for n := range flavors {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func printPlan(flavor string, plan []step) {
	fmt.Printf("%s plan for Xray-core %s\n", flavor, planTag)
	for _, st := range plan {
		fmt.Printf("\n%s -- %s\n", st.Name, st.Why)
		for _, fp := range st.Prune {
			fmt.Printf("  prune  %s (%d)\n", fp.File, fp.Ops.size())
		}
		for _, r := range st.Remove {
			fmt.Printf("  remove %s\n", r)
		}
		for _, w := range st.Write {
			fmt.Printf("  write  %s\n", w.File)
		}
	}
}
