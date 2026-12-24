package main

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The daemon has to forget everything that the install scripts export, and
// install.sh everything that an old daemon hands it but the way to the network,
// which the self-update passes on purpose.
func TestInstallEnv_NamesWhatTheScriptsExport(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	installer := read("../../install.sh")
	exported := map[string]bool{}
	for _, m := range regexp.MustCompile(`export (KEENETIC_XRAY_\w+)`).FindAllStringSubmatch(installer+read("../../packaging/ipk/postinst"), -1) {
		exported[m[1]] = true
		if !slices.Contains(installEnv, m[1]) {
			t.Errorf("the daemon does not forget %s", m[1])
		}
	}
	if len(exported) < 6 {
		t.Fatalf("found only %v exported", exported)
	}

	unset := regexp.MustCompile(`(?s)unset (.*?)\n[^\n]*fi\n`).FindStringSubmatch(installer)
	if unset == nil {
		t.Fatal("install.sh does not drop what it inherits")
	}
	got := strings.Fields(strings.ReplaceAll(unset[1], "\\", ""))
	want := slices.DeleteFunc(slices.Clone(installEnv), func(s string) bool { return s == "KEENETIC_XRAY_FETCH_PROXY" })
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("install.sh drops %v, want %v", got, want)
	}
}

func TestDropInstallEnv(t *testing.T) {
	for _, name := range installEnv {
		t.Setenv(name, "of the first install")
	}
	t.Setenv("KEENETIC_XRAY_CONFIG", "/somewhere/config.json")
	dropInstallEnv()
	for _, name := range installEnv {
		if v, there := os.LookupEnv(name); there {
			t.Errorf("%s=%q is still there", name, v)
		}
	}
	if os.Getenv("KEENETIC_XRAY_CONFIG") == "" {
		t.Error("the path of the config is not the installer's business")
	}
}
