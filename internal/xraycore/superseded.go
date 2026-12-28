package xraycore

// superseded are the builds that were published over under the same tag, by the
// sha256 of the program that a router has. `xray version` says the same of the old
// build and of the new one, so nothing else tells a router to fetch its core again;
// Ensure does it on the next update of the package.
//
// The workflows that publish the cores refuse to replace a build that is not in
// here: packaging/xray-core/check-superseded.sh.
var superseded = map[string]bool{
	// v26.12.22 of 2026-12-24. It asks for 32 MB of RAM at its start that it never
	// uses, see packaging/go-overlay.sh.
	"4ae8cd1381bc2d47b822b63417643668861988f68d71c0839b9d647ecaffb610": true, // full, arm64
	"13a561a69be7b62e52d2e3ca539d694fe4a70a12f881883f62d0188385753282": true, // full, mipsle
	"5e368bbdcc8e937139585701cdfea4967d2b65c2aefb7a45eb9875cc050df0bc": true, // lite, arm64
	"48af7f8863aa6cccb2b9e9975aff91a5b86a9310ec0a84a4fc57f49140c9db8e": true, // lite, mipsle
	"77ec3f5adbe021b9815ffcf48607a72cf496753bcdbcc9ac7e215aa2ad456c8a": true, // superlite.2, arm64
	"c64d66c56b10b5e8e0e6c383672fc3e48020855d28c8a14ac906ef99d3dd6b95": true, // superlite.2, mipsle
}

// isSuperseded reports whether the core at path is one of them. A file that cannot
// be read is not.
func isSuperseded(path string) bool {
	sum, err := fileSHA256(path)
	return err == nil && superseded[sum]
}
