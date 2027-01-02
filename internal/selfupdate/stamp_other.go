//go:build !linux

package selfupdate

// ProgramStamp is "" off Linux: there is no router to install on.
func ProgramStamp(string) string { return "" }
