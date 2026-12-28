//go:build !unix

package main

// giveToDirOwner is for the systems that the server runs on; see owner_unix.go.
func giveToDirOwner(string) {}
