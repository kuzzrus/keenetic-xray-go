//go:build !linux

package dnswatch

import "errors"

// Watcher needs Linux.
type Watcher struct{}

func Open(string) (*Watcher, error) { return nil, errors.New("dnswatch: Linux only") }

func (*Watcher) Read() (Answer, error) { return Answer{}, errors.New("dnswatch: Linux only") }

func (*Watcher) Close() error { return nil }
