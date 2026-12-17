//go:build !windows

package main

import "testing"

// protectPasswordFile has nothing to do: the file is created with mode 0600.
func protectPasswordFile(*testing.T, string) {}
