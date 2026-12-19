//go:build !dev

package main

import (
	"flag"
	"fmt"
	"os"
)

// debug is not linked into the production binary.
func debug(args []string) int {
	fmt.Fprintln(os.Stderr, "wrt-priority: debug commands need a dev build (make build-dev)")
	return 2
}

// cpuProfileFlag registers nothing in production builds.
func cpuProfileFlag(*flag.FlagSet) func() func() { return func() func() { return func() {} } }
