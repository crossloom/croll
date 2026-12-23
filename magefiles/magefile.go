//go:build mage

package main

import (
	"os"
	"os/exec"
)

var Default = Test

// unit tests over an in-memory link
func Test() error { return run("", nil, "go", "test", "./...") }

// tests against the running kernel's tcp/ip stack over a tun device, in a new
// network namespace. linux only
func Interop() error {
	if err := run("", nil, "go", "test", "-c", "-o", "bin/croll.test", "./pkg/croll"); err != nil {
		return err
	}
	return run("", []string{"CROLL_TUN=1"}, "unshare", "-Urn", "bin/croll.test", "-test.run", "Kernel", "-test.v")
}

// mutation testing of the stack, needs github.com/go-gremlins/gremlins
func Mutate() error {
	return run("", nil, "gremlins", "unleash", "./pkg/croll", "--schemata", "--timeout-coefficient", "3", "--timeout-max", "60s", "--output-statuses", "l")
}

// croll against gvisor, see bench/main.go. linux only
func Bench() error {
	if err := run("bench", nil, "go", "build", "-o", "../bin/crollbench", "."); err != nil {
		return err
	}
	return run("", nil, "unshare", "-Urn", "bin/crollbench", "-runs", "5", "-duration", "2s")
}

func run(dir string, env []string, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Dir, cmd.Env = dir, append(append(os.Environ(), "CGO_ENABLED=0"), env...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}
