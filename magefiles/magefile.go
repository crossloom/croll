//go:build mage

package main

import (
	"os"
	"os/exec"
)

var Default = Test

// unit tests over an in-memory link
func Test() error { return run("", nil, "go", "test", "./...") }

func run(dir string, env []string, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Dir, cmd.Env = dir, append(append(os.Environ(), "CGO_ENABLED=0"), env...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}
