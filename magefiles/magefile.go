//go:build mage

package main

import (
	"os"
	"os/exec"
)

var Default = Test

// unit tests over an in-memory link
func Test() error { return run("", nil, "go", "test", "./...") }

// mutation testing of the stack, needs github.com/go-gremlins/gremlins
func Mutate() error {
	return run("", nil, "gremlins", "unleash", "./pkg/croll", "--schemata", "--timeout-coefficient", "3", "--timeout-max", "60s", "--output-statuses", "l")
}

func run(dir string, env []string, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Dir, cmd.Env = dir, append(append(os.Environ(), "CGO_ENABLED=0"), env...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}
