package main

import (
	"os"

	"blackbox/internal/cli"
)

func main() {
	exitCode := cli.Run(os.Args)
	os.Exit(exitCode)
}
