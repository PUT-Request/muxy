package main

import (
	"fmt"
	"os"

	"muxy/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "muxy:", err)
		os.Exit(1)
	}
}
