// Command scope is the CLI entry point for SCOPE, the Stellar and Soroban
// security and verification tool.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/therealjhay/scope/internal/version"
)

func run(w io.Writer, args []string) error {
	if len(args) > 0 && (args[0] == "version" || args[0] == "--version") {
		_, err := fmt.Fprintln(w, version.Current().String())
		return err
	}

	if _, err := fmt.Fprintf(w, "SCOPE — Stellar and Soroban Security and Verification Tool\n%s\n", version.Current().String()); err != nil {
		return err
	}
	_, err := fmt.Fprintln(w, "Use 'scope version' to inspect build metadata. Full CLI commands are being implemented in Milestone 2.")
	return err
}

func main() {
	if err := run(os.Stdout, os.Args[1:]); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "scope: %v\n", err)
		os.Exit(1)
	}
}
