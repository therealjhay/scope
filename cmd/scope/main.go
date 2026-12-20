// Command scope is the CLI entry point for SCOPE, the Stellar and Soroban
// security and verification tool.
package main

import (
	"fmt"
	"os"

	"github.com/therealjhay/scope/internal/version"
)

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "--version") {
		fmt.Println(version.Current().String())
		return
	}

	fmt.Fprintf(os.Stdout, "SCOPE — Stellar and Soroban Security and Verification Tool\n%s\n", version.Current().String())
	fmt.Fprintln(os.Stdout, "Use 'scope version' to inspect build metadata. Full CLI commands are being implemented in Milestone 2.")
}
