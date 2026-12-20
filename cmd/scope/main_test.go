package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunVersionFlag(t *testing.T) {
	var buf bytes.Buffer
	if err := run(&buf, []string{"version"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := buf.String()
	if !strings.HasPrefix(out, "scope ") {
		t.Fatalf("expected version line starting with 'scope ', got %q", out)
	}
}

func TestRunDefaultBanner(t *testing.T) {
	var buf bytes.Buffer
	if err := run(&buf, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "SCOPE — Stellar and Soroban Security and Verification Tool") {
		t.Fatalf("expected banner in output, got %q", out)
	}
}
