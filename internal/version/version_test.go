package version

import (
	"runtime"
	"strings"
	"testing"
)

func TestCurrentReturnsPopulatedInfo(t *testing.T) {
	info := Current()

	if info.Version == "" {
		t.Fatal("expected non-empty Version")
	}
	if info.GoVersion != runtime.Version() {
		t.Fatalf("expected GoVersion %q, got %q", runtime.Version(), info.GoVersion)
	}
	wantPlatform := runtime.GOOS + "/" + runtime.GOARCH
	if info.Platform != wantPlatform {
		t.Fatalf("expected Platform %q, got %q", wantPlatform, info.Platform)
	}
}

func TestInfoStringContainsFields(t *testing.T) {
	info := Info{
		Version:   "0.1.0-test",
		Commit:    "abc1234",
		BuildDate: "2026-12-20T00:00:00Z",
		GoVersion: "go1.27.5",
		Platform:  "darwin/arm64",
	}

	got := info.String()
	for _, want := range []string{"scope 0.1.0-test", "abc1234", "2026-12-20T00:00:00Z", "go1.27.5", "darwin/arm64"} {
		if !strings.Contains(got, want) {
			t.Errorf("expected %q to contain %q", got, want)
		}
	}
}
