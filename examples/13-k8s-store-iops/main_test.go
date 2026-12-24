package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const runMain = "STOREIOPS_TEST_RUN_MAIN"

// TestMain turns the test binary into storeiops when runMain is set, so a test
// can run the real main() with its own arguments and see how it exits.
func TestMain(m *testing.M) {
	if os.Getenv(runMain) != "" {
		main()
		return
	}
	os.Exit(m.Run())
}

// An interval of zero or less must be a usage error like any other bad flag
// value, and it must be found before anything is set up. -path does not exist,
// so a run that gets past the interval check stops at the path, with exit
// status 1 and before any BPF code: running this needs no root. Building it
// needs what go build needs, storeiops.bpf.o and libbpf (see internal/magebpf).
func TestInterval(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	for _, tc := range []struct {
		interval string
		code     int
		want     []string
	}{
		{"0s", 2, []string{`invalid value "0s" for flag -interval: must be positive`, "Usage of"}},
		{"-1s", 2, []string{`invalid value "-1s" for flag -interval: must be positive`, "Usage of"}},
		{"1ns", 1, []string{"error: no such file or directory"}},
	} {
		t.Run(tc.interval, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-interval="+tc.interval, "-path="+missing)
			cmd.Env = append(os.Environ(), runMain+"=1")
			out, _ := cmd.CombinedOutput()
			if code := cmd.ProcessState.ExitCode(); code != tc.code {
				t.Errorf("exit status %d, want %d", code, tc.code)
			}
			for _, want := range tc.want {
				if !strings.Contains(string(out), want) {
					t.Errorf("output does not contain %q:\n%s", want, out)
				}
			}
		})
	}
}
