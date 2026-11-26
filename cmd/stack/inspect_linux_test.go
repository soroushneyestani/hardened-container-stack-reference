package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseProcessStatus(t *testing.T) {
	const status = `Name:	stack
Uid:	111	65532	222	333
Gid:	111	65532	222	333
CapEff:	0000000000000000
CapPrm:	0000000000000001
CapBnd:	0000000000000002
NoNewPrivs:	1
Seccomp:	2
`
	result, err := parseProcessStatus(status)
	if err != nil {
		t.Fatal(err)
	}
	want := runtimeInspection{
		UID: 65532, GID: 65532, NoNewPrivs: 1, Seccomp: 2,
		CapEff: "0000000000000000", CapPrm: "0000000000000001", CapBnd: "0000000000000002",
	}
	if result != want {
		t.Fatalf("parseProcessStatus() = %+v, want %+v", result, want)
	}
	for _, test := range []struct {
		field, original, invalid string
	}{
		{"Uid", "111\t65532", "111\tinvalid"},
		{"Seccomp", "Seccomp:", "Unknown:"},
		{"CapBnd", "0000000000000002", "invalid"},
	} {
		t.Run(test.field, func(t *testing.T) {
			invalid := strings.Replace(status, test.original, test.invalid, 1)
			if _, err := parseProcessStatus(invalid); err == nil || !strings.Contains(err.Error(), test.field) {
				t.Fatalf("parseProcessStatus() = %v, want a %s error", err, test.field)
			}
		})
	}
}

func TestProbeWritePreservesMarker(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime-probe")
	const original = "existing marker data"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if result, err := probeWrite(path); result != "writable" || err != nil {
		t.Fatalf("probeWrite() = %q, %v", result, err)
	}
	if contents, err := os.ReadFile(path); string(contents) != original || err != nil {
		t.Fatalf("marker contents = %q, %v", contents, err)
	}
	if result, err := probeWrite(path + "-missing"); result != "" || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("probeWrite() on a missing marker = %q, %v", result, err)
	}
}
