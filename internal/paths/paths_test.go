package paths

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestDataFilesShareDir(t *testing.T) {
	t.Setenv("HOME", "/home/test")

	vault, err := VaultFile()
	if err != nil {
		t.Fatalf("VaultFile: %v", err)
	}

	dir := filepath.Dir(vault)

	for name, f := range map[string]func() (string, error){
		"backups": BackupsDir,
		"lock":    LockFile,
	} {
		p, err := f()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		if filepath.Dir(p) != dir {
			t.Fatalf("%s = %s, want it in %s", name, p, dir)
		}
	}

	if filepath.Base(vault) != vaultName {
		t.Fatalf("vault file = %s", vault)
	}
}

func TestSocketTooLong(t *testing.T) {
	long := "/" + strings.Repeat("x", maxSocketPath)
	t.Setenv("TMPDIR", long)
	t.Setenv("XDG_RUNTIME_DIR", long)

	if _, err := SocketFile(); err == nil {
		t.Fatal("SocketFile accepted a path longer than the limit")
	}
}
