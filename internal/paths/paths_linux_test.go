package paths

import (
	"fmt"
	"os"
	"testing"
)

func TestLinuxPaths(t *testing.T) {
	t.Setenv("HOME", "/home/test")
	t.Setenv("XDG_DATA_HOME", "/ignored")
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")

	vault, err := VaultFile()
	if err != nil {
		t.Fatalf("VaultFile: %v", err)
	}

	if want := "/home/test/.local/share/rpwd/vault.rpwd"; vault != want {
		t.Fatalf("vault = %s, want %s", vault, want)
	}

	sock, err := SocketFile()
	if err != nil {
		t.Fatalf("SocketFile: %v", err)
	}

	if want := "/run/user/1000/rpwd/agent.sock"; sock != want {
		t.Fatalf("socket = %s, want %s", sock, want)
	}
}

func TestLinuxSocketWithoutRuntimeDir(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("TMPDIR", "/tmp")

	sock, err := SocketFile()
	if err != nil {
		t.Fatalf("SocketFile: %v", err)
	}

	if want := fmt.Sprintf("/tmp/rpwd-%d/agent.sock", os.Getuid()); sock != want {
		t.Fatalf("socket = %s, want %s", sock, want)
	}
}
