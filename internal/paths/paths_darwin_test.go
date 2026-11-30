package paths

import "testing"

func TestDarwinPaths(t *testing.T) {
	t.Setenv("HOME", "/Users/test")
	t.Setenv("TMPDIR", "/tmp/t/")

	vault, err := VaultFile()
	if err != nil {
		t.Fatalf("VaultFile: %v", err)
	}

	if want := "/Users/test/Library/Application Support/rpwd/vault.rpwd"; vault != want {
		t.Fatalf("vault = %s, want %s", vault, want)
	}

	sock, err := SocketFile()
	if err != nil {
		t.Fatalf("SocketFile: %v", err)
	}

	if want := "/tmp/t/rpwd/agent.sock"; sock != want {
		t.Fatalf("socket = %s, want %s", sock, want)
	}
}
