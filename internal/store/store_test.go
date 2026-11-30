package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ptickz/rpwd/internal/settings"
)

type env struct {
	vault   string
	backups string
	lock    string
}

func newEnv(t *testing.T) env {
	t.Helper()

	dir := filepath.Join(t.TempDir(), "data")

	return env{
		vault:   filepath.Join(dir, "vault.rpwd"),
		backups: filepath.Join(dir, "backups"),
		lock:    filepath.Join(dir, "vault.rpwd.lock"),
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	return b
}

func listBackups(t *testing.T, dir string) []string {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read backups dir: %v", err)
	}

	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}

	return names
}

func TestCreateAndRead(t *testing.T) {
	e := newEnv(t)

	if err := Create(e.vault, []byte("v1")); err != nil {
		t.Fatalf("Create: %v", err)
	}

	info, err := os.Stat(e.vault)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("vault perm = %o, want 600", perm)
	}

	dirInfo, err := os.Stat(filepath.Dir(e.vault))
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}

	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("dir perm = %o, want 700", perm)
	}

	got, insecure, err := Read(e.vault)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}

	if insecure {
		t.Fatal("fresh vault reported as insecure")
	}

	if string(got) != "v1" {
		t.Fatalf("data = %q", got)
	}
}

func TestCreateRefusesToOverwrite(t *testing.T) {
	e := newEnv(t)

	if err := Create(e.vault, []byte("v1")); err != nil {
		t.Fatalf("Create: %v", err)
	}

	if err := Create(e.vault, []byte("v2")); !errors.Is(err, ErrExists) {
		t.Fatalf("err = %v, want ErrExists", err)
	}

	if got := readFile(t, e.vault); string(got) != "v1" {
		t.Fatalf("vault overwritten: %q", got)
	}
}

func TestReadMissing(t *testing.T) {
	e := newEnv(t)

	if _, _, err := Read(e.vault); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("err = %v, want ErrNotInitialized", err)
	}
}

func TestReadReportsInsecurePermissions(t *testing.T) {
	e := newEnv(t)

	if err := Create(e.vault, []byte("v1")); err != nil {
		t.Fatalf("Create: %v", err)
	}

	if err := os.Chmod(e.vault, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	_, insecure, err := Read(e.vault)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}

	if !insecure {
		t.Fatal("0644 vault not reported as insecure")
	}
}

func TestReadDirectory(t *testing.T) {
	_, _, err := Read(t.TempDir())
	if err == nil || errors.Is(err, ErrNotInitialized) {
		t.Fatalf("err = %v, want a read error", err)
	}
}

func TestWriteReplacesAndBacksUp(t *testing.T) {
	e := newEnv(t)

	if err := Create(e.vault, []byte("v1")); err != nil {
		t.Fatalf("Create: %v", err)
	}

	warn, err := Write(e.vault, e.backups, []byte("v2"))
	if err != nil || warn != nil {
		t.Fatalf("Write: warn = %v, err = %v", warn, err)
	}

	if got := readFile(t, e.vault); string(got) != "v2" {
		t.Fatalf("vault = %q, want v2", got)
	}

	names := listBackups(t, e.backups)
	if len(names) != 1 {
		t.Fatalf("backups = %v, want 1", names)
	}

	if !strings.HasPrefix(names[0], "vault-") || !strings.HasSuffix(names[0], ".rpwd") {
		t.Fatalf("backup name = %q", names[0])
	}

	if got := readFile(t, filepath.Join(e.backups, names[0])); string(got) != "v1" {
		t.Fatalf("backup = %q, want v1", got)
	}

	info, _ := os.Stat(e.vault)
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("vault perm after write = %o, want 600", perm)
	}
}

func TestWriteLeavesNoTempFiles(t *testing.T) {
	e := newEnv(t)

	if err := Create(e.vault, []byte("v1")); err != nil {
		t.Fatalf("Create: %v", err)
	}

	if _, err := Write(e.vault, e.backups, []byte("v2")); err != nil {
		t.Fatalf("Write: %v", err)
	}

	matches, _ := filepath.Glob(filepath.Join(filepath.Dir(e.vault), "*.tmp"))
	if len(matches) != 0 {
		t.Fatalf("temp files left: %v", matches)
	}
}

func TestWriteWithoutVault(t *testing.T) {
	e := newEnv(t)

	if err := os.MkdirAll(filepath.Dir(e.vault), 0o700); err != nil {
		t.Fatal(err)
	}

	if _, err := Write(e.vault, e.backups, []byte("v1")); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("err = %v, want ErrNotInitialized", err)
	}

	if _, err := os.Stat(e.vault); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("Write created a vault that was never initialized")
	}
}

func TestWriteMissingDir(t *testing.T) {
	e := newEnv(t)

	if _, err := Write(e.vault, e.backups, []byte("v1")); err == nil {
		t.Fatal("Write succeeded without a vault directory")
	}
}

func TestWriteBackupFailureIsWarning(t *testing.T) {
	e := newEnv(t)

	if err := Create(e.vault, []byte("v1")); err != nil {
		t.Fatalf("Create: %v", err)
	}

	if err := os.WriteFile(e.backups, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	warn, err := Write(e.vault, e.backups, []byte("v2"))
	if err != nil {
		t.Fatalf("Write: %v", err)
	}

	if warn == nil {
		t.Fatal("no warning when backups dir is unusable")
	}

	if got := readFile(t, e.vault); string(got) != "v2" {
		t.Fatalf("vault = %q, want v2", got)
	}
}

func TestBackupRotation(t *testing.T) {
	e := newEnv(t)

	if err := Create(e.vault, []byte("v0")); err != nil {
		t.Fatalf("Create: %v", err)
	}

	if err := os.MkdirAll(e.backups, 0o700); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"vault-00000000T000000.000Z.rpwd", "vault-00000000T000001.000Z.rpwd"} {
		if err := os.WriteFile(filepath.Join(e.backups, name), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for _, name := range []string{"notes.txt", "vault-keep.bak"} {
		if err := os.WriteFile(filepath.Join(e.backups, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for i := range settings.BackupsKeep + 3 {
		if _, err := Write(e.vault, e.backups, []byte{byte(i)}); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}

	var backups []string

	names := listBackups(t, e.backups)
	for _, n := range names {
		if strings.HasPrefix(n, "vault-") && strings.HasSuffix(n, ".rpwd") {
			backups = append(backups, n)
		}
	}

	if len(backups) != settings.BackupsKeep {
		t.Fatalf("backups = %d, want %d", len(backups), settings.BackupsKeep)
	}

	for _, n := range []string{"vault-00000000T000000.000Z.rpwd", "vault-00000000T000001.000Z.rpwd"} {
		for _, b := range backups {
			if b == n {
				t.Fatalf("oldest backup %s was kept", n)
			}
		}
	}

	if len(names)-len(backups) != 2 {
		t.Fatalf("foreign files removed: %v", names)
	}
}

func TestWriteNewFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dump.rpwd")

	if err := WriteNewFile(path, []byte("dump")); err != nil {
		t.Fatalf("WriteNewFile: %v", err)
	}

	if got := readFile(t, path); !bytes.Equal(got, []byte("dump")) {
		t.Fatalf("data = %q", got)
	}

	info, _ := os.Stat(path)
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("perm = %o, want 600", perm)
	}

	if err := WriteNewFile(path, []byte("again")); !errors.Is(err, ErrExists) {
		t.Fatalf("err = %v, want ErrExists", err)
	}

	if err := WriteNewFile(filepath.Join(t.TempDir(), "missing", "dump"), nil); err == nil {
		t.Fatal("WriteNewFile succeeded in a missing directory")
	}
}

func TestLockIsExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.lock")

	unlock, err := Lock(path)
	if err != nil {
		t.Fatalf("Lock: %v", err)
	}

	acquired := make(chan func() error)

	go func() {
		second, err := Lock(path)
		if err != nil {
			t.Errorf("second Lock: %v", err)
		}

		acquired <- second
	}()

	select {
	case <-acquired:
		t.Fatal("second Lock acquired while the first is held")
	case <-time.After(100 * time.Millisecond):
	}

	if err := unlock(); err != nil {
		t.Fatalf("unlock: %v", err)
	}

	second := <-acquired
	if second != nil {
		_ = second()
	}
}

func TestLockMissingDir(t *testing.T) {
	if _, err := Lock(filepath.Join(t.TempDir(), "missing", "vault.lock")); err == nil {
		t.Fatal("Lock succeeded in a missing directory")
	}
}

func TestCreateUnderFile(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "file")

	if err := os.WriteFile(parent, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := Create(filepath.Join(parent, "vault.rpwd"), []byte("v1")); err == nil {
		t.Fatal("Create succeeded under a regular file")
	}
}

func TestWriteBackupDirNotWritable(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores directory permissions")
	}

	e := newEnv(t)

	if err := Create(e.vault, []byte("v1")); err != nil {
		t.Fatalf("Create: %v", err)
	}

	if err := os.MkdirAll(e.backups, 0o500); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.Chmod(e.backups, 0o700) })

	warn, err := Write(e.vault, e.backups, []byte("v2"))
	if err != nil {
		t.Fatalf("Write: %v", err)
	}

	if warn == nil {
		t.Fatal("no warning when backup cannot be created")
	}
}

func TestWriteOverDirectory(t *testing.T) {
	e := newEnv(t)

	if err := os.MkdirAll(filepath.Join(e.vault, "inner"), 0o700); err != nil {
		t.Fatal(err)
	}

	if _, err := Write(e.vault, e.backups, []byte("v1")); err == nil {
		t.Fatal("Write replaced a non-empty directory")
	}
}

func TestReadUnreadable(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores file permissions")
	}

	e := newEnv(t)

	if err := Create(e.vault, []byte("v1")); err != nil {
		t.Fatalf("Create: %v", err)
	}

	if err := os.Chmod(e.vault, 0o000); err != nil {
		t.Fatal(err)
	}

	_, _, err := Read(e.vault)
	if err == nil || errors.Is(err, ErrNotInitialized) {
		t.Fatalf("err = %v, want an open error", err)
	}
}
