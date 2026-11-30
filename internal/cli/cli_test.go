package cli_test

import (
	"bytes"
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ptickz/rpwd/internal/cli"
)

const (
	master    = "correct horse battery"
	newMaster = "staple battery horse"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "__agent" {
		os.Exit(cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}

	os.Exit(m.Run())
}

type result struct {
	code   int
	stdout string
	stderr string
}

type sandbox struct {
	t   *testing.T
	dir string
}

func newSandbox(t *testing.T) *sandbox {
	t.Helper()

	dir, err := os.MkdirTemp("/tmp", "rpwd-cli-")
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("HOME", filepath.Join(dir, "home"))
	t.Setenv("TMPDIR", dir)
	t.Setenv("XDG_RUNTIME_DIR", dir)

	s := &sandbox{t: t, dir: dir}

	t.Cleanup(func() {
		s.run("", "lock")

		_ = os.RemoveAll(dir)
	})

	return s
}

func (s *sandbox) run(stdin string, args ...string) result {
	s.t.Helper()

	var out, errb bytes.Buffer

	code := cli.Run(args, strings.NewReader(stdin), &out, &errb)

	return result{code: code, stdout: out.String(), stderr: errb.String()}
}

func (s *sandbox) must(stdin string, args ...string) result {
	s.t.Helper()

	r := s.run(stdin, args...)
	if r.code != 0 {
		s.t.Fatalf("rpwd %s: exit %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), r.code, r.stdout, r.stderr)
	}

	return r
}

func (s *sandbox) expect(code int, stdin string, args ...string) result {
	s.t.Helper()

	r := s.run(stdin, args...)
	if r.code != code {
		s.t.Fatalf("rpwd %s: exit %d, want %d\nstdout: %s\nstderr: %s",
			strings.Join(args, " "), r.code, code, r.stdout, r.stderr)
	}

	return r
}

func lines(ss ...string) string {
	return strings.Join(ss, "\n") + "\n"
}

func (s *sandbox) init() {
	s.t.Helper()
	s.must(lines(master, master), "init")
}

func TestUsage(t *testing.T) {
	s := newSandbox(t)

	r := s.must("", "--help")
	if !strings.Contains(r.stdout, "init") || strings.Contains(r.stdout, "__agent") {
		t.Fatalf("usage:\n%s", r.stdout)
	}

	s.expect(1, "")
	s.expect(1, "", "frobnicate")
}

func TestInit(t *testing.T) {
	s := newSandbox(t)

	s.expect(4, "", "ls")
	s.expect(1, lines("short", "short"), "init")
	s.expect(1, lines(master, master+"x"), "init")
	s.init()
	s.expect(1, lines(master, master), "init")

	matches, _ := filepath.Glob(filepath.Join(s.dir, "home", "*", "*", "rpwd", "vault.rpwd"))
	if len(matches) == 0 {
		matches, _ = filepath.Glob(filepath.Join(s.dir, "home", ".local", "share", "rpwd", "vault.rpwd"))
	}

	if len(matches) != 1 {
		t.Fatalf("vault file not found in sandbox: %v", matches)
	}

	info, err := os.Stat(matches[0])
	if err != nil {
		t.Fatal(err)
	}

	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("vault perm = %o", perm)
	}
}

func TestEntryLifecycle(t *testing.T) {
	s := newSandbox(t)
	s.init()

	r := s.must(lines(master, "github", "work account", "root", "s3cret", "s3cret"), "add")
	if !strings.Contains(r.stdout, "entry added: 1") {
		t.Fatalf("add: %s", r.stdout)
	}

	if r := s.must("", "status"); !strings.Contains(r.stdout, "unlocked until") {
		t.Fatalf("status after unlock: %s", r.stdout)
	}

	s.must(lines("gitlab", "", "admin", "pa55", "pa55"), "add")

	r = s.must("", "ls")
	for _, want := range []string{"ID", "github", "work account", "gitlab", "admin"} {
		if !strings.Contains(r.stdout, want) {
			t.Fatalf("ls missing %q:\n%s", want, r.stdout)
		}
	}

	if r := s.must("", "show", "1", "--print"); r.stdout != "s3cret\n" {
		t.Fatalf("show --print = %q", r.stdout)
	}

	s.expect(1, lines("", "", "", "new", "other"), "edit", "1")
	s.must(lines("", "", "deploy", ""), "edit", "1")

	if r := s.must("", "show", "1", "--print"); r.stdout != "s3cret\n" {
		t.Fatalf("password changed by an edit that kept it: %q", r.stdout)
	}

	if r := s.must("", "ls"); !strings.Contains(r.stdout, "deploy") || !strings.Contains(r.stdout, "work account") {
		t.Fatalf("edit did not keep or change fields:\n%s", r.stdout)
	}

	s.must(lines("", "", "", "n3w", "n3w"), "edit", "1")

	if r := s.must("", "show", "1", "--print"); r.stdout != "n3w\n" {
		t.Fatalf("password after edit = %q", r.stdout)
	}

	if r := s.must(lines("n"), "rm", "1"); !strings.Contains(r.stderr, "cancelled") {
		t.Fatalf("rm without confirmation: %s", r.stderr)
	}

	s.must(lines("y"), "rm", "1")
	s.expect(3, "", "show", "1", "--print")
	s.expect(3, "", "edit", "1")
	s.expect(1, "", "show", "abc")

	if r := s.must(lines("third", "", "x", "p", "p"), "add"); !strings.Contains(r.stdout, "entry added: 3") {
		t.Fatalf("id reused after delete: %s", r.stdout)
	}
}

func TestLockAndWrongPassword(t *testing.T) {
	s := newSandbox(t)
	s.init()
	s.must(lines(master, "github", "", "root", "p", "p"), "add")

	if r := s.must("", "lock"); r.stdout != "locked\n" {
		t.Fatalf("lock = %q", r.stdout)
	}

	if r := s.must("", "lock"); r.stdout != "already locked\n" {
		t.Fatalf("second lock = %q", r.stdout)
	}

	if r := s.must("", "status"); r.stdout != "locked\n" {
		t.Fatalf("status = %q", r.stdout)
	}

	s.expect(2, lines("wrong password!"), "ls")

	if r := s.must(lines(master), "ls"); !strings.Contains(r.stdout, "github") {
		t.Fatalf("ls after unlock:\n%s", r.stdout)
	}
}

func TestPasswd(t *testing.T) {
	s := newSandbox(t)
	s.init()
	s.must(lines(master, "github", "", "root", "p", "p"), "add")

	s.expect(2, lines("wrong password!", newMaster, newMaster), "passwd")
	s.expect(1, lines(master, "short", "short"), "passwd")
	s.must(lines(master, newMaster, newMaster), "passwd")

	if r := s.must("", "status"); r.stdout != "locked\n" {
		t.Fatalf("agent still unlocked after passwd: %q", r.stdout)
	}

	s.expect(2, lines(master), "ls")

	if r := s.must(lines(newMaster), "ls"); !strings.Contains(r.stdout, "github") {
		t.Fatalf("entries lost after passwd:\n%s", r.stdout)
	}
}

func TestDump(t *testing.T) {
	s := newSandbox(t)
	s.init()
	s.must(lines(master, "github", "a, \"quoted\" desc", "root", "p,1", "p,1"), "add")
	s.must("", "lock")

	out := t.TempDir()

	s.expect(1, "", "dump")
	s.expect(1, "", "dump", filepath.Join(out, "missing"))
	s.must("", "dump", out)
	s.must(lines(master), "dump", out, "--decrypt")

	encrypted, _ := filepath.Glob(filepath.Join(out, "rpwd-dump-*.rpwd"))
	if len(encrypted) != 1 {
		t.Fatalf("encrypted dumps: %v", encrypted)
	}

	raw, err := os.ReadFile(encrypted[0])
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.HasPrefix(raw, []byte("RPWD")) || bytes.Contains(raw, []byte("github")) {
		t.Fatal("encrypted dump is not an encrypted vault")
	}

	plain, _ := filepath.Glob(filepath.Join(out, "rpwd-dump-*.csv"))
	if len(plain) != 1 {
		t.Fatalf("csv dumps: %v", plain)
	}

	f, err := os.Open(plain[0])
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = f.Close() }()

	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatalf("csv: %v", err)
	}

	want := [][]string{
		{"title", "login", "password", "description"},
		{"github", "root", "p,1", "a, \"quoted\" desc"},
	}

	if len(rows) != len(want) {
		t.Fatalf("rows = %q", rows)
	}

	for i := range want {
		if strings.Join(rows[i], "|") != strings.Join(want[i], "|") {
			t.Fatalf("row %d = %q, want %q", i, rows[i], want[i])
		}
	}
}

func TestControlCharsAreSanitized(t *testing.T) {
	s := newSandbox(t)
	s.init()
	s.must(lines(master, "evil\x1b[2Jtitle", "", "root", "p", "p"), "add")

	if r := s.must("", "ls"); strings.Contains(r.stdout, "\x1b") {
		t.Fatalf("escape sequence printed by ls: %q", r.stdout)
	}
}
