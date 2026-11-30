package agent

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func socketPath(t *testing.T) string {
	t.Helper()

	dir, err := os.MkdirTemp("/tmp", "rpwd-test-")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	return filepath.Join(dir, "sock", "agent.sock")
}

func keyPayload(deadline time.Time, dek []byte) []byte {
	buf := binary.BigEndian.AppendUint64(nil, uint64(deadline.Unix()))

	return append(buf, dek...)
}

func testDEK() []byte {
	return bytes.Repeat([]byte{0xAB}, 32)
}

type served struct {
	done chan struct{}
	err  error
}

func startServer(t *testing.T, deadline time.Time) (string, *served) {
	t.Helper()

	sock := socketPath(t)
	s := &served{done: make(chan struct{})}

	go func() {
		s.err = Serve(bytes.NewReader(keyPayload(deadline, testDEK())), sock)
		close(s.done)
	}()

	t.Cleanup(func() {
		_ = Lock(sock)

		select {
		case <-s.done:
		case <-time.After(5 * time.Second):
			t.Error("agent did not stop")
		}
	})

	for range 100 {
		if _, err := os.Stat(sock); err == nil {
			return sock, s
		}

		time.Sleep(10 * time.Millisecond)
	}

	t.Fatal("agent socket did not appear")

	return "", nil
}

func TestGetKeyAndStatus(t *testing.T) {
	deadline := time.Now().Add(time.Hour).Truncate(time.Second)
	sock, _ := startServer(t, deadline)

	key, err := GetKey(sock)
	if err != nil {
		t.Fatalf("GetKey: %v", err)
	}

	if !bytes.Equal(key, testDEK()) {
		t.Fatalf("key = %x", key)
	}

	expires, err := Status(sock)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}

	if !expires.Equal(deadline) {
		t.Fatalf("expires = %v, want %v", expires, deadline)
	}
}

func TestSocketPermissions(t *testing.T) {
	sock, _ := startServer(t, time.Now().Add(time.Hour))

	info, err := os.Stat(filepath.Dir(sock))
	if err != nil {
		t.Fatal(err)
	}

	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Fatalf("socket dir perm = %o, want 700", perm)
	}
}

func TestLockStopsAgent(t *testing.T) {
	sock, s := startServer(t, time.Now().Add(time.Hour))

	if err := Lock(sock); err != nil {
		t.Fatalf("Lock: %v", err)
	}

	select {
	case <-s.done:
		if s.err != nil {
			t.Fatalf("Serve: %v", s.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after Lock")
	}

	if _, err := os.Stat(sock); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket left after lock: %v", err)
	}

	if _, err := GetKey(sock); !errors.Is(err, ErrNoAgent) {
		t.Fatalf("GetKey after lock: err = %v, want ErrNoAgent", err)
	}

	if err := Lock(sock); !errors.Is(err, ErrNoAgent) {
		t.Fatalf("second Lock: err = %v, want ErrNoAgent", err)
	}
}

func TestDeadlineInPast(t *testing.T) {
	sock := socketPath(t)
	done := make(chan error, 1)

	go func() { done <- Serve(bytes.NewReader(keyPayload(time.Now().Add(-time.Minute), testDEK())), sock) }()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve with an expired deadline kept running")
	}

	if _, err := GetKey(sock); !errors.Is(err, ErrNoAgent) {
		t.Fatalf("GetKey: err = %v, want ErrNoAgent", err)
	}
}

func TestExpiry(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the deadline")
	}

	sock, s := startServer(t, time.Now().Add(time.Second).Truncate(time.Second).Add(time.Second))

	if _, err := GetKey(sock); err != nil {
		t.Fatalf("GetKey before deadline: %v", err)
	}

	select {
	case <-s.done:
	case <-time.After(5 * time.Second):
		t.Fatal("agent did not stop at the deadline")
	}

	if _, err := GetKey(sock); !errors.Is(err, ErrNoAgent) {
		t.Fatalf("GetKey after deadline: err = %v, want ErrNoAgent", err)
	}
}

func TestBadPayload(t *testing.T) {
	for _, n := range []int{0, 39, 41} {
		err := Serve(bytes.NewReader(make([]byte, n)), socketPath(t))
		if err == nil {
			t.Fatalf("payload of %d bytes accepted", n)
		}
	}
}

func TestUnknownOp(t *testing.T) {
	sock, _ := startServer(t, time.Now().Add(time.Hour))

	_, err := call(sock, request{Op: "dance"})
	if err == nil || errors.Is(err, ErrNoAgent) {
		t.Fatalf("err = %v, want an agent error", err)
	}
}

func TestGarbageRequestIsIgnored(t *testing.T) {
	sock, _ := startServer(t, time.Now().Add(time.Hour))

	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	_, _ = conn.Write([]byte("not json\n"))
	_ = conn.Close()

	if _, err := GetKey(sock); err != nil {
		t.Fatalf("agent broken by a bad request: %v", err)
	}
}

func TestConcurrentClients(t *testing.T) {
	sock, _ := startServer(t, time.Now().Add(time.Hour))

	errs := make(chan error, 20)
	for range cap(errs) {
		go func() {
			_, err := GetKey(sock)
			errs <- err
		}()
	}

	for range cap(errs) {
		if err := <-errs; err != nil {
			t.Fatalf("GetKey: %v", err)
		}
	}
}

func TestStaleSocketIsRemoved(t *testing.T) {
	sock := socketPath(t)

	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}

	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	l.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = l.Close()

	if _, err := GetKey(sock); !errors.Is(err, ErrNoAgent) {
		t.Fatalf("err = %v, want ErrNoAgent", err)
	}

	if _, err := os.Stat(sock); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stale socket was not removed")
	}
}

func TestNoSocket(t *testing.T) {
	if _, err := Status(socketPath(t)); !errors.Is(err, ErrNoAgent) {
		t.Fatalf("err = %v, want ErrNoAgent", err)
	}
}

func TestBadResponse(t *testing.T) {
	sock := socketPath(t)

	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}

	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = l.Close() })

	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}

			var req request

			_ = json.NewDecoder(conn).Decode(&req)
			_, _ = conn.Write([]byte("garbage"))
			_ = conn.Close()
		}
	}()

	_, err = GetKey(sock)
	if err == nil || errors.Is(err, ErrNoAgent) {
		t.Fatalf("err = %v, want a decode error", err)
	}
}
