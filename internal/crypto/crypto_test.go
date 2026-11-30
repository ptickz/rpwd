package crypto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

var fastParams = Params{Time: minTime, Memory: minMemory, Threads: minThreads}

func useFastParams(t *testing.T) {
	t.Helper()

	saved := defaultParams
	defaultParams = fastParams

	t.Cleanup(func() { defaultParams = saved })
}

func newVault(t *testing.T, password string) (*Header, []byte) {
	t.Helper()
	useFastParams(t)

	h, dek, err := New([]byte(password))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	return h, dek
}

func seal(t *testing.T, h *Header, dek, payload []byte) []byte {
	t.Helper()

	file, err := Seal(h, dek, payload)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	return file
}

func TestDefaultParamsAreValid(t *testing.T) {
	if err := defaultParams.validate(); err != nil {
		t.Fatal(err)
	}
}

func TestHeaderLayout(t *testing.T) {
	if headerSize != 128 {
		t.Fatalf("headerSize = %d, want 128", headerSize)
	}

	h, _ := newVault(t, "password")
	buf := h.marshal()

	if string(buf[:4]) != magic {
		t.Fatalf("magic = %q", buf[:4])
	}

	if v := binary.BigEndian.Uint16(buf[offVersion:]); v != headerVersion {
		t.Fatalf("version = %d", v)
	}

	if buf[offKDF] != kdfArgon2id {
		t.Fatalf("kdf = %d", buf[offKDF])
	}

	if got := binary.BigEndian.Uint32(buf[offMemory:]); got != fastParams.Memory {
		t.Fatalf("memory = %d", got)
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	h, dek := newVault(t, "password")
	payload := []byte("secret payload")

	file := seal(t, h, dek, payload)

	if len(file) != headerSize+len(payload)+tagSize {
		t.Fatalf("file size = %d", len(file))
	}

	if bytes.Contains(file, payload) {
		t.Fatal("payload stored in plain text")
	}

	_, got, err := Open(file, dek)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	if !bytes.Equal(got, payload) {
		t.Fatalf("payload = %q", got)
	}
}

func TestSealEmptyPayload(t *testing.T) {
	h, dek := newVault(t, "password")

	_, got, err := Open(seal(t, h, dek, nil), dek)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	if len(got) != 0 {
		t.Fatalf("payload = %q", got)
	}
}

func TestSealUsesFreshNonce(t *testing.T) {
	h, dek := newVault(t, "password")
	payload := []byte("same payload")

	a := seal(t, h, dek, payload)
	b := seal(t, h, dek, payload)

	if bytes.Equal(a[offNonceData:headerSize], b[offNonceData:headerSize]) {
		t.Fatal("data nonce reused between saves")
	}

	if bytes.Equal(a, b) {
		t.Fatal("two saves produced identical files")
	}
}

func TestUnlock(t *testing.T) {
	h, dek := newVault(t, "correct horse")
	file := seal(t, h, dek, []byte("x"))

	parsed, err := ParseHeader(file)
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}

	got, err := parsed.Unlock([]byte("correct horse"))
	if err != nil {
		t.Fatalf("Unlock: %v", err)
	}

	if !bytes.Equal(got, dek) {
		t.Fatal("unlocked DEK differs from the original")
	}

	if _, err := parsed.Unlock([]byte("wrong horse")); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("wrong password: err = %v", err)
	}
}

func TestNewGeneratesDistinctKeys(t *testing.T) {
	h1, dek1 := newVault(t, "password")
	h2, dek2 := newVault(t, "password")

	if bytes.Equal(dek1, dek2) {
		t.Fatal("same DEK for two vaults")
	}

	if h1.salt == h2.salt {
		t.Fatal("same salt for two vaults")
	}
}

func TestOpenWithWrongKey(t *testing.T) {
	h, dek := newVault(t, "password")
	file := seal(t, h, dek, []byte("x"))

	_, other := newVault(t, "password")

	if _, _, err := Open(file, other); !errors.Is(err, ErrCorrupted) {
		t.Fatalf("err = %v, want ErrCorrupted", err)
	}
}

func TestTamperingIsDetected(t *testing.T) {
	h, dek := newVault(t, "password")
	file := seal(t, h, dek, []byte("secret payload"))

	for i := range file {
		bad := bytes.Clone(file)
		bad[i] ^= 0x01

		if _, _, err := Open(bad, dek); err == nil {
			t.Fatalf("flipped byte %d was not detected", i)
		}
	}
}

func TestHeaderTamperingBreaksUnlock(t *testing.T) {
	h, dek := newVault(t, "password")
	file := seal(t, h, dek, []byte("x"))

	for _, off := range []int{offSalt, offNonceDEK, offEncDEK} {
		bad := bytes.Clone(file)
		bad[off] ^= 0x01

		parsed, err := ParseHeader(bad)
		if err != nil {
			t.Fatalf("offset %d: ParseHeader: %v", off, err)
		}

		if _, err := parsed.Unlock([]byte("password")); !errors.Is(err, ErrWrongPassword) {
			t.Fatalf("offset %d: err = %v, want ErrWrongPassword", off, err)
		}
	}
}

func TestParseHeader(t *testing.T) {
	h, dek := newVault(t, "password")
	file := seal(t, h, dek, nil)

	tests := []struct {
		name   string
		mutate func([]byte) []byte
		want   error
	}{
		{"too short", func(b []byte) []byte { return b[:headerSize+tagSize-1] }, ErrNotVault},
		{"bad magic", func(b []byte) []byte { b[0] = 'X'; return b }, ErrNotVault},
		{"bad version", func(b []byte) []byte { binary.BigEndian.PutUint16(b[offVersion:], 2); return b }, ErrUnsupportedVersion},
		{"bad kdf", func(b []byte) []byte { b[offKDF] = 9; return b }, ErrUnsupportedVersion},
		{"time too low", func(b []byte) []byte { binary.BigEndian.PutUint32(b[offTime:], 0); return b }, ErrCorrupted},
		{"time too high", func(b []byte) []byte { binary.BigEndian.PutUint32(b[offTime:], maxTime+1); return b }, ErrCorrupted},
		{"memory too low", func(b []byte) []byte { binary.BigEndian.PutUint32(b[offMemory:], minMemory-1); return b }, ErrCorrupted},
		{"memory too high", func(b []byte) []byte { binary.BigEndian.PutUint32(b[offMemory:], maxMemory+1); return b }, ErrCorrupted},
		{"no threads", func(b []byte) []byte { b[offThreads] = 0; return b }, ErrCorrupted},
		{"too many threads", func(b []byte) []byte { b[offThreads] = maxThreads + 1; return b }, ErrCorrupted},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseHeader(tt.mutate(bytes.Clone(file)))
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestParseHeaderRoundTrip(t *testing.T) {
	h, dek := newVault(t, "password")
	file := seal(t, h, dek, nil)

	parsed, err := ParseHeader(file)
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}

	if !bytes.Equal(parsed.marshal()[:offNonceData], h.marshal()[:offNonceData]) {
		t.Fatal("parsed header differs from the written one")
	}
}

func TestRewrapWithNewPassword(t *testing.T) {
	h, dek := newVault(t, "old password")
	file := seal(t, h, dek, []byte("entries"))

	newHeader, newDEK := newVault(t, "new password")

	_, payload, err := Open(file, dek)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	rotated := seal(t, newHeader, newDEK, payload)

	if _, _, err := Open(rotated, dek); err == nil {
		t.Fatal("old DEK opens the rotated vault")
	}

	parsed, _ := ParseHeader(rotated)
	if _, err := parsed.Unlock([]byte("old password")); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("old password: err = %v", err)
	}

	got, err := parsed.Unlock([]byte("new password"))
	if err != nil || !bytes.Equal(got, newDEK) {
		t.Fatalf("new password: err = %v", err)
	}
}

func TestBadKeyLength(t *testing.T) {
	h, dek := newVault(t, "password")
	file := seal(t, h, dek, nil)

	if _, err := Seal(h, dek[:10], nil); err == nil {
		t.Fatal("Seal accepted a short key")
	}

	if _, _, err := Open(file, dek[:10]); err == nil {
		t.Fatal("Open accepted a short key")
	}

	if err := wrapDEK(h, dek[:10], dek); err == nil {
		t.Fatal("wrapDEK accepted a short KEK")
	}

	if _, err := unwrapDEK(h, dek[:10]); err == nil {
		t.Fatal("unwrapDEK accepted a short KEK")
	}
}

func FuzzParseHeader(f *testing.F) {
	saved := defaultParams
	defaultParams = fastParams
	h, dek, _ := New([]byte("password"))
	defaultParams = saved

	file, _ := Seal(h, dek, []byte("x"))
	f.Add(file)
	f.Add([]byte(magic))

	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := ParseHeader(data)
		if err != nil {
			return
		}

		if err := parsed.params.validate(); err != nil {
			t.Fatalf("accepted invalid params: %v", err)
		}
	})
}
