package vault

import (
	"encoding/binary"
	"errors"
	"reflect"
	"testing"
	"time"
)

func filled(t *testing.T) *Vault {
	t.Helper()

	var v Vault

	for _, title := range []string{"a", "б", "c"} {
		if _, err := v.Add(sample(title), t0); err != nil {
			t.Fatalf("Add: %v", err)
		}
	}

	if err := v.Delete(2); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	if _, err := v.Update(3, sample("c2"), t0.Add(time.Minute)); err != nil {
		t.Fatalf("Update: %v", err)
	}

	return &v
}

func marshal(t *testing.T, v *Vault) []byte {
	t.Helper()

	b, err := v.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}

	return b
}

func TestRoundTrip(t *testing.T) {
	v := filled(t)

	var got Vault
	if err := got.UnmarshalBinary(marshal(t, v)); err != nil {
		t.Fatalf("UnmarshalBinary: %v", err)
	}

	if !reflect.DeepEqual(&got, v) {
		t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", got, *v)
	}

	id, err := got.Add(sample("d"), t0)
	if err != nil {
		t.Fatalf("Add after load: %v", err)
	}

	if id != 4 {
		t.Fatalf("next id after load = %d, want 4", id)
	}
}

func TestRoundTripEmpty(t *testing.T) {
	var v, got Vault

	if err := got.UnmarshalBinary(marshal(t, &v)); err != nil {
		t.Fatalf("UnmarshalBinary: %v", err)
	}

	if len(got.List()) != 0 {
		t.Fatalf("entries = %d, want 0", len(got.List()))
	}
}

func TestLayout(t *testing.T) {
	var v Vault

	_, _ = v.Add(EntryData{Title: "t", Login: "l", Password: "p"}, t0)

	b := marshal(t, &v)

	want := 2 + 4 + 4 + minEntrySize + 3
	if len(b) != want {
		t.Fatalf("len = %d, want %d", len(b), want)
	}

	if ver := binary.BigEndian.Uint16(b); ver != payloadV1 {
		t.Fatalf("version = %d", ver)
	}

	if next := binary.BigEndian.Uint32(b[2:]); next != 2 {
		t.Fatalf("next id = %d", next)
	}

	if count := binary.BigEndian.Uint32(b[6:]); count != 1 {
		t.Fatalf("count = %d", count)
	}
}

func TestUnmarshalRejectsTruncated(t *testing.T) {
	b := marshal(t, filled(t))

	for n := range len(b) {
		var v Vault
		if err := v.UnmarshalBinary(b[:n]); !errors.Is(err, ErrCorrupted) {
			t.Fatalf("len %d: err = %v, want ErrCorrupted", n, err)
		}
	}
}

func TestUnmarshalRejectsTrailingBytes(t *testing.T) {
	b := append(marshal(t, filled(t)), 0)

	var v Vault
	if err := v.UnmarshalBinary(b); !errors.Is(err, ErrCorrupted) {
		t.Fatalf("err = %v, want ErrCorrupted", err)
	}
}

func TestUnmarshalRejectsUnknownVersion(t *testing.T) {
	b := marshal(t, filled(t))
	binary.BigEndian.PutUint16(b, 99)

	var v Vault
	if err := v.UnmarshalBinary(b); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("err = %v, want ErrUnsupportedVersion", err)
	}
}

func TestUnmarshalRejectsBadIDs(t *testing.T) {
	tests := []struct {
		name string
		v    Vault
	}{
		{"zero id", Vault{nextID: 5, entries: []Entry{{ID: 0, Data: sample("a")}}}},
		{"id not below next id", Vault{nextID: 3, entries: []Entry{{ID: 3, Data: sample("a")}}}},
		{"ids not increasing", Vault{nextID: 5, entries: []Entry{{ID: 2, Data: sample("a")}, {ID: 1, Data: sample("b")}}}},
		{"duplicate ids", Vault{nextID: 5, entries: []Entry{{ID: 2, Data: sample("a")}, {ID: 2, Data: sample("b")}}}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var v Vault
			if err := v.UnmarshalBinary(marshal(t, &tt.v)); !errors.Is(err, ErrCorrupted) {
				t.Fatalf("err = %v, want ErrCorrupted", err)
			}
		})
	}
}

func TestUnmarshalRejectsInvalidEntry(t *testing.T) {
	bad := Vault{nextID: 2, entries: []Entry{{ID: 1, Data: EntryData{Title: "t", Login: "l"}}}}

	var v Vault

	err := v.UnmarshalBinary(marshal(t, &bad))
	if !errors.Is(err, ErrCorrupted) {
		t.Fatalf("err = %v, want ErrCorrupted", err)
	}

	var ve *ValidationError
	if !errors.As(err, &ve) || ve.Field != "password" {
		t.Fatalf("err = %v, want wrapped ValidationError for password", err)
	}
}

func TestUnmarshalRejectsHugeCount(t *testing.T) {
	b := binary.BigEndian.AppendUint16(nil, payloadV1)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = binary.BigEndian.AppendUint32(b, 1<<31)

	var v Vault
	if err := v.UnmarshalBinary(b); !errors.Is(err, ErrCorrupted) {
		t.Fatalf("err = %v, want ErrCorrupted", err)
	}
}

func TestUnmarshalKeepsVaultOnError(t *testing.T) {
	v := filled(t)
	before := v.List()

	if err := v.UnmarshalBinary([]byte{0, 1, 0}); err == nil {
		t.Fatal("UnmarshalBinary accepted garbage")
	}

	if !reflect.DeepEqual(v.List(), before) {
		t.Fatal("vault changed after failed UnmarshalBinary")
	}
}

func FuzzUnmarshal(f *testing.F) {
	var v Vault

	_, _ = v.Add(sample("a"), t0)

	b, _ := v.MarshalBinary()
	f.Add(b)
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		var v Vault
		if err := v.UnmarshalBinary(data); err != nil {
			return
		}

		again, err := v.MarshalBinary()
		if err != nil {
			t.Fatalf("MarshalBinary: %v", err)
		}

		var w Vault
		if err := w.UnmarshalBinary(again); err != nil {
			t.Fatalf("re-read of accepted payload failed: %v", err)
		}
	})
}
