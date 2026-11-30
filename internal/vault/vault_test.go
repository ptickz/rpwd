package vault

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func sample(title string) EntryData {
	return EntryData{
		Title:    title,
		Desc:     "desc of " + title,
		Login:    "root",
		Password: "secret-" + title,
	}
}

func TestAddAssignsSequentialIDs(t *testing.T) {
	var v Vault

	for want := uint32(1); want <= 3; want++ {
		id, err := v.Add(sample("e"), t0)
		if err != nil {
			t.Fatalf("Add: %v", err)
		}

		if id != want {
			t.Fatalf("id = %d, want %d", id, want)
		}
	}
}

func TestIDsAreNeverReused(t *testing.T) {
	var v Vault

	first, _ := v.Add(sample("a"), t0)
	second, _ := v.Add(sample("b"), t0)

	if err := v.Delete(second); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	third, err := v.Add(sample("c"), t0)
	if err != nil {
		t.Fatalf("Add: %v", err)
	}

	if third == first || third == second {
		t.Fatalf("id %d reused", third)
	}
}

func TestAddNormalizesTime(t *testing.T) {
	var v Vault

	local := time.Date(2026, 11, 30, 15, 4, 5, 999, time.FixedZone("GET", 4*3600))

	id, _ := v.Add(sample("a"), local)

	e, err := v.Get(id)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	want := local.UTC().Truncate(time.Second)
	if !e.CreatedAt.Equal(want) || e.CreatedAt.Location() != time.UTC {
		t.Fatalf("CreatedAt = %v, want %v in UTC", e.CreatedAt, want)
	}

	if !e.UpdatedAt.Equal(e.CreatedAt) {
		t.Fatalf("UpdatedAt = %v, want %v", e.UpdatedAt, e.CreatedAt)
	}
}

func TestAddIDsExhausted(t *testing.T) {
	v := Vault{nextID: math.MaxUint32}

	if _, err := v.Add(sample("a"), t0); !errors.Is(err, ErrIDsExhausted) {
		t.Fatalf("err = %v, want ErrIDsExhausted", err)
	}
}

func TestValidation(t *testing.T) {
	tests := []struct {
		name  string
		data  EntryData
		field string
	}{
		{"empty title", EntryData{Login: "l", Password: "p"}, "title"},
		{"empty login", EntryData{Title: "t", Password: "p"}, "login"},
		{"empty password", EntryData{Title: "t", Login: "l"}, "password"},
		{"long title", EntryData{Title: strings.Repeat("x", MaxTitleLoginLen+1), Login: "l", Password: "p"}, "title"},
		{"long desc", EntryData{Title: "t", Desc: strings.Repeat("x", MaxDescLen+1), Login: "l", Password: "p"}, "desc"},
		{"long password", EntryData{Title: "t", Login: "l", Password: strings.Repeat("x", MaxPasswrodLen+1)}, "password"},
		{"invalid utf-8", EntryData{Title: "t", Login: "\xff", Password: "p"}, "login"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var v Vault

			_, err := v.Add(tt.data, t0)

			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("err = %v, want *ValidationError", err)
			}

			if ve.Field != tt.field {
				t.Fatalf("field = %q, want %q", ve.Field, tt.field)
			}

			if len(v.List()) != 0 {
				t.Fatal("invalid entry was added")
			}
		})
	}
}

func TestValidationAllowsLimitsAndEmptyDesc(t *testing.T) {
	var v Vault

	d := EntryData{
		Title:    strings.Repeat("т", MaxTitleLoginLen/2),
		Login:    strings.Repeat("x", MaxTitleLoginLen),
		Password: strings.Repeat("x", MaxPasswrodLen),
	}

	if _, err := v.Add(d, t0); err != nil {
		t.Fatalf("Add: %v", err)
	}
}

func TestUpdate(t *testing.T) {
	var v Vault

	id, _ := v.Add(sample("a"), t0)
	later := t0.Add(time.Hour)

	e, err := v.Update(id, sample("b"), later)
	if err != nil {
		t.Fatalf("Update: %v", err)
	}

	if e.Data != sample("b") {
		t.Fatalf("Data = %+v", e.Data)
	}

	if !e.CreatedAt.Equal(t0) || !e.UpdatedAt.Equal(later) {
		t.Fatalf("CreatedAt = %v, UpdatedAt = %v", e.CreatedAt, e.UpdatedAt)
	}

	got, _ := v.Get(id)
	if got != e {
		t.Fatalf("Get = %+v, want %+v", got, e)
	}
}

func TestUpdateRejectsInvalidData(t *testing.T) {
	var v Vault

	id, _ := v.Add(sample("a"), t0)

	if _, err := v.Update(id, EntryData{}, t0); err == nil {
		t.Fatal("Update accepted empty data")
	}

	got, _ := v.Get(id)
	if got.Data != sample("a") {
		t.Fatalf("entry changed: %+v", got.Data)
	}
}

func TestNotFound(t *testing.T) {
	var v Vault

	if _, err := v.Get(1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get: err = %v", err)
	}

	if _, err := v.Update(1, sample("a"), t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Update: err = %v", err)
	}

	if err := v.Delete(1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete: err = %v", err)
	}
}

func TestListReturnsCopy(t *testing.T) {
	var v Vault

	_, _ = v.Add(sample("a"), t0)

	list := v.List()
	list[0].Data.Title = "changed"

	if got := v.List()[0].Data.Title; got != "a" {
		t.Fatalf("vault changed through List: %q", got)
	}
}

func TestErrorMessage(t *testing.T) {
	err := &ValidationError{Field: "title", Reason: "must not be empty"}

	if got := err.Error(); got != "invalid title: must not be empty" {
		t.Fatalf("Error() = %q", got)
	}
}
