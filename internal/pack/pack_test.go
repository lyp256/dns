package pack

import (
	"fmt"
	"maps"
	"testing"
)

func TestName(t *testing.T) {
	newmap := func(a ...any) map[string]uint16 {
		m := map[string]uint16{}
		for i := 0; i < len(a); i += 2 {
			m[a[i].(string)] = uint16(a[i+1].(int))
		}
		return m
	}

	testcases := []struct {
		in   string
		ok   bool
		comp map[string]uint16
	}{
		{`www.this.is.an.example.org.`, true, newmap("this.is.an.example.org.", 4, "www.this.is.an.example.org.", 0,
			"an.example.org.", 12, "example.org.", 15, "is.an.example.org.", 9, "org.", 23)},
		{`www.example.org.`, true, newmap("www.example.org.", 0, "example.org.", 4, "org.", 12)},
		{`www.example.org`, false, nil},
		{`org.`, true, newmap("org.", 0)},
		{`.`, true, newmap()},
		{`..`, false, nil},
		{`.org`, false, nil},
		{`www..example.org.`, false, nil},
		{`www.example.org..`, false, nil},
	}
	// Escaped dots and backslashes in labels.
	testcases = append(testcases,
		struct {
			in   string
			ok   bool
			comp map[string]uint16
		}{`support\.norrland.nordlo.com.`, true, newmap(`support\.norrland.nordlo.com.`, 0, "nordlo.com.", 17, "com.", 24)},
		struct {
			in   string
			ok   bool
			comp map[string]uint16
		}{`a\\b.example.com.`, true, newmap(`a\\b.example.com.`, 0, "example.com.", 4, "com.", 12)},
	)

	buf := make([]byte, 256)
	for i, tc := range testcases {
		t.Run(fmt.Sprintf("test %d", i), func(t *testing.T) {
			comp := map[string]uint16{}
			_, got := Name(tc.in, buf, 0, comp, true)
			if (got == nil) != tc.ok {
				t.Errorf("expected %t for name %q: %v", tc.ok, tc.in, got)
			}
			if !tc.ok {
				return
			}
			if !maps.Equal(comp, tc.comp) {
				t.Errorf("expected compression map\n %v, got\n %v", tc.comp, comp)
			}
		})
	}
}

func TestNameEscapedWireBytes(t *testing.T) {
	// Verify that packing "support\.norrland.nordlo.com." produces the correct
	// wire-format bytes: a single 16-byte label "support.norrland" (with a
	// literal dot), followed by "nordlo" and "com".
	buf := make([]byte, 256)
	off, err := Name(`support\.norrland.nordlo.com.`, buf, 0, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{
		16, 's', 'u', 'p', 'p', 'o', 'r', 't', '.', 'n', 'o', 'r', 'r', 'l', 'a', 'n', 'd',
		6, 'n', 'o', 'r', 'd', 'l', 'o',
		3, 'c', 'o', 'm',
		0,
	}
	got := buf[:off]
	if len(got) != len(want) {
		t.Fatalf("length mismatch: got %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("byte %d: got %d (%c), want %d (%c)", i, got[i], got[i], want[i], want[i])
		}
	}
}

func BenchmarkName(b *testing.B) {
	buf := make([]byte, 256)
	s := "wwww.example.org."
	for b.Loop() {
		Name(s, buf, 0, nil, false)
	}
}
