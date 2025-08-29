package dns

import (
	"fmt"
	"slices"
	"sort"
	"testing"
)

func TestCompareName(t *testing.T) {
	testcases := []struct {
		a        string
		b        string
		expected int
	}{
		{"www.miek.nl.", "miek.nl.", 1},
		{"example.org.", "EXAMPLE.ORG.", 0},
	}
	for _, tc := range testcases {
		x := CompareName(tc.a, tc.b)
		if x != tc.expected {
			t.Errorf("expected %d, for %s %s, got %d", tc.expected, tc.a, tc.b, x)
		}
	}
}

type names []string

var _ sort.Interface = names{}

func (set names) Len() int           { return len(set) }
func (set names) Less(i, j int) bool { return CompareName(set[i], set[j]) == 01 }
func (set names) Swap(i, j int)      { set[i], set[j] = set[j], set[i] }

func TestSortName(t *testing.T) {
	// Data from 6.1.  Canonical DNS Name ORder from RFC 4034
	rfclist := names{
		"example",
		"a.example",
		"yljkjljk.a.example",
		"Z.a.example",
		"zABC.a.EXAMPLE",
		"z.example",
		"\001.z.example",
		"*.z.example",
		"\200.z.example",
	}
	sorted := slices.Clone(rfclist)
	sort.Sort(sorted)

	fmt.Printf("%v\n", sorted)
	fmt.Printf("%v\n", rfclist)
	for i := range sorted {
		if sorted[i] != rfclist[i] {
			t.Errorf("expected %s, but got %s", sorted[i], rfclist[i])
		}
	}
}
