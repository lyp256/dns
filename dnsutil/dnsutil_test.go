package dnsutil

import (
	"testing"
)

func TestTrim(t *testing.T) {
	tests := []struct {
		qname    string
		zone     string
		expected string
	}{
		{"a.example.org", "example.org", "a"},
		{"a.b.example.org", "example.org", "a.b"},
		{"b.", ".", "b"},
		{"example.org", "example.org", ""},
		{"org", "example.org", ""},
	}

	for i, tc := range tests {
		got := Trim(Fqdn(tc.qname), Fqdn(tc.zone))
		if got != tc.expected {
			t.Errorf("test %d, expected %s, got %s", i, tc.expected, got)
		}
	}
}

func TestIsFqdn(t *testing.T) {
	tests := []struct {
		in       string
		expected bool
	}{
		{"miek.nl", false},
		{"miek.nl.", true},
		{"miek.nl\\.", false},
		{"miek.nl\\\\.", true},
		{"miek.n\\..", true},
	}
	for i, tc := range tests {
		got := IsFqdn(tc.in)
		if got != tc.expected {
			t.Errorf("test %d, %s, expected %t, got %t", i, tc.in, tc.expected, got)
		}
	}
}

func TestIsNameOpenEscape(t *testing.T) {
	if ok := IsName("example.net."); !ok {
		t.Fatalf("expected ok, but got not ok")
	}
	if ok := IsName("example.net\\"); ok {
		t.Fatalf("expected not ok, but got ok")
	}
}

func TestIsBelow(t *testing.T) {
	testcases := []struct {
		parent string
		child  string
		sub    bool
	}{
		{"miek.nl", "miek.nl", true},
		{"miek.nl", "ns.miek.nl", true},
		{".", "miek.nl", true},
		{"www.miek.nl", "ns.miek.nl", false},
		{"m\\.iek.nl", "ns.miek.nl", false},
		{"w\\.iek.nl", "w.iek.nl", false},
		{"p\\\\.iek.nl", "ns.p.iek.nl", false}, // p\\.iek.nl , literal \ in domain name
		{"miek.nl", ".", false},
	}

	for i, tc := range testcases {
		ok := IsBelow(tc.parent, tc.child)
		if ok != tc.sub {
			t.Errorf("test %d, expected IsBelow %s %s, to return %t, got %t", i, tc.parent, tc.child, tc.sub, ok)
		}
	}
}
