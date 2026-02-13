package dnstest

import (
	"io"
	"testing"

	"codeberg.org/miekg/dns"
)

func TestRecorder(t *testing.T) {
	m := new(dns.Msg)
	m.Question = []dns.RR{&dns.TXT{Hdr: dns.Header{Name: "miek.nl.", Class: dns.ClassINET}}}

	rec := NewRecorder(nil)
	io.Copy(rec, m)
	if err := rec.Msg.Unpack(); err != nil {
		t.Fatalf("expected Unpack() to succeed, got %s", err)
	}
	if x := rec.Msg.Question[0].Header().Name; x != "miek.nl." {
		t.Errorf("expected %s, got %s", "miek.nl.", x)
	}
}
