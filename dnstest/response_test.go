package dnstest

import (
	"context"
	"io"
	"net"
	"strconv"
	"testing"

	"codeberg.org/miekg/dns"
)

func TestResponseWriter(t *testing.T) {
	m := new(dns.Msg)
	m.Question = []dns.RR{&dns.TXT{Hdr: dns.Header{Name: "example.org.", Class: dns.ClassINET}}}

	rec := NewRecorder(&ResponseWriter{})
	h := reflect{}

	h.ServeDNS(context.TODO(), rec, m)
	if x := rec.Msg.Answer[0].(*dns.A).A.String(); x != IPv4.String() {
		t.Errorf("expected %s in answer, got %s", IPv4.String(), x)
	}
}

type reflect struct{}

func (h reflect) ServeDNS(_ context.Context, w dns.ResponseWriter, r *dns.Msg) {
	r.Unpack()
	r.Pseudo = nil
	r.Response = true

	ip := w.RemoteAddr().(*net.UDPAddr)
	str := "Port: " + strconv.Itoa(ip.Port) + " (udp)"

	a := &dns.A{Hdr: dns.Header{Name: "example.org.", Class: dns.ClassINET}, A: ip.IP.To4()}
	r.Answer = []dns.RR{a}
	t := &dns.TXT{Hdr: dns.Header{Name: "example.org.", Class: dns.ClassINET}, Txt: []string{str}}
	r.Extra = []dns.RR{t}

	r.Pack()
	io.Copy(w, r)
}
