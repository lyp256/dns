package rr

import (
	"testing"

	"codeberg.org/miekg/dns"
)

func TestExternalRR(t *testing.T) {
	tmpl := `(
{{$h := health "bla" "bliep" }}
{{\(print $h.Bla\)}}
)
`
	g := &GOTMPL{Hdr: dns.Header{Name: "example.org.", Class: dns.ClassINET}, TypeCovered: dns.TypeA, Tmpl: tmpl}
	// string presentation is OK, but we delete newlines, TODO(miek).

	m := dns.NewMsg("gotmpl.example.org.", codepoint)
	m.Answer = []dns.RR{g}
	m.Pack()
	r := new(dns.Msg)
	r.Data = m.Data
	r.Unpack()

	if m.String() != r.String() {
		t.Fatal("GOTMPL presentation should survive Pack/Unpack")
	}
}
