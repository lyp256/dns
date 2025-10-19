package rr

import (
	"bytes"
	"html/template"
	"testing"

	"codeberg.org/miekg/dns"
)

func TestGOTMPL(t *testing.T) {
	dns.TypeToRR[codepoint] = func() dns.RR { return new(GOTMPL) }
	dns.TypeToString[codepoint] = "GOTMPL"
	dns.StringToType["GOTMPL"] = codepoint
	tmpl := `(
{{$h := health "bla" "bliep" }}
{{\(print $h.Bla\)}}
)
`
	g := &GOTMPL{Hdr: dns.Header{Name: "example.org.", Class: dns.ClassINET}, TypeCovered: dns.TypeA, Tmpl: tmpl}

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

func TestExecuteGOTMPL(t *testing.T) {
	text := `{{if eq ( "geoip/country" ) "US"}}
        {{print "192.0.2.1"  "\n" "192.0.2.2" "\n" "198.51.100.1"}}
        {{else}}
        {{print "192.0.2.2" "\n" "10.10.10.1" }}
        {{end}}
`
	tmpl, _ := template.New("test").Parse(text)
	buf := &bytes.Buffer{}
	err := tmpl.Execute(buf, nil)
	if err != nil {
		t.Fatal(err)
	}
	ips := parseA(buf)
	if len(ips) != 2 {
		t.Fatalf("expected 2 IPs, got %d", len(ips))
	}
	if ips[1].String() != "10.10.10.1" {
		t.Fatalf("expected 10.10.10.1 for the 2nd IP, got %s", ips[1].String())
	}
}
