package dnsutil

import (
	"net/netip"
	"sort"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"
)

func TestTruncate(t *testing.T) {
	m := dns.NewMsg("example.org.", dns.TypeA)
	m.Response = true
	for i := 1; i < 100; i++ {
		m.Answer = append(m.Answer, a("example.org.", byte(i)))
	}

	Truncate(m, dns.MinMsgSize)

	if m.Len() > dns.MinMsgSize {
		t.Fatalf("expected message length <= %d, got %d", dns.MinMsgSize, m.Len())
	}
	if !m.Truncated {
		t.Fatalf("expected TC bit to be set")
	}
	if len(m.Answer) != 0 {
		t.Fatalf("expected the partial answer RRset to be removed, got %d answers", len(m.Answer))
	}
}

func TestTruncateSortedRRsetBoundary(t *testing.T) {
	m := dns.NewMsg("example.org.", dns.TypeA)
	m.Response = true
	m.Answer = []dns.RR{
		a("a.example.org.", 1),
		a("a.example.org.", 2),
		a("b.example.org.", 1),
		a("b.example.org.", 2),
		a("b.example.org.", 3),
	}
	sort.Sort(dns.RRset(m.Answer))

	lastStart := rrsetStart(m.Answer, len(m.Answer))
	base := m.Copy()
	base.Answer = nil
	size := base.Len()
	for _, rr := range m.Answer[:lastStart] {
		size += rr.Len()
	}
	size += m.Answer[lastStart].Len() + m.Answer[lastStart+1].Len() + 1

	Truncate(m, size)

	if len(m.Answer) != lastStart {
		t.Fatalf("expected truncation at RRset boundary %d, got %d answers", lastStart, len(m.Answer))
	}
	if !IsRRset(m.Answer) {
		t.Fatalf("expected remaining answers to be an RRset")
	}
	if m.Len() > size {
		t.Fatalf("expected message length <= %d, got %d", size, m.Len())
	}
	if !m.Truncated {
		t.Fatalf("expected TC bit to be set")
	}
}

func TestTruncateRRSIGRemovesCoveredRRset(t *testing.T) {
	m := dns.NewMsg("example.org.", dns.TypeA)
	m.Response = true
	m.Answer = []dns.RR{
		a("example.org.", 1),
		a("example.org.", 2),
		rrsig("example.org.", dns.TypeA),
	}
	sort.Sort(dns.RRset(m.Answer))

	size := m.Len() - m.Answer[len(m.Answer)-1].Len() + 1
	Truncate(m, size)

	if len(m.Answer) != 0 {
		t.Fatalf("expected RRSIG and covered RRset to be removed, got %d answers", len(m.Answer))
	}
	if m.Len() > size {
		t.Fatalf("expected message length <= %d, got %d", size, m.Len())
	}
	if !m.Truncated {
		t.Fatalf("expected TC bit to be set")
	}
}

func TestTruncateCoveredRRsetRemovesRRSIG(t *testing.T) {
	m := dns.NewMsg("example.org.", dns.TypeDNSKEY)
	m.Response = true
	m.Answer = []dns.RR{
		rrsig("example.org.", dns.TypeDNSKEY),
		dnskey("example.org."),
	}
	sort.Sort(dns.RRset(m.Answer))

	if _, ok := m.Answer[len(m.Answer)-1].(*dns.DNSKEY); !ok {
		t.Fatalf("test setup expects DNSKEY to sort after RRSIG")
	}

	size := m.Len() - m.Answer[len(m.Answer)-1].Len() + 1
	Truncate(m, size)

	if len(m.Answer) != 0 {
		t.Fatalf("expected DNSKEY and covering RRSIG to be removed, got %d answers", len(m.Answer))
	}
	if m.Len() > size {
		t.Fatalf("expected message length <= %d, got %d", size, m.Len())
	}
	if !m.Truncated {
		t.Fatalf("expected TC bit to be set")
	}
}

func TestTruncateClampsEDNS0UDPSize(t *testing.T) {
	const size = 1232

	m := dns.NewMsg("example.org.", dns.TypeA)
	m.Response = true
	m.UDPSize = 4096
	for i := 1; i < 100; i++ {
		m.Answer = append(m.Answer, a("example.org.", byte(i)))
	}

	Truncate(m, size)

	if m.UDPSize != size {
		t.Fatalf("expected UDP size %d, got %d", size, m.UDPSize)
	}
	if !m.Truncated {
		t.Fatalf("expected TC bit to be set")
	}
}

func TestTruncateClampsEDNS0UDPSizeWithoutTC(t *testing.T) {
	const size = 1232

	m := dns.NewMsg("example.org.", dns.TypeA)
	m.Response = true
	m.UDPSize = 4096
	if err := m.Pack(); err != nil {
		t.Fatalf("failed to pack message: %v", err)
	}

	Truncate(m, size)

	if m.UDPSize != size {
		t.Fatalf("expected UDP size %d, got %d", size, m.UDPSize)
	}
	if m.Truncated {
		t.Fatalf("did not expect TC bit to be set")
	}
	if len(m.Data) != 0 {
		t.Fatalf("expected packed data to be invalidated")
	}
}

func TestTruncateInvalidatesPackedData(t *testing.T) {
	m := dns.NewMsg("example.org.", dns.TypeA)
	m.Response = true
	for i := 1; i < 100; i++ {
		m.Extra = append(m.Extra, a("extra.example.org.", byte(i)))
	}
	if err := m.Pack(); err != nil {
		t.Fatalf("failed to pack message: %v", err)
	}
	if len(m.Data) == 0 {
		t.Fatalf("expected packed data")
	}

	Truncate(m, dns.MinMsgSize)

	if len(m.Data) != 0 {
		t.Fatalf("expected packed data to be invalidated")
	}
}

func a(name string, last byte) dns.RR {
	return &dns.A{
		Hdr: dns.Header{Name: name, Class: dns.ClassINET},
		A:   rdata.A{Addr: netip.AddrFrom4([4]byte{192, 0, 2, last})},
	}
}

func rrsig(name string, typ uint16) dns.RR {
	return &dns.RRSIG{
		Hdr: dns.Header{Name: name, Class: dns.ClassINET},
		RRSIG: rdata.RRSIG{
			TypeCovered: typ,
			Algorithm:   dns.RSASHA256,
			Labels:      uint8(Labels(name)),
			OrigTTL:     3600,
			Expiration:  2000000000,
			Inception:   1000000000,
			KeyTag:      12345,
			SignerName:  name,
			Signature:   "AAAA",
		},
	}
}

func dnskey(name string) dns.RR {
	return &dns.DNSKEY{
		Hdr: dns.Header{Name: name, Class: dns.ClassINET},
		DNSKEY: rdata.DNSKEY{
			Flags:     256,
			Protocol:  3,
			Algorithm: dns.RSASHA256,
			PublicKey: "AAAA",
		},
	}
}
