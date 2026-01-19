package dns

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestServeMuxDSRouting(t *testing.T) {
	mux := NewServeMux()
	noopHandler := func(ctx context.Context, w ResponseWriter, req *Msg) {}
	mux.Handle("child.miek.nl.", HandlerFunc(noopHandler))
	mux.Handle("miek.nl.", HandlerFunc(noopHandler))
	mux.Handle(".", HandlerFunc(noopHandler)) // previously you would get this..

	_, zone := mux.match("child.miek.nl.", TypeTXT)
	if zone != "child.miek.nl." {
		t.Errorf("expected %s, got %s", "child.miek.nl. for TXT", zone)
	}
	_, zone = mux.match("miek.nl.", TypeDS) // there is no parent
	if zone != "miek.nl." {
		t.Errorf("expected %s, got %s", "miek.nl. for DS", zone)
	}
	_, zone = mux.match("child.miek.nl.", TypeDS) // miek.nl is the parent
	if zone != "miek.nl." {
		t.Errorf("expected %s, got %s", "miek.nl. for DS", zone)
	}
}

func TestServeMuxHandleRemove(t *testing.T) {
	mux := NewServeMux()
	noopHandler := func(ctx context.Context, w ResponseWriter, req *Msg) {}

	mux.Handle("miek.nl.", HandlerFunc(noopHandler))
	mux.Handle("example.com.", HandlerFunc(noopHandler))

	h, _ := mux.match("miek.nl.", TypeA)
	if h == nil {
		t.Fatal("expected handler for miek.nl., got nil")
	}

	h, _ = mux.match("example.com.", TypeA)
	if h == nil {
		t.Fatal("expected handler for example.com., got nil")
	}

	mux.HandleRemove("miek.nl.")
	h, _ = mux.match("miek.nl.", TypeA)
	if h != nil {
		t.Fatal("expected nil handler for miek.nl. after removal, got one")
	}

	// example.com should still be there
	h, _ = mux.match("example.com.", TypeA)
	if h == nil {
		t.Fatal("expected handler for example.com. after removing miek.nl., got nil")
	}

	// Add it back
	mux.Handle("miek.nl.", HandlerFunc(noopHandler))
	h, _ = mux.match("miek.nl.", TypeA)
	if h == nil {
		t.Fatal("expected handler for miek.nl. after adding it back, got nil")
	}

	// Remove again
	mux.HandleRemove("miek.nl.")
	h, _ = mux.match("miek.nl.", TypeA)
	if h != nil {
		t.Fatal("expected nil handler for miek.nl. after second removal, got one")
	}
}

func TestServeMuxHandlerModifyMessage(t *testing.T) {
	mux := NewServeMux()

	// Handler that uppercases the owner name
	mux.HandleFunc("miek.nl.", func(ctx context.Context, w ResponseWriter, req *Msg) {
		for i := range req.Question {
			req.Question[i].Header().Name = strings.ToUpper(req.Question[i].Header().Name)
		}
	})

	m := new(Msg)
	rr := new(A)
	rr.Hdr = Header{Name: "miek.nl.", Class: ClassINET}
	m.Question = []RR{rr}
	if err := m.Pack(); err != nil {
		t.Fatal(err)
	}
	// We call Unpack here to populate the internal fields (like qtype) so ServeDNS can match it.
	// This also populates m.Data if it wasn't already.
	if err := m.Unpack(); err != nil {
		t.Fatal(err)
	}

	originalData := make([]byte, len(m.Data))
	copy(originalData, m.Data)

	// Since we know ServeDNS might have issues with refuse path, we test the successful match path
	mux.ServeDNS(context.Background(), nil, m)

	// Check if m.Question[0].Header().Name is now uppercased (it should be, it's a pointer)
	if m.Question[0].Header().Name != "MIEK.NL." {
		t.Errorf("expected MIEK.NL., got %s", m.Question[0].Header().Name)
	}

	// BUT, did m.Data change? It should NOT have changed because we only modified the struct fields.
	if !bytes.Equal(m.Data, originalData) {
		t.Errorf("original Data was modified")
	}
}

func BenchmarkServeMux(b *testing.B) {
	mux := NewServeMux()
	noopHandler := func(ctx context.Context, w ResponseWriter, req *Msg) {}
	mux.Handle("_udp.example.org.", HandlerFunc(noopHandler))

	for b.Loop() {
		mux.match("_dns._udp.example.com.", TypeSRV)
		mux.match("miek.nl.", TypeSRV)
	}
}
