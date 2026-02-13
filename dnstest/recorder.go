// Package dnstest allows for easy testing of DNS clients against a test server.
package dnstest

import (
	"net"
	"time"

	"codeberg.org/miekg/dns"
)

// Recorder is a type of [dns.ResponseWriter] that captures the last message written to it. It will write each
// message to its underlaying [dns.ResponseWriter], this may be nil, making is an [io.Discard] writer. When
// doing so, Recorder assumes the protocol is TCP - which uses 2 octets at the start to set then length.
// Usage in a handler:
//
//	rw := dnstest.NewRecorder(w)
//	ServeDNS(ctx, rw, r)
//
// The message is not unpacked, it stores the octets as-is. If you need to examine the last captured one you need to
// first unpack it:
//
//	m := r.Msg
//	m.Unpack()
//	// access any fields in m...
type Recorder struct {
	w         dns.ResponseWriter
	Msg       *dns.Msg // Msg contains the last message written.
	time.Time          // Time when the message was written.
}

var _ dns.ResponseWriter = &Recorder{}

// NewRecorder makes and returns a new Recorder that wraps the given [dns.ResponseWriter].
func NewRecorder(w dns.ResponseWriter) *Recorder { return &Recorder{w: w} }

func (r *Recorder) Write(b []byte) (int, error) {
	r.Time = time.Now()
	offset := 2

	if r.w == nil {
		r.Msg = &dns.Msg{Data: make([]byte, len(b)-offset)}
		copy(r.Msg.Data, b[offset:])
		return len(b), nil
	}

	if _, ok := r.Conn().(*net.UDPConn); ok {
		offset = 0
	}
	r.Msg = &dns.Msg{Data: make([]byte, len(b)-offset)}
	copy(r.Msg.Data, b[offset:])
	return r.w.Write(b)
}

func (r *Recorder) Conn() net.Conn {
	if r.w != nil {
		return r.w.Conn()
	}
	return nil
}

func (r *Recorder) Hijack() {
	if r.w != nil {
		r.w.Hijack()
	}
}

func (r *Recorder) Session() *dns.Session {
	if r.w != nil {
		return r.w.Session()
	}
	return nil
}

func (r *Recorder) Close() error {
	if r.w != nil {
		return r.w.Close()
	}
	return nil
}

func (r *Recorder) LocalAddr() net.Addr {
	if r.w != nil {
		return r.w.LocalAddr()
	}
	return nil
}

func (r *Recorder) RemoteAddr() net.Addr {
	if r.w != nil {
		return r.w.RemoteAddr()
	}
	return nil
}
