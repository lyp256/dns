// Package loadbalance shuffles A, AAAA and MX records.
package lb

import (
	"context"
	"io"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnstest"
)

type Lb int

func (l *Lb) HandlerFunc(next dns.HandlerFunc) dns.HandlerFunc {
	return dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {

		rw := dnstest.NewRecorder(w)
		next.ServeDNS(ctx, rw, r)

		m := rw.Msg
		shuffle(m)

		m.Pack()
		io.Copy(w, rw.Msg)
	})
}
