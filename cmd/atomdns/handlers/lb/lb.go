// Package loadbalance shuffles A, AAAA and MX records.
package lb

import (
	"context"

	"coreberg.org/miekg/dns"
)

type Lb int

func (w *Whoami) HandlerFunc(_ dns.HandlerFunc) dns.HandlerFunc {
	return dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {

	})
}
