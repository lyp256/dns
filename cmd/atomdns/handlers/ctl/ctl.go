package ctl

import (
	"context"

	"codeberg.org/miekg/dns"
)

type Ctl struct{}

func (c *Ctl) HandlerFunc(next dns.HandlerFunc) dns.HandlerFunc {
	return dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
	})
}
