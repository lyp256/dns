package localroot

import (
	"context"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/cmd/atomdns/handlers/dbfile"
)

type Localroot struct {
	Path []string

	From *dbfile.Transfer
}

func (l *Localroot) HandlerFunc(next dns.HandlerFunc) dns.HandlerFunc {
	return dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
		if r.Opcode == dns.OpcodeNotify {
			l.HandlerFuncNotify(ctx, w, r)
			return
		}
	})
}
