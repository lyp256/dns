package localroot

import (
	"context"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/cmd/atomdns/handlers/dbfile"
	"codeberg.org/miekg/dns/cmd/atomdns/handlers/dbfile/zone"
)

type Localroot struct {
	Directory string
	Zones     []string

	ZoneRoot *zone.Zone // . zone
	ZoneArpa *zone.Zone // arpa zone
	ZoneNet  *zone.Zone // root-servers.net zone

	From *dbfile.Transfer

	ctx    context.Context
	cancel context.CancelFunc
}

func (l *Localroot) HandlerFunc(next dns.HandlerFunc) dns.HandlerFunc {
	return dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
		if r.Opcode == dns.OpcodeNotify {
			l.HandlerFuncNotify(ctx, w, r)
			return
		}
	})
}

func (l *Localroot) Zone(origin string) *zone.Zone {
	switch origin {
	case ".":
		return l.ZoneRoot
	case "arpa.":
		return l.ZoneArpa
	case "root-servers.net.":
		return l.ZoneNet
	}
	return nil
}

func (l *Localroot) File(origin string) string {
	switch origin {
	case ".":
		return "_.transferred"
	case "arpa.":
		return "arpa.transferred"
	case "root-servers.net.":
		return "root-servers.net.transferred"
	}
	return ""
}
