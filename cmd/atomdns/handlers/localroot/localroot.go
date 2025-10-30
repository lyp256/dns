package localroot

import (
	"context"
	"sync"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/cmd/atomdns/handlers/dbfile"
	"codeberg.org/miekg/dns/cmd/atomdns/handlers/dbfile/zone"
)

type Localroot struct {
	Directory string

	Zones        map[string]*zone.Zone
	sync.RWMutex // protects Zones

	ctx    context.Context
	cancel context.CancelFunc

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

func (l *Localroot) Zone(origin string) *zone.Zone {
	l.RLock()
	z := l.Zones[origin]
	l.RUnlock()
	return z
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
