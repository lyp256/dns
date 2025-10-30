package localroot

import (
	"context"
	"io"
	"slices"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

func (l *Localroot) HandlerFuncNotify(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
	if !slices.Contains(l.From.IPs, dnsutil.RemoteIP(w)) {
		return // ignore request
	}
	m := new(dns.Msg)
	dnsutil.SetReply(m, r)
	m.Authoritative = true
	m.Data = r.Data
	m.Pack()
	io.Copy(w, m)

	z := l.Zone(dns.Zone(ctx))
	apex := z.Apex()
	serial := uint32(0)
	for _, rr := range apex.RRs {
		if s, ok := rr.(*dns.SOA); ok {
			serial = s.Serial
			break
		}
	}
	if !l.From.AvailableFrom(z.Origin(), serial) {
		log.With("serial", serial).Warn("Notify seen, but no newer zone available", "zone", z.Origin())
		return
	}

	l.TransferIn(dns.Zone(ctx)) // TODO(miek): error handling
}
