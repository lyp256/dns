package localroot

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"os"
	"path/filepath"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/cmd/atomdns/handlers/dbfile"
	"codeberg.org/miekg/dns/cmd/atomdns/handlers/dbfile/zone"
	"codeberg.org/miekg/dns/cmd/atomdns/internal/dnsserver"
	"codeberg.org/miekg/dns/dnsutil"
)

// IP addresses from localroot.
var LocalrootFrom = []string{
	"128.9.28.5",                  // localroot-w-4
	"2001:1878:401::8009:1c05",    // localroot-w-6
	"128.9.63.145",                // localroot-e-4
	"2001:470:7:b8:1:0:8009:3f91", // localroot-e-6
	"206.117.5.93",                // localroot-lax-4
	"2001:500:204::1:0:93",        // localroot-lax-6
}

func (l *Localroot) Setup(co *dnsserver.Controller) (err error) {
	l.From = &dbfile.Transfer{}
	l.Directory = co.Global.Root
	l.ctx, l.cancel = context.WithCancel(context.Background())

	for co.NextBlock(0) {
		switch co.Val() {
		case "key":
			if err := l.From.SetupTransferTSIG(co); err != nil {
				return err
			}
		case "directory":
			if !co.Next() {
				return co.ArgErr()
			}
			l.Directory = co.Path()
			if err := os.MkdirAll(l.Directory, 0750); err != nil {
				return err
			}
		default:
			return co.ArgErr()
		}
	}
	if l.From.TSIGSecret == "" {
		return co.Err("TSIG configuration is required")
	}

	l.From.IPs = LocalrootFrom
	for _, z := range co.Keys() {
		switch dnsutil.Canonical(z) {
		case ".":
			fallthrough
		case "arpa.":
			fallthrough
		case "root-servers.net.":
			l.Zones[dnsutil.Canonical(z)] = zone.New(z, filepath.Join(l.Directory, l.File(z)))
		default:
			return co.Errf("localroot can not be authoritative for: %s", z)
		}
	}
	co.OnStartup(func() error {
		log.Info("Startup", "reload", filepath.Base(l.Directory))
		l.RLock()
		zones := maps.Values(l.Zones)
		l.RUnlock()
		for z := range zones {
			alog := log.With(slog.String("zone", z.Origin()), slog.String("file", filepath.Base(z.Path)))
			_, err := os.Stat(z.Path)
			if errors.Is(err, os.ErrNotExist) {
				alog.Warn("Waiting for zone to appear")
				continue
			}
			if err := z.Load(); err != nil {
				return co.Err(err.Error())
			}
		}
		return l.Reload()
	})
	co.OnStartup(func() error {
		l.RLock()
		zones := maps.Values(l.Zones)
		l.RUnlock()
		for z := range zones {
			log.Info("Startup", "retransfer", z.Origin(), "file", filepath.Base(z.Path))

			apex := z.Apex()
			serial := uint32(0)
			if apex != nil {
				for _, rr := range apex.RRs {
					if s, ok := rr.(*dns.SOA); ok {
						serial = s.Serial
						break
					}
				}
			}
			if !l.From.AvailableFrom(z.Origin(), serial) {
				continue
			}

			err := l.TransferIn(z.Origin())
			if err != nil {
				alog := log.With(slog.String("zone", z.Origin()), slog.String("file", filepath.Base(z.Path)))
				alog.Error("Failed to transfer", Err(err))
			}
			break
		}
		return l.Retransfer()
	})

	co.OnShutdown(func() error {
		log.Info("Shutdown", "reload", filepath.Base(l.Directory))
		l.cancel()
		return nil
	})
	co.OnShutdown(func() error {
		log.Info("Shutdown", "retransfer", filepath.Base(l.Directory))
		l.cancel()
		return nil
	})

	return nil
}
