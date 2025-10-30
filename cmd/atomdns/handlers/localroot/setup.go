package localroot

import (
	"errors"
	"log/slog"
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
			s.Directory = co.Path()
			if err := os.MkdirAll(s.Directory, 0750); err != nil {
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
			l.ZoneRoot = zone.New(z, filepath.Join(l.Directory, "_.transferred"))
			l.Zones = append(l.Zones, ".")
		case "arpa.":
			l.ZoneArpa = zone.New(z, filepath.Join(l.Directory, "arpa.transferred"))
			l.Zones = append(l.Zones, "arpa.")
		case "root-servers.net.":
			l.ZoneNet = zone.New(z, filepath.Join(l.Directory, "root-servers.net.transferred"))
			l.Zones = append(l.Zones, "root-servers.net.")
		default:
			return co.Errf("localroot can not be authoritative for: %s", z)
		}
	}
	co.OnStartup(func() error {
		log.Info("Startup", "reload", filepath.Base(l.Directory))
		for _, key := range l.Zones {
			z := l.Zone(key)
			alog := log.With(slog.String("zone", z.Origin()), slog.String("path", filepath.Base(z.Path)))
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
		for _, key := range l.Zones {
			z := l.Zone(key)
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
				alog := log.With(slog.String("zone", z.Origin()), slog.String("file", filepath.Base(l.File(key))))
				alog.Error("Failed to transfer", Err(err))
			}
			break
		}
		return l.Retransfer()
	})

	return nil
}
