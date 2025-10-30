package localroot

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"codeberg.org/miekg/dns"
)

func (l *Localroot) TransferIn(origin string) error {
	c := dns.NewClient()
	m := dns.NewMsg(origin, dns.TypeAXFR)

	f, err := os.CreateTemp(filepath.Dir(l.Directory), "xxxxx.transferred")
	if err != nil {
		return err
	}
	defer f.Close()
	defer os.Remove(f.Name())

	serial := uint32(0)
	for _, ip := range l.From.IPs {
		env, err := c.TransferIn(context.TODO(), m, "tcp", ip)
		if err != nil {
			continue
		}
		soa := 0
		for e := range env {
			if e.Error != nil {
				alog := log.With(slog.String("zone", origin), slog.String("path", filepath.Base(l.Directory)))
				alog.Warn("Failed to transfer in", Err(err))
			}
			for _, rr := range e.Answer {
				if s, ok := rr.(*dns.SOA); ok {
					serial = s.Serial
					soa++
					if soa > 1 {
						continue
					}
				}
				io.WriteString(f, rr.String())
				f.Write([]byte("\n"))
			}
		}
		break
	}
	f.Close()
	alog := log.With(slog.String("zone", origin), slog.String("path", filepath.Base(l.Directory)), slog.Uint64("serial", uint64(serial)))
	alog.Info("Successful transfer in")
	return os.Rename(f.Name(), filepath.Join(l.Directory, l.File(origin)))
}
