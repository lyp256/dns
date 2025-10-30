package localroot

import (
	"log/slog"
	"path/filepath"
	"time"

	"codeberg.org/miekg/dns"
)

func (l *Localroot) Retransfer() error {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	go func() {
		for {
			select {
			case <-ticker.C:
				serial := uint32(0)
				for _, rr := range apex.RRs {
					if s, ok := rr.(*dns.SOA); ok {
						serial = s.Serial
						break
					}
				}
				if !l.From.AvailableFrom(z1.Origin(), serial) {
					continue
				}

				err := l.TransferIn(z1.Origin())
				if err != nil {
					alog := log.With(slog.String("zone", z1.Origin()), slog.String("path", filepath.Base(l.Directory)))
					alog.Error("Failed to transfer", Err(err))
					continue
				}
			case <-l.ctx.Done():
				return
			}
		}
	}()

	return nil
}
