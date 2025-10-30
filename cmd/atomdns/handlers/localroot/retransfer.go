package localroot

import (
	"log/slog"
	"maps"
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
				l.RLock()
				zones := maps.Values(l.Zones)
				l.RUnlock()
				for z := range zones {
					apex := z.Apex()
					serial := uint32(0)
					for _, rr := range apex.RRs {
						if s, ok := rr.(*dns.SOA); ok {
							serial = s.Serial
							break
						}
					}
					if !l.From.AvailableFrom(z.Origin(), serial) {
						continue
					}

					err := l.TransferIn(z.Origin())
					if err != nil {
						alog := log.With(slog.String("zone", z.Origin()), slog.String("path", filepath.Base(l.Directory)))
						alog.Error("Failed to transfer", Err(err))
					}
				}
			case <-l.ctx.Done():
				return
			}
		}
	}()

	return nil
}
