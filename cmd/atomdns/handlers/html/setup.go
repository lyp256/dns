package html

import (
	"codeberg.org/miekg/dns/cmd/atomdns/internal/dnsserver"
)

func (h *HTML) Setup(co *dnsserver.Controller) error {
	h.Global = co.Global

	// Register /htmx/ only once per Global instance.
	if !h.Global.HtmlHandlerRegistered {
		if h.Global.HttpMux != nil {
			h.Global.HttpMux.Handle("/htmx/", h)
			h.Global.HtmlHandlerRegistered = true
		}
	}

	// Consume tokens "html"
	if co.Next() {
		// Just consume the directive.
		// If there are arguments or blocks in future, parse them here.
	}
	return nil
}