package lb

import (
	"github.com/miekg/sndns/caddy"
	"github.com/miekg/sndns/plugin"
)

func setup(c *caddy.Controller) error {
	//shuffleFunc, startUpFunc, shutdownFunc, err := parse(c)
	lb, err := parse(c)
	if err != nil {
		return plugin.Error("loadbalance", err)
	}
	return nil
}
