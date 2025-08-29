package deleg

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"codeberg.org/miekg/dns/internal/ddd"
)

func Parse(p Pair, b string) error {
	switch x := p.(type) {
	case *SERVERIP4:
		return x.parse(b)
	case *SERVERIP6:
		return x.parse(b)
	case *SERVERNAME:
		return x.parse(b)
	case *INCLUDENAME:
		return x.parse(b)
	}
	return fmt.Errorf("dns: no deleg parse defined")
}

// should all be generated, allthough the difference are huge...

func (s *MANDATORY) parse(b string) error {
	keys := make([]uint16, 0, strings.Count(b, ",")+1)
	for len(b) > 0 {
		var key string
		key, b, _ = strings.Cut(b, ",")
		keys = append(keys, StringToKey(key))
	}
	s.Key = keys
	return nil
}

func (*NODEFAULTALPN) parse(b string) error {
	if len(b) != 0 {
		return errors.New("dns: svcbnodefaultalpn: no-default-alpn must have no value")
	}
	return nil
}

func (s *PORT) parse(b string) error {
	port, err := strconv.ParseUint(b, 10, 16)
	if err != nil {
		return errors.New("dns: svcbport: port out of range")
	}
	s.Port = uint16(port)
	return nil


func (s *IPV6HINT) parse(b string) error {
	if len(b) == 0 {
		return errors.New("dns: svcbipv6hint: empty hint")
	}

	hint := make([]net.IP, 0, strings.Count(b, ",")+1)
	for len(b) > 0 {
		var e string
		e, b, _ = strings.Cut(b, ",")
		ip := net.ParseIP(e)
		if ip == nil {
			return errors.New("dns: svcbipv6hint: bad ip")
		}
		if ip.To4() != nil {
			return errors.New("dns: svcbipv6hint: expected ipv6, got ipv4-mapped-ipv6")
		}
		hint = append(hint, ip)
	}
	s.Hint = hint
	return nil
}
