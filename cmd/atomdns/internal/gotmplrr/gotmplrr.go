package gotmplrr

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"golang.org/x/crypto/cryptobyte"
)

// GOTMPL is a private RR that holds a go text template.
type GOTMPL struct {
	Hdr         dns.Header
	TypeCovered uint16
	Tmpl        string `dns:"any"`
}

func init() {
	dns.TypeToRR[codepoint] = func() dns.RR { return new(GOTMPL) }
	dns.TypeToString[codepoint] = "GOTMPL"
	dns.StringToType["GOTMPL"] = codepoint
}

const codepoint = 65281

// Typer interface.
func (rr *GOTMPL) Type() uint16 { return codepoint }

// RR interface.
func (rr *GOTMPL) Header() *dns.Header { return &rr.Hdr }
func (rr *GOTMPL) Len() int            { return rr.Hdr.Len() + 1 + len(rr.Tmpl) }
func (rr *GOTMPL) Clone() dns.RR       { return &GOTMPL{rr.Hdr, rr.TypeCovered, rr.Tmpl} }
func (rr *GOTMPL) String() string {
	return rr.Header().Name + "\t" +
		strconv.FormatInt(int64(rr.Header().TTL), 10) + "\t" +
		dnsutil.ClassToString(rr.Header().Class) + "\tGOTMPL\t" +
		dnsutil.TypeToString(rr.TypeCovered) + " " + rr.Tmpl
}

// Packer interface
func (rr *GOTMPL) Pack(msg []byte, off int) (int, error) {
	if off+len(rr.Tmpl)+2 > len(msg) {
		return len(msg), fmt.Errorf("overflow packing GOTMPL")
	}
	binary.BigEndian.PutUint16(msg[off:], rr.TypeCovered)
	off += 2
	copy(msg[off:off+len(rr.Tmpl)], rr.Tmpl)
	off += len(rr.Tmpl)
	return off, nil
}

func (rr *GOTMPL) Unpack(data []byte) error {
	s := cryptobyte.String(data)
	if !s.ReadUint16(&rr.TypeCovered) {
		return fmt.Errorf("overflow unpacking GOTMPL")
	}
	var b []byte
	if !s.ReadBytes(&b, len(s)) {
		return fmt.Errorf("overflow unpacking GOTMPL")
	}
	rr.Tmpl = string(b)
	if !s.Empty() {
		return fmt.Errorf("trailing record data: %s", "GOTMPL")
	}
	return nil
}

// Parser interface.
func (rr *GOTMPL) Parse(tokens []string, _ string) error {
	if len(tokens) < 2 { // no rdata
		return nil
	}

	tokenUpper := strings.ToUpper(tokens[0])
	if t, ok := dns.StringToType[tokenUpper]; !ok {
		if strings.HasPrefix(tokenUpper, "TYPE") {
			t, err := strconv.ParseUint(tokenUpper[4:], 10, 16)
			if err != nil {
				return fmt.Errorf("bad GOTMPL Typecovered: %s", tokenUpper)
			}
			rr.TypeCovered = uint16(t)
		} else {
			return fmt.Errorf("bad GOTMPL Typecovered: %s", tokenUpper)
		}
	} else {
		rr.TypeCovered = t
	}

	// for assembling the token we have to be slightly smarter than strings.Join as " don't need a space
	sb := strings.Builder{}
	quote := false
	for _, t := range tokens[1:] {
		switch t {
		case `"`:
			if quote {
				sb.WriteByte('"')
				quote = false
				continue
			}
			quote = true
			sb.WriteByte(' ')
			sb.WriteByte('"')
		default:
			sb.WriteString(t)
		}
	}

	rr.Tmpl = sb.String()
	return nil
}
