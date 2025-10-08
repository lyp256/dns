package dns

import (
	"strconv"
	"strings"
	"testing"
)

type Fielder any

type RR1[T Fielder] struct {
	Hdr  Header
	Flds T
}

// ************

type MX1 RR1[Mx]

func (rr *MX1) String() string {
	return rr.Hdr.String() + "\t" + rr.Flds.String()
}

type Mx struct {
	Preference uint16
	Mx         string `dns:"cdomain-name"`
}

func (f Mx) String() string {
	sb := &strings.Builder{}
	sprintData(sb, strconv.Itoa(int(f.Preference)), sprintName(f.Mx))
	return sb.String()
}

func TestGeneric(t *testing.T) {
	mx := MX1{Hdr: Header{Name: "bla."}, Flds: Mx{Preference: 10, Mx: "bla."}}
	println(mx.String())
	println(mx.Flds.String())
}
