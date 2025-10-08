package dns

import (
	"strconv"
	"strings"
	"testing"
)

type Fielder any

type RR1[T Fielder] struct {
	Hdr    Header
	Fields T
}

type ResourceRecord interface {
	String() string
}

type MX1 struct {
	Preference uint16
	Mx         string `dns:"cdomain-name"`
}

func (f MX1) String() string {
	sb := &strings.Builder{}
	sprintData(sb, strconv.Itoa(int(f.Preference)), sprintName(f.Mx))
	return sb.String()
}

type MMX RR1[MX1]

func (rr *MMX) String() string {
	return rr.Hdr.String() + "\t" + rr.Fields.String()
}

func TestGeneric(t *testing.T) {
	mx := MMX{Hdr: Header{Name: "bla."}, Fields: MX1{Preference: 10, Mx: "bla."}}
	println(mx.String())
	println(mx.Fields.String())
}
