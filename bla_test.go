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

type MXfields struct {
	Preference uint16
	Mx         string `dns:"cdomain-name"`
}

func (f MXfields) String() string {
	sb := &strings.Builder{}
	sprintData(sb, strconv.Itoa(int(f.Preference)), sprintName(f.Mx))
	return sb.String()
}

type MMX RR1[MXfields]

func (rr *MMX) String() string {
	return rr.Hdr.String() + "\t" + rr.Fields.String()
}

//func String[T ResourceRecord](rr *RR1[T]) string {
//	return "blaat" + rr.Fields.String()
//}

func TestGeneric(t *testing.T) {
	mx := MMX{Hdr: Header{Name: "bla."}, Fields: MXfields{Preference: 10, Mx: "bla."}}
	println(mx.String())

}
