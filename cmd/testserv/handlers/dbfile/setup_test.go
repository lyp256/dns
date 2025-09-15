package dbfile

import (
	"fmt"
	"slices"
	"testing"

	"codeberg.org/miekg/dns/cmd/testserv/internal/dnsserver"
)

func TestSetup(t *testing.T) {
	testcases := []struct {
		input string
		exp   *Dbfile
	}{
		{`dbfile db.example`, &Dbfile{Path: "db.example"}},
		{
			`dbfile db.example {
        	 	transfer {
            		to {
               			notify 10.240.1.1
        			}
				}
			 }`,
			&Dbfile{Path: "db.example", To: &Transfer{IPs: []string{}, Notifies: []string{"10.240.1.1"}}},
		},
	}
	for i, tc := range testcases {
		dbfile := new(Dbfile)
		co := dnsserver.NewTestController(tc.input)
		err := dbfile.Setup(co)
		if err != nil {
			t.Fatal(err)
		}

		fmt.Printf("%+v\n", dbfile)

		if tc.exp.Path != dbfile.Path {
			t.Errorf("test %d: expected %s, got %s", i, tc.exp.Path, dbfile.Path)
		}
		if tc.exp.To != nil {
			if slices.Compare(tc.exp.To.IPs, dbfile.To.IPs) != 0 {
				t.Errorf("test %d: expected %v, got %v", i, tc.exp.To.IPs, dbfile.To.IPs)
			}
			if slices.Compare(tc.exp.To.Notifies, dbfile.To.Notifies) != 0 {
				t.Errorf("test %d: expected %v, got %v", i, tc.exp.To.Notifies, dbfile.To.Notifies)
			}
			if slices.Compare(tc.exp.To.Sources, dbfile.To.Sources) != 0 {
				t.Errorf("test %d: expected %v, got %v", i, tc.exp.To.Sources, dbfile.To.Sources)
			}
			if tc.exp.To.TSIG != nil {
				// tsig
			}
		}
		if tc.exp.From != nil {
		}
	}
}
