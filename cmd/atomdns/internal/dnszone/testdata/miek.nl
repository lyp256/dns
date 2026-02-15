; Signed via atomdns.
;
; Conffile:
;
;{
;    dns {
;        addr [::]:1053 # Listen on all interfaces and port 1053.
;    }
;    root internal/dnszone/testdata
;}
;
;miek.nl {
;    sign miek.nl {
;        key Kmiek.nl.+015+52185
;    }
;    whoami
;}
;
$TTL 60
$ORIGIN miek.nl.
@                    IN   SOA        linode.atoom.net. miek 1760366855 4H 1H 7W 4H
                     IN   NS         linode.atoom.net.
                     IN   NS         ns-ext.nlnetlabs.nl.
                     IN   NS         omval.tednet.nl.
                     IN   MX         10 aspmx2.googlemail.com.
                     IN   MX         10 aspmx3.googlemail.com.
                     IN   A          45.138.52.215
                     IN   AAAA       2a10:3781:2dc2:3::53
                     IN   LOC        51 36 9.000 N 6 8 32.000 E 32.00m
                     IN	  DNSKEY	256 3 15 Ryvtjb5yXhQTNugrANHKi+3Yqz0DwICGwOm1EHPyu/8=

deleg_only      IN  DELEG server-ipv4=192.0.2.1 server-ipv6=2001:DB8::1"),
deleg_only      IN  DELEG server-name=ns2.example.miek.nl.,ns3.example.org."),

ns_only         IN  NS linode.atoom.net.

deleg_only      IN  DELEG server-ipv4=192.0.2.1 server-ipv6=2001:DB8::1"),
deleg_only      IN  DELEG server-name=ns2.example.miek.nl.,ns3.example.org."),

both            IN  DELEG server-ipv4=192.0.2.1 server-ipv6=2001:DB8::1"),
both            IN  DELEG server-name=ns2.example.miek.nl.,ns3.example.org."),
both            IN  NS linode.atoom.net.
