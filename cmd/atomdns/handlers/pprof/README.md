# Name

_pprof_ - publishes runtime profiling data

# Description

The _pprof_ handler is used for getting performance data out of atomdns. It uses the builtin profiling from
Go.

This is a debugging tool. If you use pprof on a live server, consider restricting access or enabling it only
temporarily.

# Syntax

```
pprof [FILE|ADDRESS] {
    block [RATE]
}
```

- **FILE** or **ADDRESS** is where to expose the profiling information. An **ADDRESS** is detected if it ends
  in a port `:PORT`, otherwise it is assumed to be a file. When **FILE** is used and it is a relative file the
  global root config will be prepended to it. If none are given this value defaults to "atomdns.prof".

- Optionally a `block` enables block profiling, **RATE** defaults to 1. **RATE** must be a positive value.
  See [Diagnostics, chapter profiling](https://golang.org/doc/diagnostics.html) and
  [runtime.SetBlockProfileRate](https://golang.org/pkg/runtime/#SetBlockProfileRate) for what block
  profiling entails.

# Examples

Load the `example.org` zone from `db.example.org` and allow transfers to the internet, but send
notifies to 10.240.1.1

```conffile
example.org {
    dbfile db.example.org {
        transfer {
            to {
                notify 10.240.1.1
            }
        }
    }
}
```

Where `db.example.org` would contain RRs in the (text) presentation format from RFC 1035:

```
$ORIGIN example.org.
@	3600 IN	SOA sns.dns.icann.org. noc.dns.icann.org. 2017042745 7200 3600 1209600 3600
	3600 IN NS a.iana-servers.net.
	3600 IN NS b.iana-servers.net.

www     IN A     127.0.0.1
        IN AAAA  ::1
```

Or use a single zone file for multiple zones:

```conffile
example.org example.net {
    dbfile example.org.signed {
        transfer {
            to 10.240.1.1 {
                source eth0
            }
        }
    }
}
```

# See Also

See the _sign_ handler for signing your zones and see RFC 1035 for more info on how to structure zone files.
