# Name

_pprof_ - publishes runtime profiling data

# Description

The _pprof_ handler is used for getting performance data out of atomdns. It uses the builtin profiling from
Go.

This is a debugging tool. If you use pprof on a live server, consider restricting access (when running the
webserver) or enabling it only temporarily.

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

Write a `pgo.default` file in the current directory. This file can be used for PGO optimized Go builds.

```conffile
example.org {
    dbfile db.example.org
    pprof pgo.default
    kill 10m
}
```

Or listen on an endpoint where `/debug/pprof` is exposed.

```conffile
example.org example.net {
    dbfile example.org.signed {
    pprof localhost:6053
}
```

# See Also

See [Go's pprof documentation](https://golang.org/pkg/net/http/pprof/) and [Profiling Go
Programs](https://blog.golang.org/profiling-go-programs).

See [runtime.SetBlockProfileRate](https://golang.org/pkg/runtime/#SetBlockProfileRate) for
background on block profiling.

See atomdns-kill(1) on how to create short lived atomdns processes.
