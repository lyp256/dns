# Name

_rr_ - support custom RR types

# Description

With _rr_ (not a handler, can only be used in the _global_ section, see atomdns-global(7)) you enable support
for custom resource records. Currently one such record is defined the `GOTMPL` record. This records takes it
inspiration from PowerDNS' [LUA](https://doc.powerdns.com/authoritative/lua-records/index.html) records.

This record is fully documented here.

# Syntax

In it simplests form _rr_ you can use (in the _global_ section):

```
rr {
    GOTMPL
}
```

- With `rr` you enable private RRs in atomdns, Currently only `GOTMPL` is defined. The codepoint for that RR
  is 65281.

# GOTMPL

The `GOTMPL` RR shares a lot with the _template_ handler and the defined functions can be used in both.
