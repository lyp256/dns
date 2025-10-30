# Name

_localroot_ - serve the root zone

# Description

_localroot_ is used to serve a local copy of the root (`.`) zone, see RFC 8806. For this an account at
<https://localroot.isi.edu/> is required, from where the zone(s) are transferred. Technically you can transfer
the root zone from other servers, but "localroot" is the service that allows TSIG and is the official way of
serving a local root.

On there you need to configure a TSIG key and a (target name-)server, once that is done you can configure this
handler, and serve the root zone (and a few other if so desired).

By default the zones from the server block are fetched, you can specify `arpa.`, `root-servers.net` and of
course `.`.

The handler has a builtin set of upstream servers of the localroot project, you do not need (and can't
specify) them in the configuration.

# Syntax

```
localroot {
    key NAME ALGORITHM SECRET
    directory DIRECTORY
}
```

- The `key` specification is for TSIG signed transfers. The **SECRET** must be base64 encoded, see _dbfile_
  transfer option for more documentation. This is required configuration.
- **DIRECTORY** specifies where to write the transferred zone files. If not specified the directory is the
  the **ROOT** directory from _global_. If the path is relative, the global _root_ will be prepended.

# Example

A example of running _localroot_ for the three zones.

```conffile
. arpa root-servers.net {
    localroot {
        key localroot333 hmac-sha256 c2VjcmV0Cg
        directory zones
    }
}
```
