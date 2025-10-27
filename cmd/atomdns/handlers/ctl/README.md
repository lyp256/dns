# Name

_ctl_ - control atomdns remotely

# Description

With _ctl_ you can control atomdns server remotely via atomctl(1). Currently this interface is read-only, but
in the future it will be extended so that you can also issue commands to a fleet of atomdns servers.

atomdns servers are discovered by atomctl(1) via the NS records of a zone, it assumes all nameservers are
atomdns servers and partake in the protocol, if some do not, they will be ignored as they are sending REFUSED
or FORMERR to atomclt's requests.

A server participating in _ctl_ must be authoritative for `atom.invalid`, and must enable _ctl_ as a handler
in its handler chain.

Further more, several (other) things must align before _ctl_ works:

1. The atomdns server must be configured to support DOT - DNS over TCP, which requires TLS.
2. The server must be authoritative for the `atomdns.invalid` (this is a bit similar to catalog zones) zone.
3. The `atomdns.invalid` zone must have the _ctl_ handler configured.
4. `metrics` must be enabled to be able to fetch the data.
5. Optionally, but highly recommended is to configure TSIG.
6. Also optionally, use the _acl_ handler to limit access.

## Protocol

The protocol is using DNS over TLS (DOT) and using a custom RR (the ATOM RR, see below) to communicate with atomdns
server and displaying the responses.

The request and reply are both covered by TSIG, for which the secret must be disseminated beforehand. The
client can handle multiple different TSIG secret per set of atomdns servers.

## ATOM resource record

The ATOM resource records is used for both requesting data and returning it.

    atom.invalid IN ATOM Operation Target RequestReply

Operation
: Operation is a 2 octet unsigned number, signifying the operation to perform. Currently defined is the
operation: `LIST` with value 1.

Target
: Target is a domain name that allows specifying a single server for the request.
The root zone (`.`) is a wildcard for all servers.

RequestReply
: RequestReply contains either the request or the reply. This interpreted as UTF-8 text. When the request has
the QR bit, this is considered a reply otherwise a request. RequestReply is free-form text that is
interpreted in the server and client.

## Data

The data that is read from the atomdns are the metrics, without `metrics` in the _global_ handler, there is
nothing to be read.

# Syntax

```
ctl {
    key NAME ALGORITHM SECRET
}
```

- Where `key` is the TSIG specification. The **SECRET** must be base64 encoded. This is similar to the
  transfer configuration for in the _dbfile_ handler. This configuration is recommended, but optional.

# Examples

Enable _ctl_ for this server with TSIG.

```conffile
atom.invalid {
    log
    ctl {
        key atomctl hmac-sha256 aGVsbG8K
    }
}
```

With the use of the _acl_ plugin access can be further restricted, i.e. a full configuration would look like:

```conffile
{
    root handlers
    metrics
    dns {
        addr [::]:53
    }
    dot {
        addr [::]:853
    }
    tls manual {
        cert global/testdata/test_cert.pem global/testdata/test_key.pem
    }
}

example.org {
    log
    dbfile dbfile/zone/testdata/db.example.org {
        transfer
    }
}

atom.invalid {
    log
    acl {
        allow 192.168.0.0/16
    }
    ctl {
        key atomctl hmac-sha256 aGVsbG8K
    }
}
```
