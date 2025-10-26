# Name

_ctl_ - control atomdns remotely

# Description

With _ctl_ you can control atomdns server remotely via atomctl(1). Currently this interface is read-only, but
in the future it will be extended so that you can also issue commands to a fleet of atomdns servers.

atomdns servers are discovered the atomctl(1) via the NS records of a zone, it assumes all nameservers are
atomdns servers and partake in the protocol, if some do not, they will be ignore as they are sending REFUSED
or FORMERR to atomclt's requests.

A server participating in _ctl_ must be authoritative for `atom.invalid`, and must enable _ctl_ has a handler
in it's handler chain.

## Protocol

The protocol is using DNS over TLS (DOT) and using a custom RR (the ATOM RR, see below) to communicate with atomdns
server and displaying the responses.

The request and reply are both coverered by TSIG, for which the secrets must be disseminated before hand.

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
  the QR bit, this is considered a reply other wise a request. RequestReply is free-form text that is
  interpreted in the server and client.

# Syntax

```
ctl
```

# Examples

Enable _ctl_ for this server.

```conffile
atom.invalid {
    log
    ctl
}
```
