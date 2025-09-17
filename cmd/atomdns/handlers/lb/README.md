# lb

## Name

_lb_ - randomize the order of A, AAAA and MX records

## Description

The _lb_ will act as a round-robin DNS load balancer by randomizing the order of A, AAAA,
and MX records in the answer.

See [Wikipedia](https://en.wikipedia.org/wiki/Round-robin_DNS) about the pros and cons of this
setup. It will take care to sort any CNAMEs before any address records, because some stub resolver
implementations (like glibc) are particular about that.

## Syntax

```
lb [POLICY]
```

Where **POLICY** can only be (or omitted entirely).

- `round_robin` policy randomizes the order of A, AAAA, and MX records applying a uniform probability distribution.

## Examples

Note that _lb_ need to come before _dbfile_ otherwise it will not "see" the replies to loadbalance.

```conffile
example.com {
        log
        lb
        dbfile db.example.com
}
```
