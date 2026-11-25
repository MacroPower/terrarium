# CiliumNetworkPolicy Compatibility

## Overview

Terrarium adopts CiliumNetworkPolicy syntax for egress policy configuration,
letting operators reuse existing policy expertise in a standalone container
context. This document describes the supported subset, intentional divergences,
and features that require cluster infrastructure and are therefore unsupported.

Terrarium supports L3 selectors (toFQDNs, toCIDR, toCIDRSet, and a subset of
toEntities), L4 selectors (toPorts with port ranges), L7 rules (HTTP route
matching, DNS filtering, SNI filtering via serverNames), and ICMP rules.

Features that depend on Kubernetes or cloud-provider APIs (pod/service/node
selectors, Secret references, CRD-based CIDR groups, deprecated protocols) are
unsupported; see the N/A section below for the full list.

The standalone Envoy+nftables enforcement model introduces constraints that do
not exist in Cilium: proxy port arithmetic limits, explicit port requirements
for DNS and L7 rules, mandatory L3 selectors for L7 inspection, and others. The
Intentional Divergence section documents each constraint with its rationale.

## Example

The following config exercises every supported field. Inline comments call out
where Terrarium diverges from CiliumNetworkPolicy; each comment maps to a
bullet in the Intentional Divergence section below.

```yaml
egress:
  # FQDN rule with L7 HTTP filtering.
  - toFQDNs:
      - matchName: "api.example.com"
      - matchPattern: "*.cdn.example.com"
      # Non-leading wildcards (e.g. "api.*.example.com") are rejected when
      # L7 HTTP rules are present. Only "*.suffix" and "**.suffix" forms allowed.
    toPorts:
      # toPorts entries with L7 HTTP rules require a non-empty ports list.
      - ports:
          # Ports above 50535 are rejected on Envoy-proxied rules (proxy port overflow).
          # Ports 1, 3, 4, 5, and 6 are rejected on Envoy-proxied rules (built-in listener ports).
          - port: "443"
            # Empty protocol on L7 HTTP entries is treated as TCP.
          - port: "8443"
            endPort: 8500
            # endPort range capped at 100 ports for toFQDNs.
            protocol: TCP
        rules:
          # L7 HTTP rules require an L3 selector (toFQDNs or toCIDR/toCIDRSet).
          http:
            # The method, the path, and the host are regular expressions of
            # at most 1000 bytes. Terrarium rejects a pattern that does not
            # compile, and a pattern whose RE2 program holds more than 10000
            # instructions.
            - method: "GET|POST"
              path: "/v1/.*"
              host: "api\\.example\\.com"
              headers:
                # An entry without a space is a header name, and the rule
                # requires the header with any value. A name that is not an
                # HTTP token is rejected.
                - "X-Request-Id"
                # An entry with a space holds a name and a value, and the
                # rule requires exactly that value. An entry that ends with
                # its first space is rejected, and so is a value with a
                # control character other than a tab.
                - "X-My-Header: true"
              headerMatches:
                # Secret references on headerMatches are rejected.
                # A name that is not an HTTP token is rejected, and so is a
                # value with a control character other than a tab.
                - name: "X-Api-Key"
                  value: "expected-value"
                - name: "X-Trace"
                  # ADD keeps the values that the client sent and adds the value.
                  # At most 8 headerMatches can use ADD, LOG, or DELETE with a
                  # value in the HTTP rules that one request can match,
                  # counted together.
                  # ADD, REPLACE, and DELETE with a value are rejected for the
                  # Host header and for a header whose name starts with ":".
                  # LOG, ADD, REPLACE, and DELETE with a value are rejected
                  # for a header that an earlier entry of the HTTP rule
                  # changes.
                  # ADD, REPLACE, and DELETE with a value are rejected for a
                  # header that another HTTP rule with a mismatch action
                  # reads, when one request can match both rules.
                  mismatch: ADD
                  value: "injected"
                - name: "X-Strip"
                  # DELETE removes the header when it holds another value.
                  # Without a value, the entry removes nothing.
                  mismatch: DELETE
                  value: "allowed"

  # FQDN rule with DNS L7 filtering.
  - toFQDNs:
      - matchName: "internal.example.com"
      - matchPattern: "*.internal.example.com"
    toPorts:
      - ports:
          # DNS rules require port 53 in toPorts.
          - port: "53"
            protocol: UDP
          - port: "53"
            protocol: TCP
        rules:
          dns:
            - matchName: "internal.example.com"
            - matchPattern: "*.internal.example.com"
      - ports:
          - port: "443"
            protocol: TCP

  # CIDR rule with serverNames (SNI filtering). The rule allows only the TLS
  # connections to an address of the CIDR whose SNI matches an entry.
  - toCIDR:
      - "10.0.0.0/8"
    toPorts:
      - ports:
          # serverNames requires TCP protocol on all ports.
          - port: "443"
            protocol: TCP
        # A CIDR or FQDN selector is required when serverNames is present.
        # serverNames on toFQDNs replaces FQDN domains as the Envoy SNI allowlist.
        # L7 HTTP + serverNames is rejected, since terminatingTLS is not supported.
        serverNames:
          - "db.internal.example.com"
          - "*.internal.example.com"
          # Bare wildcards ("*", "**") are silently removed.

  # CIDRSet rule with port range.
  - toCIDRSet:
      - cidr: "0.0.0.0/0"
        except:
          - "10.0.0.0/8"
          - "127.0.0.0/8"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
          - port: "80"
            protocol: TCP

  # toEntities rule.
  - toEntities:
      # Only "world", "all", "world-ipv4", and "world-ipv6" are supported.
      # Other entities (host, cluster, kube-apiserver, etc.) are rejected.
      # Supported entities expand to CIDRs (0.0.0.0/0, ::/0).
      - world
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP

  # ICMP rule.
  - icmps:
      - fields:
          - type: EchoRequest
            family: IPv4
          - type: EchoRequest
            family: IPv6

  # ICMP rule scoped to FQDNs. A rule with icmps allows only the listed
  # ICMP types to its destinations, and no TCP or UDP port.
  - toFQDNs:
      - matchName: "ping-target.example.com"
    icmps:
      - fields:
          - type: EchoRequest
            family: IPv4

egressDeny:
  # Deny rules do not support toFQDNs, L7 rules, or serverNames.
  - toCIDR:
      - "192.168.0.0/16"
    toPorts:
      - ports:
          - port: "22"
            protocol: TCP
  - toCIDRSet:
      - cidr: "172.16.0.0/12"
        except:
          - "172.16.1.0/24"
    toPorts:
      - ports:
          - port: "3306"
            protocol: TCP
  # ICMP deny rule scoped to an entity. A deny rule with icmps denies
  # only the listed ICMP types to its destinations, and no TCP or UDP
  # port.
  - toEntities:
      - world
    icmps:
      - fields:
          - type: EchoRequest
            family: IPv4

tcpForwards:
  - port: 22
    host: "github.com"
```

## Intentional Divergence

### DNS rules require port 53 in toPorts

Terrarium requires that port 53 appear in the toPorts entry carrying DNS L7
rules. Cilium only checks `len(ports) == 0`, meaning any port passes. A DNS
rule on port 80 without port 53 passes Cilium but fails Terrarium. Terrarium
redirects DNS traffic to its built-in proxy via nftables DNAT on port 53; a
DNS rule targeting another port has no path to the proxy and would have no
practical effect.

### ServerNames constraints

Terrarium routes SNI filtering through Envoy, which imposes several
constraints on how serverNames is used.

When serverNames is present on a toFQDNs rule, Terrarium uses the serverNames
as the Envoy SNI allowlist instead of the FQDN matchName/matchPattern values.
DNS resolution still uses the FQDN domains to build IP sets. This aligns with
Cilium's treatment of serverNames as a restriction: resolve these FQDNs for
IPs, but only allow TLS connections matching the specified SNIs.

Another toPorts entry of the same toFQDNs rule can turn off the serverNames of
the rule on a port. Such an entry has no serverNames and no HTTP rules, and it
has one of these forms:

- The entry has no ports.
- The entry covers the port for TCP, for ANY, or without a protocol. It lists
  the port as a single port, inside a range, or as port 0.

Envoy then allows the FQDN domains of the rule on that port instead. An entry
that covers the port only for UDP allows UDP to the port. The serverNames then
still apply to the TCP of the port.

A toPorts entry of a toFQDNs rule with serverNames and with port 0 or without
ports applies its serverNames on every TCP port. On a port without a listener
of its own, Envoy forwards each TLS connection with a listed server name to the
destination address of the connection. The DNS proxy must have resolved that
address for a domain of the rule. Such an entry does not allow UDP, ICMP, or
TCP that is not TLS. See [FQDN server names](../README.md#fqdn-server-names).

When a rule gives port 80 its HTTP listener, Envoy reads plain HTTP on port 80.
The serverNames of a toFQDNs rule then do not allow a connection on port 80,
whether their entry lists port 80, lists port 0, or has no ports. TLS with a
listed server name does not pass, and neither does a plain HTTP request whose
Host header names a listed server name. Cilium applies the serverNames to TLS
on port 80.

Cilium applies the serverNames of each rule only to the destinations of that
rule. Terrarium serves every such entry with one Envoy listener, and that
listener does not learn which rule resolved the destination address. So
Terrarium also allows a TLS connection to a domain of one rule that names a
server name of another rule with such an entry.

A rule with toCIDR, toCIDRSet, or toEntities that has serverNames allows only
TLS connections. Each connection that it allows goes to an address of the
rule's CIDRs, and its SNI matches an entry of serverNames. Envoy forwards each such connection to
the destination address of the connection, as the proxy of Cilium does. It
does not resolve the SNI to find the server. See
[CIDR server names](../README.md#cidr-server-names). Terrarium differs from
Cilium for these connections of such a rule:

| Connection                                                                | Terrarium                          | Cilium                            |
| ------------------------------------------------------------------------- | ---------------------------------- | --------------------------------- |
| On port 80                                                                | Denied, unless another rule allows | The serverNames of the rule apply |
| On a port that the rule lists inside a range, as port 0, or without ports | Denied, unless another rule allows | The serverNames of the rule apply |
| To an address of the host, under the `all` entity                         | Denied                             | The serverNames of the rule apply |
| Through `terrarium proxy`                                                 | Denied, unless another rule allows | The serverNames of the rule apply |

A port that the rule lists inside a range, as port 0, or without ports gets the
serverNames of the rule when another toPorts entry gives the port a listener of
its own. An entry of a toFQDNs rule that lists the port as a single port does
so, for example. `terrarium proxy` does not see the destination address that a
client intends, so it skips each rule with toCIDR or toCIDRSet and the
serverNames of that rule.

Another toPorts entry of the same CIDR rule can turn off the serverNames of the
rule on a port. Such an entry has no serverNames and no HTTP rules, and it has
one of these forms:

- The entry has no ports.
- The entry covers the port for TCP, for ANY, or without a protocol. It lists
  the port as a single port, inside a range, or as port 0.

That entry allows every connection to the port of the CIDRs, as in Cilium.
Terrarium then does not apply the serverNames of the rule on that port. An entry
that covers the port only for UDP allows UDP to the port. The serverNames then
still apply to the TCP of the port.

Terrarium requires a CIDR or FQDN selector when serverNames is present.
Cilium allows serverNames without any L3 selector (the SNI filter applies to
all destinations). Terrarium needs L3 context for Envoy filter chain routing.

All ports in a toPorts entry with serverNames must use TCP (or empty
protocol). Cilium does not explicitly check protocol for serverNames. SNI
inspection is inherently TLS/TCP, so non-TCP protocols with serverNames have
no meaningful semantics. A port without a protocol in such an entry stands for
TCP, so the entry does not allow UDP to the port.

Bare wildcard serverNames entries (`*`, `**`) are normalized away during
preprocessing. A bare wildcard matches every SNI, which is identical to having
no SNI restriction at all; keeping it would generate a no-op Envoy filter
chain. Cilium accepts bare wildcards and they match all SNIs.

Terrarium rejects serverNames combined with any L7 rule type (HTTP or DNS),
matching Cilium. Cilium allows the combination when terminatingTLS is set;
Terrarium rejects unconditionally since terminatingTLS is not supported (see
N/A section). A Cilium policy using L7 + serverNames + terminatingTLS will
fail Terrarium validation.

### L7 HTTP rule constraints

Terrarium's L7 HTTP inspection is routed through Envoy, which requires
explicit port and destination context that Cilium infers from its datapath.

Empty (omitted) protocol on toPorts entries with L7 HTTP rules is treated as
TCP. Cilium normalizes empty protocol to ANY, then rejects `ANY != TCP` with
"L7 rules can only apply to TCP". A policy with L7 HTTP rules and no
`protocol: TCP` passes Terrarium but fails Cilium. This is an intentional
convenience.

A port without a protocol stands for TCP in a toPorts entry with L7 HTTP rules.
So the entry does not allow UDP to the port. Another toPorts entry of the same
rule without L7 HTTP rules can list the port for UDP. That entry allows UDP to
the port, and the L7 HTTP rules still apply to the TCP of the port.

toPorts entries that carry L7 HTTP rules must have a non-empty Ports list.
Cilium allows empty Ports, treating it as "all TCP ports" and redirecting
matching traffic through its proxy. Terrarium requires explicit port numbers
because each destination port maps to a dedicated Envoy listener.

An L3 selector (toFQDNs, toCIDR/toCIDRSet, or toEntities) is required when
L7 HTTP rules are present. toEntities satisfies this requirement because
entities are expanded to CIDRs before L7 validation runs. Cilium allows L7
rules without any L3 selector (they apply to all destinations). Terrarium
needs L3 context because L7 inspection requires either FQDN-based MITM or
CIDR-scoped HTTP filtering.

A rule with toCIDR, toCIDRSet, or toEntities can carry L7 HTTP rules on a port
other than 80 only when another rule allows every connection to that port.
Cilium allows them on every TCP port. Terrarium reads plain HTTP only on port 80
and handles every other port of such a rule with a TLS listener. That listener
terminates TLS only for a server name of a toFQDNs rule, so it cannot apply the
HTTP rules of a CIDR rule. Two kinds of rules allow every connection to a port
in both modes:

- A rule with toPorts and no L3 selector that lists the port as `port`, without
  `endPort`, for TCP, for ANY, or without a protocol.
- A toFQDNs rule with `matchPattern: "*"` or `matchPattern: "**"` that allows
  every domain on the port.

A toFQDNs rule with `matchPattern: "*"` or `matchPattern: "**"` allows every
domain on a port when it
has no toPorts and no icmps. It also allows every domain on the port when one of
its toPorts entries has no serverNames and has one of these forms:

- The entry has no ports.
- The entry covers the port for TCP, for ANY, or without a protocol. It lists
  the port as a single port, inside a range, or as port 0.

A rule of either kind overrides the HTTP rules of the CIDR rule on the port.
Terrarium then accepts the policy and does not apply those HTTP rules. Entries
of either kind that cover the port only for UDP do not override them in either
mode. A rule with toPorts and no L3 selector that lists port 0 only for UDP is
the exception. In proxy mode, that rule opens every port and overrides the HTTP
rules, as the table of the toPorts-only entries shows.

The modes differ for the other toPorts entries of a rule without an L3 selector.
This table lists the ports that each entry opens for the HTTP rules of a CIDR
rule:

| Entry of the toPorts-only rule        | Container mode | Proxy mode |
| ------------------------------------- | -------------- | ---------- |
| A port with `endPort`                 | The first port | None       |
| No ports                              | None           | Every port |
| Port 0 for any protocol, UDP included | None           | Every port |

When no rule opens the port in the mode that runs the policy, `terrarium proxy`
and `terrarium generate` reject the policy.

On port 80, container mode and VM mode apply the HTTP rules of a CIDR rule to
the requests whose connection goes to an address of the rule's CIDRs. Envoy
forwards each request that passes to the destination address of its
connection, as the proxy of Cilium does. The Host header of the request does
not select the server. See [CIDR HTTP rules](../README.md#cidr-http-rules).
Terrarium differs from Cilium for these requests on port 80:

| Request                                                                                  | Terrarium                          | Cilium                                |
| ---------------------------------------------------------------------------------------- | ---------------------------------- | ------------------------------------- |
| The Host header names a domain of a toFQDNs rule for port 80                             | Only the toFQDNs rule applies      | Each rule for the address applies     |
| The Host header is deeper than a toFQDNs wildcard pattern without HTTP rules for port 80 | Denied (403)                       | The HTTP rules of the CIDR rule apply |
| The Host header is deeper than a toFQDNs wildcard pattern with HTTP rules for port 80    | Only the toFQDNs rule applies      | The HTTP rules of the CIDR rule apply |
| To an address of the host, under the `all` entity                                        | Denied                             | The HTTP rules of the rule apply      |
| Through `terrarium proxy`, under a rule with toCIDR or toCIDRSet                         | Denied, unless another rule allows | The HTTP rules of the rule apply      |

`terrarium proxy` does not see the destination address that a client intends,
so it skips each rule with toCIDR or toCIDRSet and the HTTP rules of that rule.

Another toPorts entry of the same CIDR rule can turn off the HTTP rules of the
rule on a port. Such an entry has no HTTP rules and no serverNames, and it has
one of these forms:

- The entry has no ports.
- The entry covers the port for TCP, for ANY, or without a protocol. It lists
  the port as a single port, inside a range, or as port 0.

That entry allows every connection to the port of the CIDRs, as in Cilium.
Terrarium then does not apply the HTTP rules of the rule on that port. An entry
that covers the port only for UDP allows UDP to the port. The HTTP rules then
still apply to the TCP of the port.

matchPattern selectors with wildcards in non-leading positions (e.g.,
`api.*.example.com`, `*.ci*.io`, bare `*`) are rejected when L7 HTTP rules
are present. Cilium allows any valid pattern with L7. MITM certificate
generation requires a wildcard-free suffix for the SAN (RFC 6125 only supports
`*.suffix` form).

The `path`, the `method`, and the `host` of an HTTP rule are regular
expressions. Terrarium rejects each of these patterns that is longer than 1000
bytes, and Cilium does not limit their length. Envoy compiles each pattern into
an RE2 matcher of its route config, so the limit bounds the work that one
pattern causes there.

Terrarium also rejects each of these patterns whose RE2 program holds more than
10000 instructions, and Cilium does not check the size of the program. Envoy
does not start with a regular expression whose program is larger than its
limit. Its message names the regular expression of the bootstrap and not the
rule of the policy. The Envoy default of that limit is 100 instructions, which
a literal `path` of 97 characters exceeds. Terrarium raises the limit of Envoy
to 10000 instructions. For a pattern that does not fit, it reports the rule,
the field, the size, and the limit.

Terrarium computes the size of a program the way RE2 computes it in Envoy. It
accepts each pattern whose program in Envoy fits, unless the computation takes
more than 20 million steps, a limit that RE2 does not have. The size depends on
more than the length of the pattern.

- Envoy reads each byte of a pattern as one character, so a character outside
  ASCII counts one time for each of its bytes.
- RE2 compiles a repetition with a count into one copy of its operand for each
  repetition, so `[a-z]{1000}` takes about 1000 instructions.
- RE2 copies the instructions of a loop into each outer loop that can reach
  them without a character. A loop that can match the empty string inside
  another loop therefore counts more than one time.
  `(?:(?s:(?:|\PS)*)*){300}` is 24 bytes long, and its program holds 11404
  instructions.

Terrarium also rejects each pattern that RE2 does not compile within its memory
budget, and Envoy does not start with such a pattern. The budget holds 698996
instructions, and it counts each instruction that RE2 compiles. The size of the
program leaves out the no-op and unreachable instructions that RE2 removes after
it compiles the pattern. No-op and unreachable instructions therefore count
toward the budget but not toward the size. For a pattern past the budget, Terrarium reports
the rule and the field without a size.

Terrarium rejects a `path`, a `method`, or a `host` that is not a valid regular
expression. Cilium compiles only the `path` and the `method` when it validates
an HTTP rule. Envoy does not load a route config with a pattern that does not
compile, and its message does not name the rule of the policy. Terrarium
therefore reports the rule before it generates the config. Terrarium also
rejects each of these patterns that RE2 does not parse in Latin-1 mode, in which
Envoy compiles it. That mode rejects an escape of a character greater than
`0xFF`, such as `\x{100}`.

In Latin-1 mode, Envoy compares a pattern with the bytes of a text, and it reads
each byte of the pattern as one character. Each character outside ASCII in a
pattern therefore stands for the bytes of its UTF-8 form, one after the other.
The character `é` is the byte `0xC3` and then the byte `0xA9`. A class holds
each of those bytes, and a repetition operator repeats the last of them, as this
table shows:

| Pattern  | Matches                                            | Does not match               |
| -------- | -------------------------------------------------- | ---------------------------- |
| `/é`     | `/é`                                               | `/` and then the byte `0xE9` |
| `/[é]`   | `/` and then the byte `0xC3` or the byte `0xA9`    | `/é`                         |
| `/é+`    | `/é` and then any number of the byte `0xA9`        | `/éé`                        |
| `/.`     | `/` and then one byte other than a line feed       | `/é`                         |
| `/[^a]`  | `/` and then one byte other than `a`               | `/é`                         |
| `/(?i)é` | `/é`, because only ASCII letters match either case | `/É`                         |

Envoy rejects each HTTP/1 request that holds a byte outside ASCII in its path.
It accepts such a byte in the path of an HTTP/2 request.

Terrarium reads each `headers` entry as Cilium does. Each entry without a space
is a header name, and the HTTP rule checks only that the request holds the
header. Each entry with a space, such as `X-My-Header: true`, holds a name and
a value. The name is the text before the first space, without each `:` at its
end, and the value is the text after that space. The HTTP rule then requires
the header with exactly that value. A `headerMatches` entry with that `name`
and that `value`, and without a `mismatch` action, gives the same result.

Terrarium rejects some header names and header values. Cilium accepts every
name and every value. This table lists what each field of an HTTP rule can hold:

| Field                                  | Content                                                                                             | Maximum length                                                        |
| -------------------------------------- | --------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| The name of a `headers` entry          | An HTTP token, after an optional `:`                                                                | 16384 bytes                                                           |
| The value of a `headers` entry         | The content of the `value` of a `headerMatches` entry, and one or more bytes                        | 16384 bytes                                                           |
| The `name` of a `headerMatches` entry  | An HTTP token, after an optional `:`                                                                | 16384 bytes                                                           |
| The `value` of a `headerMatches` entry | UTF-8 text without a control character other than a tab, and without a space or a tab at either end | 16384 bytes, and each `%` of an `ADD` or `REPLACE` value counts twice |

An HTTP token holds one or more ASCII letters, digits, and characters of
``!#$%&'*+-.^_`|~``. The `:` before the token allows a pseudo-header such as
`:authority`. The control characters are the bytes from 0x00 to 0x1F and the
byte 0x7F, so a line feed is one of them.

Terrarium rejects the other names and values for these reasons:

- Envoy rejects each request that holds another header name, or a header value
  with a control character other than a tab. Envoy instead removes a carriage
  return from a header value of an HTTP/1 request. No request therefore holds
  such a name or such a value. HTTP rules that require such a header do not
  match any request. Each entry with a `mismatch` action applies its action to
  each request that the other conditions of its rule match.
- Envoy does not load some of these routes, such as a route for an empty
  `headers` entry or a route that adds a value with a line feed.
- Envoy does not load a route that adds a header with a longer name or a longer
  value.
- The Envoy bootstrap holds only UTF-8 text, so it cannot hold a value that is
  not valid UTF-8.
- HTTP does not allow a space or a tab at either end of a header value. Envoy
  removes them from each header value of an HTTP/1 request, but it keeps them in
  an HTTP/2 request. A rule with such a value therefore matches HTTP/1 and
  HTTP/2 requests in different ways.

The YAML block scalar `|` ends the value with a line feed, so write `|-`, which
removes the line feed.

Terrarium rejects a `headers` entry that ends with its first space, such as
`"X-My-Header: "`. Cilium compares the header of such an entry with the empty
value. Terrarium cannot require the empty value, because its Envoy routes
cannot tell a header with an empty value from a header that the request lacks.
To require the header with any value, write the entry without the space.

A `headerMatches` entry with `mismatch: ADD` works as in Cilium. When the
request header is missing or holds another value, Terrarium adds the value of
the entry as one more value of the header. The header keeps each value that
the client sent, so the upstream receives both.

Terrarium adds the `value` of each entry with `mismatch: ADD` or
`mismatch: REPLACE` as it is, as Cilium does. Envoy does not read a `%` in the
value as the start of a command. The upstream receives `50%` for the value
`50%`, and it receives the text `%DOWNSTREAM_REMOTE_ADDRESS%` for that value.
The Envoy route holds each `%` of such a value twice, so each `%` counts as two
bytes toward the maximum length of the value.

A `headerMatches` entry with `mismatch: LOG` allows the request, as in Cilium,
but the log entry appears in another place. Cilium records the header in the
access log of its proxy. In Terrarium, Envoy writes one `HEADER_MISMATCH` line
to its stderr for each request in which a `LOG` header is missing or holds
another value.

Envoy rejects some requests before it reads their header values. For example,
Envoy answers a request for an upgrade other than WebSocket with status 403.
When a `headers` entry or a `headerMatches` entry of the policy has a value,
Envoy might not write a line for such a request, even when a `LOG` header of
the request mismatches.

The following table names the stream that receives the lines in each mode.

| Mode                              | Stream                                                                                                        |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| Container mode (`terrarium init`) | The stderr of `terrarium init`, which is the stderr of the container when `terrarium init` is its entrypoint. |
| Daemon mode (`terrarium daemon`)  | The stderr of `terrarium daemon`.                                                                             |
| Proxy mode (`terrarium proxy`)    | The stderr of `terrarium proxy`.                                                                              |

The Envoy log file that `--envoy-log` or `logging.envoy.path` names holds the
process log of Envoy and none of these lines. Each line has the following
format:

```text
[<start time>] HEADER_MISMATCH headers=<names> <method> <authority><path> <status>
```

| Field          | Content                                                                                      |
| -------------- | -------------------------------------------------------------------------------------------- |
| `<start time>` | The time when Envoy received the request, in UTC.                                            |
| `<names>`      | The names of the `LOG` headers that mismatch, as the policy spells them, joined with commas. |
| `<method>`     | The method of the request.                                                                   |
| `<authority>`  | The authority that the upstream receives.                                                    |
| `<path>`       | The path of the request, which includes the query string.                                    |
| `<status>`     | The status code of the response, or `0` when the client received no response.                |

For example, a `GET` request to `http://httpbin.org/headers` that lacks the
`X-Log` header of the policy produces the following line:

```text
[2026-11-15T19:52:40.246Z] HEADER_MISMATCH headers=X-Log GET httpbin.org/headers 200
```

A `headerMatches` entry without a `value` works as in Cilium. The entry matches
every request that holds the header, with any value, so its `mismatch` action
applies only to a request that lacks the header. Without a `mismatch` action,
Terrarium denies that request, and `LOG` logs it. `ADD` and `REPLACE` add the
header with an empty value. `DELETE` has no header to remove, so an entry with
`mismatch: DELETE` and no `value` changes no request.

A `headerMatches` entry with a `value` compares a repeated header as in Cilium,
and so does a `headers` entry with a value. When a request holds the header
more than one time, Terrarium joins the values with commas, in the order of the
request. Terrarium then compares the result with the value of the entry. A
request that holds `X-Val: one` and `X-Val: two` therefore matches the value
`one,two`, and it mismatches the value `one`.

The HTTP rules that one request can match can hold at most 8 `headerMatches`
entries that use `ADD`, `LOG`, or `DELETE` with a `value` as the `mismatch`
action, counted together. One HTTP rule can therefore hold at most 8 of them.
Cilium has no limit. An entry with `mismatch: REPLACE` does not count, and an
entry with `mismatch: DELETE` and no `value` does not count either.

Envoy applies the header changes and the logging of a route to every request
that the route takes. Terrarium therefore generates one route for each
combination of these headers that already hold their value, so each action
applies only to a header that mismatches. The number of routes doubles with
each entry, and the limit bounds the routes of each HTTP rule and of each set
of HTTP rules that one request can match.

Terrarium rejects a `headerMatches` entry whose `mismatch` action changes the
`Host` header or a header whose name starts with `:`, such as `:authority` or
`:path`. `ADD` and `REPLACE` change the header, and so does `DELETE` with a
`value`. Cilium accepts these entries. Envoy does not load a route that adds or
removes one of these headers, so Terrarium cannot apply the action. An entry
for one of these headers is valid without a `mismatch` action, with
`mismatch: LOG`, and with `mismatch: DELETE` and no `value`, because these
entries change no request.

Terrarium rejects an HTTP rule in which one `headerMatches` entry changes a
header and a later entry logs or changes the same header. For example,
Terrarium rejects a rule with the following entries, whatever their values.

```yaml
headerMatches:
  - name: X-Val
    value: one
    mismatch: REPLACE
  - name: x-val
    value: one
    mismatch: LOG
```

`ADD` and `REPLACE` change the header, and so does `DELETE` with a `value`.
`LOG` logs the header. Header names do not depend on case, so `X-Val` and
`x-val` name one header.

Cilium accepts such a rule. Cilium applies the entries that have a `mismatch`
action in the order of the rule. The later entry therefore compares the header
as the earlier entry left it. Terrarium compares every entry with the request
that the client sent. For many such rules, its result therefore differs from the
result of Cilium, as for the rule above. Terrarium rejects every such rule, including
the rules whose order changes no result, such as two `REPLACE` entries for one
header.

Terrarium accepts every other rule that names one header in more than one
entry. The order of the entries changes no result of such a rule. An entry
without a `mismatch` action is valid after an entry that changes its header.
Cilium compares that entry with the request before it applies an action of the
rule. An entry with `mismatch: DELETE` and no `value` is valid there too,
because it changes no request and logs none.

A request that matches more than one HTTP rule gets the `mismatch` actions of
every rule that it matches, as in Cilium. For example, the following rules give
both headers to a request for `/a/x`, and they give only `X-B` to a request for
`/b`.

```yaml
http:
  - path: "/a/.*"
    headerMatches:
      - name: X-A
        value: one
        mismatch: ADD
  - headerMatches:
      - name: X-B
        value: two
        mismatch: ADD
```

Envoy applies the actions of one route to a request, and that route compares
the request that the client sent. Terrarium therefore generates routes for each
set of HTTP rules that one request can match. Those routes apply the actions of
every rule of the set. Cilium runs the rules one after the other, so each rule
compares the request as the rules before it left it. Terrarium rejects the
rules for which the routes cannot give the result of Cilium. Cilium accepts
them.

The checks compare each two HTTP rules that have a `mismatch` action and that
allow one domain on one port, including the rules of two egress rules. Every
rule with an entry that uses `ADD`, `REPLACE`, `LOG`, or `DELETE` with a
`value` has a `mismatch` action. Terrarium rejects two such rules in the
following cases.

- **Different paths:** The two rules have different `path` patterns. Each Envoy
  route matches one path pattern, so no route matches the requests that match
  both rules. Two rules with one `path` are valid, and so is a rule without a
  `path` beside any other rule.
- **Shared header:** One rule changes a header that the other rule reads. Each
  rule reads every header of its `headers` list and every header of its
  `headerMatches` entries, except for an entry with `mismatch: DELETE` and no
  `value`. The result of Cilium then depends on the order of the two rules. Two
  `REPLACE` entries with one name and one `value` are valid, because the header
  holds that value after either rule.
- **Limits:** One request can match more than 4 rules with a `mismatch` action,
  or the rules that one request can match hold more than 8 entries that use
  `ADD`, `LOG`, or `DELETE` with a `value`. The number of routes doubles with
  each of these rules and with each of these entries.
- **Shared routes:** The sets of two or more rules that one request can match
  need more than 1024 route combinations for one domain and one port. Each set
  counts 2 to the power of n, where n is the number of its entries that use
  `ADD`, `LOG`, or `DELETE` with a `value`. The number of sets grows with the
  product of the rule counts. For example, 5 rules that differ by `path`, 5
  that differ by `method`, and 5 that differ by `host` form 75 pairs and 125
  sets of three. A rule without a `path`, a `method`, or a `host` joins every
  set.

Terrarium skips the checks for two rules when it proves that no request matches
both. The proof holds in either of two cases.

- **Patterns:** The `path`, the `method`, or the `host` patterns of the two
  rules match no common text, such as `/v[12]/a/.*` and `/v[12]/b/.*`, or
  `.*\.json` and `.*\.xml`. Terrarium compares the `host` patterns with the
  hosts that reach the Envoy routes of the rules. For the rules of a `toFQDNs`
  entry, those hosts have no port, so `a\.example` and `a\.example:8443` do not
  match a common host. For the rules of a `toCIDR` or `toCIDRSet` entry, a host
  can keep a port. Terrarium then compares the patterns in the form of the Envoy
  route, which accepts a port after the host, and the two patterns match
  `a.example:8443`.
- **Header values:** Each rule has a `headerMatches` entry without a `mismatch`
  action for one header, and the two entries require different `value`s. A
  `headers` entry with a value counts as such an entry. No rule for the domain
  and port changes that header with a `mismatch` action. A rule that changes
  the header can make a request match the other `value`.

Two patterns that start with different literal text, such as `/items/1` and
`/items/2`, or `/a/.*` and `/b/.*`, share no text. Terrarium proves that case for
any number of rules. For the other patterns, it walks the automatons that
Terrarium builds from the patterns. The walk treats every anchor and word
boundary in a pattern as passed, so it might find a common text where none
exists.

Terrarium compares the patterns by the bytes that they match in Envoy, and not
by UTF-8 characters. The patterns `/[é]` and `/\xC3` therefore share the path
that holds `/` and the byte `0xC3`. The patterns `/[é]` and `/é` do not share a
path.

Terrarium treats two patterns as sharing a text when their automatons are too
large to compare. Long repetitions, such as `(.*/){350}a`, make the automatons
large. The walks for the patterns of one domain and port also share a fixed
amount of work. After that work runs out, the patterns of the remaining rules
count as sharing a text.

Terrarium runs the checks for every other two rules. For example, it runs the
checks for `/(a|b)/.*` and `/b/.*`, because both patterns match `/b/x`.

### Proxy port and range limits

Terrarium allocates Envoy proxy listeners by adding ProxyPortBase (15000) to
the destination port. The sum limits the destination ports of the rules that
require an Envoy proxy listener.

Terrarium rejects each destination port that is larger than 50535 when the port
requires an Envoy proxy listener. These ports require one:

- The TCP ports of toFQDNs rules.
- The ports of rules with L7 rules or serverNames.
- The single TCP ports of rules without an L3 selector.
- The ports of tcpForwards.

The sum of ProxyPortBase and a larger port does not fit in a uint16. Plain CIDR
rules and the port ranges of rules without an L3 selector do not get such a
listener. So this limit does not apply to them. Cilium does not have this
constraint, because its proxy port allocation works differently.

Terrarium also rejects destination ports 1, 3, 4, 5, and 6 when they require an
Envoy proxy listener. ProxyPortBase plus each of these ports is the port of a
built-in TCP listener:

| Destination port | Built-in listener               |
| ---------------- | ------------------------------- |
| 1                | Catch-all TCP listener (15001)  |
| 3                | CIDR catch-all listener (15003) |
| 4                | CIDR HTTP listener (15004)      |
| 5                | CIDR TLS listener (15005)       |
| 6                | FQDN TLS listener (15006)       |

Envoy does not load a bootstrap that holds two listeners on one address. Cilium
does not have this constraint.

endPort ranges on toFQDNs rules are limited to 100 ports. Each port in a
range with L7 rules requires a separate Envoy listener, and large ranges risk
exhausting the proxy port space. The cap is applied uniformly to all toFQDNs
port ranges (with or without L7) for consistency. Cilium has no equivalent
limit.

### Rules without an L3 selector

In container mode and in VM mode, a rule with toPorts and no L3 selector allows
every TCP connection to each TCP port that it lists as `port`, without
`endPort`. On each such port other than 80, Envoy forwards each connection to
its original destination. It does not check whether the connection is TLS, and
it does not match a server name. So such a rule also allows plain HTTP on a
port such as 8080 and the protocols where the server sends first, such as SMTP
or MySQL. Those protocols start one second late. See
[Open TCP ports](../README.md#open-tcp-ports).

Terrarium differs from Cilium for two kinds of TCP to such a port. This table
lists them:

| TCP to the port                                    | Terrarium     | Cilium  |
| -------------------------------------------------- | ------------- | ------- |
| To port 80, and not HTTP                           | Does not pass | Allowed |
| To an address of the host, on a port other than 80 | Not forwarded | Allowed |

The HTTP listener of Envoy handles the TCP of port 80. When such a rule lists
port 80, the listener allows every HTTP request, and it forwards each request
to the server that the Host header names. That server can listen on an address
of the host. In VM mode, the listener also serves the HTTP of a container on
port 80. For that HTTP, the server of the Host header can listen on an address
of the VM.

The addresses of the host include `127.0.0.0/8`, `::1`, and the addresses of
the VM or of the container. In Cilium, a rule with toPorts and no L3 selector
selects every destination, and the host is one of them. Envoy connects without
the restrictions of the workload, so on a port other than 80, Terrarium does
not forward that TCP. A path through Envoy to an address of the host opens
every local service on the port, and the `egressDeny` rules do not stop it. The
listeners of Envoy are such services.

On such a port other than 80, Envoy rejects the TCP of the workload to an
address of its own host. In VM mode, the TCP of a container to an address of
the VM does not pass Envoy, as on a port without a rule. The host firewall of
the VM filters that TCP.

### egressDeny constraints

The firewall enforces the egressDeny rules in nftables before traffic reaches
Envoy, so a deny rule cannot use a feature that depends on L7 inspection.
Terrarium rejects L7 rules and serverNames in a toPorts entry of an egressDeny
rule. It also rejects toFQDNs in an egressDeny rule. The EgressDenyRule of
Cilium does not have that field.

Deny rules do not need toPorts. Each egressDeny rule with CIDRs and without
toPorts and icmps denies every protocol to its CIDRs.

The nftables stage does not see SNI, which belongs to the TLS layer, so the
firewall cannot match the serverNames of a deny rule. The EgressDenyRule of
Cilium does not have serverNames, so the case does not arise there.

### Addresses of the host

On a port of a `toCIDR`, `toCIDRSet`, or `toEntities` rule that has neither
HTTP rules nor `serverNames`, Terrarium does not forward TCP to an address of
the host. A CIDR of the rule that covers the address does not change that
result. Those addresses include `127.0.0.0/8`, `::1`, and the addresses of the
VM or of the container. So a rule such as `toCIDR: ["127.0.0.0/8"]` without
HTTP rules does not allow TCP to a local service.

The HTTP rules of such a rule on port 80 do not allow a request to an address
of the host either. The CIDR HTTP listener of Envoy forwards each request that
passes those HTTP rules to the destination address of its connection. The
firewall sends the TCP of port 80 to that listener only when the destination is
an address that the host does not own. TCP of port 80 to an address of the host
goes to the HTTP forward listener, which applies only the toFQDNs rules of that
port. See [CIDR HTTP rules](../README.md#cidr-http-rules).

The `serverNames` of such a rule do not allow a connection to an address of the
host either. The CIDR TLS listener of Envoy forwards each connection that
passes those `serverNames` to the destination address of the connection. The
firewall sends the TCP of the port to that listener only when the destination
is an address that the host does not own. TCP of the port to an address of the
host goes to the listener of the port, which applies only the toFQDNs rules of
that port. See [CIDR server names](../README.md#cidr-server-names).

In Cilium, `toCIDR`, `toCIDRSet`, and the `world` entities do not select the
host on any port. The `all` entity of Cilium also selects the host. Terrarium
expands `all` to the CIDRs of `world`. So `all` does not allow TCP to an
address of the host.

### ICMP address families

Terrarium logs a warning for a rule whose ICMP fields all have an address
family that none of the rule's CIDRs has. Cilium accepts the same rule without
a message.

A rule with `icmps` and CIDRs applies each ICMP field only to the CIDRs of the
field's address family. The CIDRs come from `toCIDR`, `toCIDRSet`, or
`toEntities`. Fields without `family` are IPv4 fields. When no CIDR of the
rule has the address family of any field, the rule matches no traffic. An
`egress` rule then allows nothing, and an `egressDeny` rule then denies
nothing.

This rule allows nothing, because its only ICMP field is an IPv6 field and its
only CIDR is an IPv4 CIDR:

```yaml
egress:
  - toCIDR:
      - "10.0.0.0/8"
    icmps:
      - fields:
          - type: EchoRequest
            family: IPv6
```

Validation accepts the policy, as Cilium does. Terrarium logs the warning each
time that it loads the policy. The warning holds the list of the rule (`egress`
or `egressDeny`), the index of the rule in that list, and the two address
families.

### SCTP not supported

Cilium's ANY protocol expands to TCP, UDP, and SCTP. Terrarium only supports
TCP and UDP; ANY expands to those two protocols. Specifying `protocol: SCTP`
is a validation error. Envoy has no SCTP proxy filter, so SCTP traffic cannot
be intercepted for access logging or L7 inspection. Rather than silently
passing SCTP through the firewall without Envoy visibility, Terrarium rejects
it outright. Policies that rely on SCTP must remove those entries before use
with Terrarium.

### Port resolution

Cilium resolves named ports dynamically from Kubernetes pod specs
(containerPort.name). Terrarium resolves named ports via the system's
/etc/services file, which covers the full IANA Service Name registry.
Container images without /etc/services (e.g. scratch) must use numeric
ports. As a fallback, `dns` and `dns-tcp` are recognized as Kubernetes
conventions for port 53 even when /etc/services is absent (the IANA name
is `domain`).

## Terrarium Extensions

### tcpForwards

tcpForwards is a Terrarium-only feature with no CiliumNetworkPolicy
equivalent. Each entry creates a plain TCP proxy listener in Envoy with
STRICT_DNS routing to a single upstream host. This is useful for
non-TLS TCP services (e.g. SSH to github.com) that cannot be expressed
as FQDN-based egress rules since they lack TLS SNI for destination
filtering. The proxy port limits of other Envoy-proxied rules apply to these
ports too, so Terrarium rejects ports 1, 3, 4, 5, and 6 and each port that is
greater than 50535.

Terrarium also rejects an entry whose port requires an Envoy proxy listener
for a rule. An entry can name port 443 or port 80 when no rule requires a
listener for that port. The listener of the entry then replaces the listener
that Terrarium creates for the TLS of port 443 or for the HTTP of port 80. So
Envoy forwards each TCP connection that reaches that listener to the host of
the entry.

### bridgeUplinks

bridgeUplinks is a Terrarium-only field with no CiliumNetworkPolicy
equivalent. It lists the names of the Linux bridge ports that connect a
bridge to the network of the VM. Only daemon mode reads the field. The
other modes ignore it.

```yaml
bridgeUplinks:
  - veth-up
  - tap-up
```

The daemon takes the forwarded UDP of a container away from its bridge
and sends it to Envoy. It treats a bridge port as the port of a
container when the port is a veth or TAP device and bridgeUplinks does
not name the port. You must name each uplink that is a veth or TAP
device. Ports of every other device, such as a physical network
interface, a bond, or a VLAN device, do not need an entry. The
[bridge table](../README.md#bridge-table) section of the README
describes the rules.

Each entry must be a valid Linux interface name: 1 to 15 bytes, not `.`
or `..`, and without a slash, a colon, whitespace, or a NUL byte.
Terrarium rejects a policy that names the same interface two times.

## N/A (requires cluster infrastructure)

These Cilium features are intentionally unsupported because they depend on
Kubernetes or cloud-provider APIs that do not exist in a standalone container:

- toEndpoints (pod identity matching)
- toServices (Kubernetes service discovery)
- toNodes (node label matching)
- toGroups (cloud provider security groups)
- toRequires (deprecated)
- authentication (SPIFFE mutual TLS)
- HeaderMatch secret references (Kubernetes Secret injection for header values)
- terminatingTLS / originatingTLS (Kubernetes Secret references)
- listener (CiliumEnvoyConfig CRD references)
- cidrGroupRef / cidrGroupSelector (CiliumCIDRGroup CRD)
- Kafka L7 rules (deprecated in Cilium)
- Generic L7 rules / l7proto (custom Envoy protocol parsers)
- Entities: host, cluster, init, ingress, unmanaged, remote-node, health,
  kube-apiserver, none (all require cluster identity or node context)
- Extended IP protocols: VRRP, IGMP, GRE, IPIP, ESP, AH (gated behind
  EnableExtendedIPProtocols flag; niche protocols without transport ports)
