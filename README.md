<p align="center">
  <h1 align="center">Terrarium</h1>
</p>

<p align="center">
  <a href="https://pkg.go.dev/go.jacobcolvin.com/terrarium"><img alt="Go Reference" src="https://pkg.go.dev/badge/go.jacobcolvin.com/terrarium.svg"></a>
  <a href="https://goreportcard.com/report/go.jacobcolvin.com/terrarium"><img alt="Go Report Card" src="https://goreportcard.com/badge/go.jacobcolvin.com/terrarium"></a>
  <a href="https://codecov.io/gh/macropower/terrarium"><img src="https://codecov.io/gh/macropower/terrarium/graph/badge.svg?token=4TNYTL2WXV"/></a>
  <a href="#installation"><img alt="Latest tag" src="https://img.shields.io/github/v/tag/macropower/terrarium?label=version&sort=semver"></a>
  <a href="https://github.com/macropower/terrarium/blob/main/LICENSE"><img alt="License" src="https://img.shields.io/github/license/macropower/terrarium"></a>
</p>

Terrarium is a secure container environment that uses [Envoy](https://www.envoyproxy.io/) as an L7 egress gateway,
configured via familiar [Cilium](https://cilium.io/) network policy semantics.

> See [CiliumNetworkPolicy Compatibility](docs/cnp-compatibility.md).

Terrarium allows you to declare policies that balance security and functionality,
based on your risk tolerance, environment, and use cases.

It is particularly useful for running fully autonomous AI agents.

## Usage

Published images include the terrarium binary and Envoy but not
language runtimes, package managers, or other tools your workload
needs. Use the image as a base layer or copy the binary into your own
image.

### Use as a base image

The `:debian` variant ships with ca-certificates and Envoy
pre-installed:

```dockerfile
FROM ghcr.io/macropower/terrarium:debian
RUN apt-get update && apt-get install -y python3 && rm -rf /var/lib/apt/lists/*
COPY config.yaml /home/dev/.config/terrarium/config.yaml
ENTRYPOINT ["terrarium", "init", "--"]
CMD ["python3", "app.py"]
```

### Copy the binary into your own image

The `:latest` (scratch) variant contains only the terrarium binary,
which makes it useful as a copy source in a multi-stage build:

```dockerfile
FROM ghcr.io/macropower/terrarium:latest AS terrarium

FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates envoy && \
    rm -rf /var/lib/apt/lists/*
COPY --from=terrarium /usr/local/bin/terrarium /usr/local/bin/terrarium
COPY config.yaml /home/dev/.config/terrarium/config.yaml
ENTRYPOINT ["terrarium", "init", "--"]
CMD ["/bin/bash"]
```

### Running

However you build your image, `terrarium init` is the main entry point.
It sets up the firewall, DNS proxy, and Envoy, then drops privileges and
execs your command:

```sh
docker run --cap-add=NET_ADMIN my-terrarium-image
```

`--cap-add=NET_ADMIN` is required for nftables. The default config path is
`~/.config/terrarium/config.yaml` (following XDG conventions); override it with
`--config`. Use `--ready-file` to create a file once all infrastructure is up,
useful for orchestration. See `terrarium init --help` for the full flag
reference.

### Use as a Claude Code proxy

`terrarium proxy` runs the same egress policy as a plain HTTP forward proxy on
the host instead of a transparent gateway inside a container. It needs no root,
no nftables, and no network namespaces -- it binds a loopback socket and
supervises an Envoy subprocess. Point `sandbox.network.httpProxyPort` at it
to replace the [Claude Code sandbox proxy](https://code.claude.com/docs/en/sandboxing)
for HTTP traffic. Your existing network policies then filter every sandboxed
HTTP request.

The proxy runs an Envoy build that terrarium pins by version and by
SHA-256, so you do not install Envoy yourself. When the binary is
missing, the proxy installs the build into
`$XDG_DATA_HOME/terrarium/envoy`, which defaults to
`~/.local/share/terrarium/envoy`. The binary is missing at the first
start of the proxy and at the first start after a terrarium upgrade that
changes the pinned version. To install the build ahead of time, for
example on a machine that starts the proxy offline, run the following
command:

```sh
terrarium envoy install
```

The command prints the path of the installed binary. The proxy checks
the hash of that binary at every start. When the binary does not have
the pinned hash, the proxy exits with an error, and it does not download
a replacement. A binary that changed after the install therefore stops
the next start of the proxy, and the changed Envoy does not run. Inspect
the file that the error names, remove it, and run
`terrarium envoy install`.

The [`envoy` workflow](.github/workflows/envoy.yaml) checks the origin
of each pinned build on every pull request that changes the pinned
version. For every build, the workflow confirms that the download and
the binary have the pinned hashes. It then runs the binary and confirms
that the binary reports the commit of the Envoy release tag.

The workflow also confirms that each pinned binary accepts Envoy
configurations of the proxy. Together, those configurations name every
Envoy extension type and every format command that the proxy configures.
The workflow runs that check on every pull request that changes the
pinned version or the code of the `terrarium` command.

Terrarium pins one build for each platform in the following table. The
table names the source of each build and the check of its origin that
applies only to that source.

| Platform                              | Source                                                                     | Check of the source                                                                                                      |
| ------------------------------------- | -------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| Linux with glibc, `amd64` and `arm64` | [Envoy GitHub releases](https://github.com/envoyproxy/envoy/releases)      | The `checksums.txt.asc` file of the release lists the pinned hash and carries a signature of the Envoy maintainers' key. |
| macOS on Apple Silicon                | [Tetrate's archive of Envoy](https://github.com/tetratelabs/archive-envoy) | The index of the archive lists the pinned hash, and the binary has a build attestation from Tetrate's GitHub workflow.   |

The macOS build comes from Tetrate because the Envoy project does not
publish macOS binaries.

On Linux, the proxy executes the open file that it checked. The process
name of that Envoy is a number, and its command line starts with the
path of the binary.

To run another Envoy binary, name it with the `--envoy-path` flag or
with the `envoy.path` key of the policy file. The flag overrides the
key. The value is a path, or a command name that the proxy looks up on
`PATH`. For example, `--envoy-path envoy` runs the Envoy that Homebrew
or Nix installed. The proxy does not check the hash of that binary, and
it logs a warning at every start.

You must name your own binary on the following hosts, because the
managed build does not run on them:

- **An Intel Mac.** Terrarium does not pin a build for it, so the proxy
  exits with an error that names the flag and the key.
- **Musl Linux, such as Alpine Linux.** The Linux builds link against
  glibc, so the proxy exits with the same error.
- **A Linux host without the standard glibc loader, such as NixOS
  without nix-ld.** The proxy installs the managed build, but the build
  does not start. NixOS 24.05 and later puts a stub at the path of the
  loader by default. The stub prints that NixOS cannot run the binary,
  and Envoy exits with status 127. On a host that holds no file at the
  path of the loader, the error names that path. In both cases, the
  error names the flag and the key.
- **A Linux host that does not mount `/proc`.** The proxy executes the
  checked file through `/proc`, so Envoy does not start. The proxy exits
  with an error that names `/proc`, the flag, and the key.

Run the proxy, and write the CA files where the sandbox can read them. The example
writes them to a `proxy` directory beside the CA directory under
`$XDG_DATA_HOME/terrarium`, so one `denyRead` entry covers the key alone:

```sh
terrarium proxy \
  --config ./policy.yaml \
  --http-port 8080 \
  --ca-out ~/.local/share/terrarium/proxy/ca.pem \
  --ca-bundle-out ~/.local/share/terrarium/proxy/bundle.pem
```

The two output files serve different clients:

| Flag              | Contents                                                      | Use with                                                                     |
| ----------------- | ------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| `--ca-out`        | The MITM CA alone, written only when the policy has L7 rules  | `NODE_EXTRA_CA_CERTS`, the macOS keychain                                    |
| `--ca-bundle-out` | The system CA bundle, followed by the MITM CA when one exists | `SSL_CERT_FILE`, `NIX_SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE` |

A client that reads a single trust file needs the system roots as well as
the MITM CA. The proxy tunnels hosts without L7 rules, so the client
verifies the real server certificate for those hosts.

Then in `~/.claude/settings.json`, with `/Users/me` replaced by your home
directory:

```json
{
  "sandbox": {
    "enabled": true,
    "network": {
      "httpProxyPort": 8080,
      "strictAllowlist": true
    },
    "filesystem": {
      "allowRead": ["~/.local/share/terrarium/proxy"],
      "denyRead": ["~/.local/share/terrarium/ca"],
      "denyWrite": ["~/.local/share/terrarium/envoy"]
    }
  },
  "env": {
    "NODE_EXTRA_CA_CERTS": "/Users/me/.local/share/terrarium/proxy/ca.pem",
    "SSL_CERT_FILE": "/Users/me/.local/share/terrarium/proxy/bundle.pem",
    "NIX_SSL_CERT_FILE": "/Users/me/.local/share/terrarium/proxy/bundle.pem",
    "REQUESTS_CA_BUNDLE": "/Users/me/.local/share/terrarium/proxy/bundle.pem",
    "CURL_CA_BUNDLE": "/Users/me/.local/share/terrarium/proxy/bundle.pem",
    "NODE_USE_ENV_PROXY": "1"
  }
}
```

Write absolute paths in `env`, because OpenSSL and Node read each value
as a literal path and do not expand `~`. The `env` block applies to every
process that Claude Code starts. The bundle keeps the system roots, so
commands outside the sandbox still verify servers. Set both
`SSL_CERT_FILE` and `NIX_SSL_CERT_FILE`, because tools built by Nix
differ on which one wins. Nix's `curl` prefers `SSL_CERT_FILE`, and
Nix's `git` prefers `NIX_SSL_CERT_FILE`.

The sandbox sets `HTTP_PROXY` and `HTTPS_PROXY`, but Node's built-in
`fetch` reads them only when `NODE_USE_ENV_PROXY` is `1`. Without
`NODE_USE_ENV_PROXY`, `fetch` connects directly, the sandbox blocks the
connection, and the request fails with `ENOTFOUND`. Node reads
`NODE_USE_ENV_PROXY` in versions 22.21.0 and later of the 22 release
line, and in versions 24.0.0 and later.

Setting `httpProxyPort` routes every sandboxed HTTP request through
terrarium and skips Claude's built-in HTTP proxy and hostname allowlist.
Terrarium's policy is then the only source of truth for that traffic, so
unknown hosts get a 403 from terrarium, never a confirmation prompt.

A host name with a trailing dot matches the rule for the name without the
dot, so a request for `example.com.` matches the rule for `example.com`.
On plain HTTP requests and on the requests that the proxy decrypts, the
server receives the `Host` header without the dot.

Terrarium serves HTTP only, so Claude Code keeps running its built-in
SOCKS proxy, and sandboxed commands can connect to either proxy. The
SOCKS proxy filters by `allowedDomains` and `WebFetch(domain:...)` allow
rules, so a host listed there skips terrarium's L7 rules. Exclude each
host that has L7 rules from both lists. Set `strictAllowlist` so that the
SOCKS proxy refuses unlisted hosts instead of prompting for them.

The proxy terminates TLS for domains with L7 rules (path, method, or
header constraints) and presents a leaf signed by its CA. The sandbox
must therefore trust that CA. The proxy tunnels other domains through `CONNECT` without
decryption, exactly like SNI-only rules in container mode.

The proxy keeps its CA in `--ca-dir`, which defaults to
`$XDG_DATA_HOME/terrarium/ca` or `~/.local/share/terrarium/ca`. It reuses
that CA on every start, so clients that trust it keep working after a
restart. The proxy replaces the CA when the stored files do not form a
valid pair, or when the CA expires within a year. To rotate the CA,
delete the directory and restart the proxy.

Only your user can read the CA key, but sandboxed commands run as your
user. The `filesystem` entries of the example set which files of the
proxy those commands can read or write. The following table gives the
effect of each entry.

| Entry       | Effect on sandboxed commands                                                           |
| ----------- | -------------------------------------------------------------------------------------- |
| `allowRead` | They can read the CA files that the proxy writes.                                      |
| `denyRead`  | They cannot read the CA key, so they cannot sign certificates that your clients trust. |
| `denyWrite` | They cannot write to the directory that holds the managed Envoy.                       |

The hash check stops a proxy whose binary changed before the check. A
command that can write to the directory of the managed Envoy can also
change the binary after the check and before Envoy starts. The
`denyWrite` entry prevents that change. It applies even when the working
directory or an `allowWrite` entry contains the directory.

Adjust the `allowRead` entry and the `denyRead` entry when you set
`--ca-dir` or `XDG_DATA_HOME`. Adjust the `denyWrite` entry when you set
`XDG_DATA_HOME`.

Go-based tools on macOS verify certificates through the system keychain
and ignore the variables above. To make them trust the CA, add it to your
login keychain and set `sandbox.network.enableWeakerNetworkIsolation:
true`, which lets sandboxed tools reach the trust service:

```sh
security add-trusted-cert -r trustRoot \
  -k ~/Library/Keychains/login.keychain-db ~/.local/share/terrarium/proxy/ca.pem
```

On macOS, the proxy checks the keychain trust settings at startup and
logs a warning when the keychain does not trust the CA. The warning
also appears after you rotate the CA, because the keychain still holds
the old one.

Otherwise, list those tools in `excludedCommands`. A Go tool needs the CA
only for the domains that have L7 rules.

L7 rules also require a system CA bundle in the environment where
`terrarium` itself runs. The proxy re-encrypts inspected traffic upstream
and verifies the real server's certificate against that bundle.
Terrarium looks for `SSL_CERT_FILE`, `NIX_SSL_CERT_FILE`, and the usual
system paths (including `/etc/ssl/cert.pem` on macOS), and fails closed
with an error when it finds none. It skips the `--ca-out` and
`--ca-bundle-out` files, so a shell that exports the client variables
above does not make terrarium trust its own CA. Point terrarium at a real
system bundle. Any other copy of the MITM CA breaks every upstream
handshake.

The following flags, which the proxy shares with container mode, name
the files that the proxy writes while it runs:

| Flag             | Effect in proxy mode                                                                                                 |
| ---------------- | -------------------------------------------------------------------------------------------------------------------- |
| `--ready-file`   | The proxy creates this file after its own Envoy answers on the listen address and removes it at its shutdown.        |
| `--envoy-log`    | Envoy writes its process log to this file. The `logging.envoy.path` policy setting overrides the flag.               |
| `--envoy-config` | The proxy writes the Envoy bootstrap to `envoy-proxy-<bind-address>-<http-port>.yaml` in the directory of this path. |

The default paths of the bootstrap, of the Envoy log, and of the access
log socket hold the listen address of the proxy. A proxy on
`127.0.0.1:8080` writes `envoy-proxy-127.0.0.1-8080.yaml` and
`envoy-proxy-127.0.0.1-8080.log` in `$XDG_RUNTIME_DIR/terrarium`. With
`stats.enabled: true`, it also creates the socket
`accesslog-127.0.0.1-8080.sock` in that directory. When
`XDG_RUNTIME_DIR` is not set, as on macOS, the proxy uses
`$XDG_STATE_HOME/terrarium`, and `~/.local/state/terrarium` when
`XDG_STATE_HOME` is not set either.

Proxies on different addresses therefore do not share these files, and
no proxy shares them with container mode. Proxies that name the same
file in `--envoy-log` or in `logging.envoy.path` write to that one file.
Proxies that name the same `stats.socket` path replace the socket of
each other, see [Stats event store](#stats-event-store).

A script that starts the proxy can wait for the ready file before it
sends requests. The proxy removes a ready file from an earlier run at
startup, and it removes its own ready file at its shutdown. When
`--ready-file` names a directory, the proxy exits with an error and
leaves the directory in place.

The ready file can stay after a proxy that dies without the shutdown,
and it then exists while no proxy listens. On Linux, the file always
stays after such a death. On macOS, the file stays when the guard
process of the proxy has died or stopped. It also stays when the removal
of the file by the guard process returns an error. It stays as well when
the guard process has not removed the file one second after the death of
the proxy. A slow removal of the access log socket can cause that,
because the guard process removes the socket first.

At most one proxy serves an address. A proxy that does not serve its
address exits with an error that names the address, and it does not
create the ready file. The following table lists the cases.

| Case                                                                                         | Result                                  |
| -------------------------------------------------------------------------------------------- | --------------------------------------- |
| Another process already listens on the address, for example a second proxy on the same port. | The proxy exits before it starts Envoy. |
| Two proxies start on the address at the same moment.                                         | At most one proxy keeps running.        |
| Two proxies start on the address at the same moment and share an `--envoy-config` directory. | Both proxies can exit.                  |

Give each proxy that can start on the same address at the same moment as
another proxy its own `--envoy-config` directory. Two proxies on one
address that share the directory, such as the default one, write one
bootstrap file. The Envoy of one proxy can then load the bootstrap of
the other proxy. That Envoy runs the policy of the other proxy, so the
proxy that started it does not report that it is ready. When that Envoy
takes the address, both proxies exit.

To learn which process serves its address, the proxy sends a request for
the host `probe.terrarium.invalid` to that address at startup. Envoy
answers the request itself and does not record it as an event.

When Envoy does not answer the request, the proxy exits with an error
and does not create the ready file. The following table lists the cases.

| Case                                                                                                 | Result                                                                            |
| ---------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| Envoy exits before it answers, for example because it rejects its bootstrap or its command line.     | The proxy exits at that moment with an error that gives the exit status of Envoy. |
| Envoy keeps running and does not answer within `envoy.startupTimeout`, which defaults to 10 seconds. | The proxy stops Envoy and exits with an error.                                    |

With `stats.enabled: true`, the proxy records Envoy events from the
moment it creates the ready file. Envoy can answer a request earlier,
and the proxy might not record that request.

The proxy opens the stats database and binds the access log socket only
after its Envoy answers on the listen address. When the proxy cannot
open the database or bind the socket, it logs a warning that names the
path. When its Envoy runs with access loggers, the proxy then stops
Envoy. It starts Envoy again without access loggers, so Envoy does not
connect to the socket.

The proxy creates the ready file after the second Envoy answers on the
listen address. The address is free between the exit of the first
Envoy and the start of the second one. When another process takes the
address then, the proxy exits with an error.

A proxy whose `stats.socket` is too long for a Unix socket starts Envoy
without access loggers, so it keeps that Envoy.

After SIGINT, SIGTERM, or SIGHUP, a proxy with `stats.enabled: true` keeps Envoy
running until Envoy has sent the events of the requests that it completed
before the signal. Envoy sends its events one time in each
`stats.flushIntervalMs`. The proxy therefore waits for that interval plus
250 milliseconds before it stops Envoy, which is 1.25 seconds with the
default interval. Envoy still answers requests during the wait, and the
proxy might not record those requests. Envoy runs outside the process
group of the proxy, so a Ctrl-C at the terminal reaches only the proxy.
The proxy then waits as it does for a SIGINT from `kill`.

The wait for the last events is at most `envoy.drainTimeout`, which
defaults to 5 seconds. With a longer flush interval, the proxy might not
record the requests of the last interval before the signal.

A hangup of the terminal sends SIGHUP to the proxy and not to Envoy, and
the proxy then stops Envoy as it does after SIGTERM. Proxies that start
with SIGHUP ignored, such as under `nohup`, keep ignoring it.

Envoy does not outlive a proxy that a signal kills without the shutdown,
such as a SIGKILL or a SIGQUIT (`Ctrl-\`). The listen address is
therefore free for the next proxy. A proxy that dies without the
shutdown does not remove its ready file, and it does not remove its
access log socket. The following table lists what happens on each system
after the proxy dies.

| System | Envoy                                                    | The ready file and the access log socket                                                                                                                              |
| ------ | -------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Linux  | The kernel kills Envoy.                                  | Both files stay.                                                                                                                                                      |
| macOS  | The guard process, `terrarium envoy-guard`, kills Envoy. | The guard process removes both files before it kills Envoy. It leaves a file whose removal returns an error, and each file that it has not removed within one second. |

On Linux, the next proxy that names the same ready file removes the file
at startup. The next proxy that uses the same socket path replaces the
socket.

On macOS, the proxy starts the guard process before it starts Envoy. The
guard process ignores the signals that end or stop a Go program by
default, such as SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGSEGV, and SIGTSTP.
It therefore keeps running when you send one of those signals by process
name, such as with `pkill -QUIT terrarium`. A SIGKILL or a SIGSTOP of
the guard process leaves Envoy without a guard, and so does a SIGEMT.
When the proxy then dies, Envoy keeps running, and both files stay.

The guard process removes the access log socket and then the ready file.
It waits at most one second for both removals together before it kills
Envoy. The removal can take longer on a file system that does not
answer, such as a network mount whose server is down. The guard process
then kills Envoy and leaves each file that it has not removed. It also
leaves each file whose removal returns an error, for example on a file
system that became read-only.

As on Linux, the next proxy that names the same ready file removes a
ready file that stays. The next proxy that uses the same socket path
replaces a socket that stays.

The Envoy events of a request depend on the
[security mode](#security-modes) of the policy and on the kind of the
request. The following table lists the events of each kind.

| Security mode | Request                                                                                                                       | Events                                                                                                                |
| ------------- | ----------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| Filtered      | A plain HTTP request                                                                                                          | One HTTP event.                                                                                                       |
| Filtered      | A `CONNECT` request that the proxy denies                                                                                     | One HTTP `deny` event that has the method `CONNECT`.                                                                  |
| Filtered      | A `CONNECT` request for port 80                                                                                               | One HTTP event for each request inside the tunnel, and no event for the `CONNECT` request.                            |
| Filtered      | A `CONNECT` request for another port, to a host without L7 rules                                                              | One TCP event, which the proxy records when the tunnel closes.                                                        |
| Filtered      | A `CONNECT` request for another port, to a host with L7 rules                                                                 | One TCP event, which the proxy records when the tunnel closes, and one HTTP event for each request inside the tunnel. |
| Filtered      | A tunnel to a host with L7 rules whose TLS handshake fails, for example because the client does not trust the CA of the proxy | One TCP `error` event.                                                                                                |
| Filtered      | A tunnel that the client closes before it starts the TLS handshake                                                            | No event.                                                                                                             |
| Filtered      | A tunnel whose TLS server name the policy does not allow on the port                                                          | One TCP `deny` event that names the server name.                                                                      |
| Filtered      | A tunnel without a TLS server name                                                                                            | One TCP `deny` event without a domain.                                                                                |
| Unrestricted  | A plain HTTP request                                                                                                          | One HTTP event.                                                                                                       |
| Unrestricted  | A `CONNECT` request                                                                                                           | One HTTP event that has the method `CONNECT`, which the proxy records when the tunnel closes.                         |
| Blocked       | A plain HTTP request or a `CONNECT` request                                                                                   | One HTTP `deny` event.                                                                                                |

A proxy that cannot bind its address still removes the file that
`--ready-file` names. It cannot tell a stale file from the file of a
running proxy. Give each proxy its own ready file. When two proxies
share one ready file, a refused start of the second proxy removes the
file, and the first proxy keeps running without it.

The Envoy log does not appear on the terminal. The proxy logs the path
of the Envoy log file before it starts Envoy, so you can find the
log when Envoy exits early. To send the Envoy log to the proxy's stderr,
pass `--envoy-log ""`.

The `HEADER_MISMATCH` lines of a `headerMatches` entry with
`mismatch: LOG` are not part of the Envoy log. Envoy writes them to the
proxy's stderr.
[L7 HTTP rule constraints](docs/cnp-compatibility.md#l7-http-rule-constraints)
gives the format of a line.

Proxy mode filters TCP egress only. UDP egress (DNS, QUIC) is not
proxied and stays blocked by the sandbox. A forward proxy cannot
enforce some kinds of allow rules, so the proxy skips them and logs a
warning. Without them, the policy allows less. The proxy skips these
kinds:

- `toCIDR` and `toCIDRSet` rules, with their HTTP rules and their
  `serverNames`.
- `icmps` rules.
- Open port ranges.
- `tcpForwards` entries.

The proxy rejects a policy with `egressDeny` rules. It cannot enforce
them, and a policy without them is wider.
See `terrarium proxy --help` for the full flag reference.

## Examples

Allow GET requests to repos in your GitHub organization, injecting an API key header:

```yaml
egress:
  - toFQDNs:
      - matchName: "github.com"
      - matchPattern: "*.github.com"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        rules:
          http:
            - method: "GET"
              path: "/my-org/.*"
              headerMatches:
                - name: "Authorization"
                  mismatch: ADD
                  value: "Bearer ghp_xxxxxxxxxxxx"
```

Allow DNS resolution for internal domains, plus HTTPS access:

```yaml
egress:
  - toFQDNs:
      - matchName: "internal.example.com"
      - matchPattern: "*.internal.example.com"
    toPorts:
      - ports:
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
```

Allow TLS connections to specific SNIs within a CIDR range:

```yaml
egress:
  - toCIDR:
      - "10.0.0.0/8"
    toPorts:
      - ports:
          - port: "443"
            protocol: TCP
        serverNames:
          - "db.internal.example.com"
          - "*.internal.example.com"
```

Allow access to the internet, deny access to your internal network:

```yaml
egress:
  - toCIDRSet:
      - cidr: "0.0.0.0/0"
        except:
          - "10.0.0.0/8"
          - "172.16.0.0/12"
          - "192.168.0.0/16"
```

Block specific ports to private subnets:

```yaml
egressDeny:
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
```

Forward non-TLS TCP services (like SSH) through Envoy to a named host:

```yaml
tcpForwards:
  - port: 22
    host: "github.com"
```

## Design

### Process model

All processes share the same network namespace. Communication happens through
kernel data structures (nftables sets via netlink) and loopback sockets.

```mermaid
graph TD
    init["terrarium init\n(PID 1, root)"]
    dns["DNS proxy\n(root, 127.0.0.1:53 + [::1]:53)"]
    envoy["Envoy\n(UID 1001, CAP_NET_ADMIN)"]
    user["User command\n(UID 1000, all caps dropped)"]
    nft[("nftables\nFQDN IP sets")]
    upstream(("Upstream"))

    init --> dns
    init --> envoy
    init --> user

    dns -- "updates via netlink\non resolution" --> nft
    user -- "TCP: NAT REDIRECT\nUDP: TPROXY" --> nft
    nft -- "FQDN traffic" --> envoy
    nft -- "CIDR TCP traffic" --> envoy
    nft -- "CIDR UDP traffic" --> envoy
    envoy --> upstream
```

### Single-container architecture

Terrarium runs all components (firewall, DNS proxy, Envoy, user process) inside a
single container sharing one network namespace. This isn't a packaging convenience;
it's how the security model works.

nftables rules dispatch traffic based on process UID: the terrarium user (1000) gets
full rule enforcement, Envoy (1001) gets unrestricted egress (domain allowlisting is
enforced in Envoy's own config), and root (0) gets DNS access. Splitting into
separate containers gives each its own network namespace, which breaks UID-based
filtering entirely. You could share network namespaces across containers
(a la Kubernetes Pods), but that adds orchestration complexity to arrive back at the
same topology.

The components also depend on each other at runtime. The DNS proxy resolves allowed
FQDNs and updates nftables IP sets via netlink. nftables redirects user traffic to
Envoy's loopback listeners. The init process (PID 1) manages the lifecycle of all
processes, forwards signals, and reaps zombies. Privilege drop happens atomically
before exec'ing the user command.

There's also no real upside to splitting. Every component is 1:1 with the user
workload, so independent scaling doesn't apply. The Envoy config and nftables rules
are generated together from the same policy and can't drift independently, so
independent upgrades don't work either. And fault isolation is actively undesirable
here: if the DNS proxy or firewall crashes, the user process should stop. A security
boundary with a hole is worse than no service at all.

### User process isolation

The user command (UID 1000) shares a network namespace with the firewall, DNS
proxy, and Envoy. Several kernel mechanisms prevent it from tampering with those
components.

#### Capabilities

`terrarium exec` launches the user command with `--inh-caps=-all` and
`--bounding-set=-all`, which clears the entire Linux capability bounding set.
This is the foundational constraint; everything else is defense in depth.

Without capabilities, the user process cannot:

- Modify nftables rules or IP sets (`CAP_NET_ADMIN`).
- Bind to port 53 to replace the DNS proxy (`CAP_NET_BIND_SERVICE`).
- Send signals to Envoy (UID 1001) or init/DNS proxy (UID 0) (`CAP_KILL`).
- Change its own UID/GID or manipulate process credentials (`CAP_SETUID`,
  `CAP_SETGID`).
- Open a packet socket, an XDP socket, or an LLC socket (`CAP_NET_RAW`). The
  kernel does not pass the frames of those sockets through the inet hooks of
  the `terrarium` table, so no policy evaluates them.

Clearing the capabilities does not close every link-layer path. PPPoE sockets
do not need a capability, so the user process can open one and send PPPoE
session frames on the interface of the container. No policy evaluates those
frames. See [link-layer sockets](#link-layer-sockets).

#### no-new-privs

The user process runs with `--no-new-privs`. The kernel enforces this across
`execve`: setuid/setgid bits are ignored and no capability can be raised, even
if a suid-root binary exists in the container image.

Envoy does not run with `--no-new-privs` because it needs `CAP_NET_ADMIN` as an
ambient capability. TPROXY requires `IP_TRANSPARENT` on the UDP listener socket,
and only `CAP_NET_ADMIN` can grant that. This is scoped: Envoy still runs as a
dedicated non-root user (UID 1001) with no other elevated capabilities.

#### File ownership

Root creates all configuration and certificate files before the privilege
drop. Root owns the Envoy config and the TLS certificates, and they have
mode 0644. The user process can read these files but cannot modify them.

The user process cannot read a private key, because each key file has
mode 0600. Root owns the CA key. The Envoy user (UID 1001) owns the key of
each leaf certificate, because Envoy reads those keys to terminate TLS.

#### Hot restart

Envoy runs with `--disable-hot-restart`, in container mode and in
[daemon mode](#daemon-mode). An Envoy with hot restart binds abstract Unix
domain sockets, and it exits when it reads a terminate request from one of
them. Abstract sockets have no file permissions, so every process in the
network namespace of that Envoy can send the request. The user process shares
that namespace.

Terrarium does not use hot restart. At a reload, the daemon stops Envoy and
then starts another Envoy process.

#### Network-level enforcement

All DNS traffic from policy-evaluated UIDs is intercepted by nftables NAT OUTPUT
REDIRECT rules and sent to the local DNS proxy on port 53. This happens
regardless of what `/etc/resolv.conf` says -- even if the user points it at an
external server, the redirect fires first. Port 53 egress is only allowed for
root (UID 0); the proxy forwards upstream queries as root.

#### Layered defense

No single mechanism is load-bearing. Capability clearing prevents privilege
escalation, no-new-privs blocks setuid exploitation, UID-based nftables rules
enforce network policy on IP traffic regardless of process behavior, and file
permissions prevent configuration tampering. Bypassing the policy for IP
traffic requires compromising multiple independent kernel subsystems
simultaneously. Link-layer frames are the exception. The nftables rules do not
see the frames of [link-layer sockets](#link-layer-sockets), so the user
process can send PPPoE session frames past the policy.

### Security modes

The firewall, DNS proxy, and Envoy all derive their behavior from the same parsed
policy. Three modes:

- Unrestricted (nil egress): all traffic allowed. The firewall routes locally
  originated TCP and UDP through Envoy, so access events flow into the SQLite
  event store.
- Blocked (`egress: [{}]`): all traffic denied, DNS returns REFUSED, no Envoy.
- Filtered (rules with FQDN/CIDR/L7 matchers): per-rule chain isolation with
  OR semantics, FQDN IP sets with per-element TTLs, Envoy MITM for L7 inspection.
  The firewall routes locally originated TCP (FQDN and CIDR) through Envoy. The
  CIDR catch-all listener of Envoy forwards the TCP of CIDR rules and of FQDN
  rules without ports via original_dst. The firewall routes UDP through Envoy
  via TPROXY.

Locally originated traffic is the traffic of the user process in container
mode. In [daemon mode](#daemon-mode), it is the traffic of each process of the
VM except Envoy and the root processes.

The containers of a VM in daemon mode send forwarded traffic. The firewall
redirects forwarded TCP to Envoy only on the ports that
[Forwarded TCP](#forwarded-tcp) names. On the ports that Envoy proxies for the
policy, it redirects only IPv4 TCP. The VM forwards the other TCP that the
firewall accepts to its destination without Envoy.

Under an unrestricted policy, the firewall accepts all of that TCP. Under a
filtered policy, that TCP includes the TCP of FQDN rules without ports. It also
includes the TCP of CIDR rules on their ports without HTTP rules and without
`serverNames`. The firewall does not redirect the TCP of those rules on any
port.

Allow, deny, and error events from the DNS proxy and Envoy land in an embedded
SQLite event store; query with `terrarium stats` (see below). Stats is opt-in;
set `stats.enabled: true` in YAML.

### Traffic routing

In non-blocked modes, the firewall sends locally originated TCP and UDP to Envoy
for access logging and policy enforcement. DNS goes to the DNS proxy, and the
TCP that an `egressDeny` rule denies keeps its destination. TCP and UDP use
different interception mechanisms because of how the kernel recovers original
destination addresses.

The NAT output chain and the mangle output chain redirect locally originated
traffic. In container mode, they redirect the traffic of the user process. In
[daemon mode](#daemon-mode), they redirect the traffic of each process of the
VM except Envoy and the root processes. The forwarded TCP of a container in
daemon mode does not pass the NAT output chain. The firewall redirects it to
Envoy only on the ports that [Forwarded TCP](#forwarded-tcp) names.

```mermaid
graph TD
    user["User process\n(UID 1000)"]
    tcp{"TCP"}
    udp{"UDP"}
    nat["nftables\nNAT OUTPUT\n(deny CIDR ACCEPT,\ndeny port ACCEPT,\nallow CIDR REDIRECT,\nFQDN REDIRECT)"]
    filter["nftables\nOUTPUT filter\n(per-rule allow/deny)"]
    drop["DROP"]
    mangle_out["nftables\nmangle OUTPUT\n(fwmark 0x1)"]
    policy["Policy routing\n(table 100, loopback)"]
    mangle_pre["nftables\nmangle PREROUTING\n(TPROXY)"]
    envoy_fqdn["Envoy per-port listeners\n(:15443 for 443\n:15080 for 80\n:15001 catch-all)"]
    envoy_cidr["Envoy CIDR catch-all\n(:15003, original_dst)"]
    envoy_cidr_http["Envoy CIDR HTTP\n(:15004, original_dst)"]
    envoy_cidr_tls["Envoy CIDR TLS\n(:15005, original_dst)"]
    envoy_fqdn_tls["Envoy FQDN TLS\n(:15006, original_dst)"]
    envoy_udp["Envoy UDP listener\n(:15002)"]
    dns["DNS proxy\n(:53)"]
    upstream(("Upstream"))

    user --> tcp
    user --> udp

    tcp --> nat
    udp -- "port 53" --> dns
    udp -- "other ports" --> filter
    nat -- "deny CIDR, deny port\n(ACCEPT, no redirect)" --> filter
    nat -- "CIDR TCP,\nFQDN TCP without ports" --> envoy_cidr --> upstream
    nat -- "port 80 with\nCIDR HTTP rules" --> envoy_cidr_http --> upstream
    nat -- "ports with\nCIDR serverNames" --> envoy_cidr_tls --> upstream
    nat -- "FQDN serverNames\nwithout ports" --> envoy_fqdn_tls --> upstream
    nat -- "FQDN TCP with ports,\nopen TCP ports" --> envoy_fqdn --> upstream
    nat -- "non-policy TCP" --> envoy_fqdn
    filter -- "denied" --> drop
    filter -- "UDP allowed" --> mangle_out

    mangle_out --> policy --> mangle_pre --> envoy_udp --> upstream
```

#### TCP (NAT REDIRECT)

nftables NAT output rules REDIRECT terrarium-UID TCP to Envoy, except the TCP
that an `egressDeny` rule denies. The NAT chain evaluates its rules in this
order:

1. Deny CIDR chains ACCEPT the TCP to each CIDR of an `egressDeny` rule. A
   rule with `icmps` denies only ICMP, so it gets no deny CIDR chain. TCP to
   `127.0.0.0/8` and `::1` skips these chains and goes on to the REDIRECT
   rules, even when a deny CIDR such as `0.0.0.0/0` covers the address.
2. Deny port rules ACCEPT the TCP to each port of an `egressDeny` rule that has
   ports and no destination. TCP to `127.0.0.0/8` and `::1` skips these rules
   and goes on to the REDIRECT rules.
3. Allow CIDR chains REDIRECT the TCP of each CIDR rule to the CIDR catch-all
   listener (port 15003). The chains skip the ports with HTTP rules and the
   `toPorts` entries with `serverNames`, whose TCP goes on to the per-port
   rules. TCP to an address of the host skips these chains and goes on to the
   next REDIRECT rules, even when a CIDR such as `0.0.0.0/0` or `127.0.0.0/8`
   covers the address. Those addresses include `127.0.0.0/8`, `::1`, and the
   addresses of the VM or of the container.
4. The FQDN chain REDIRECTs the TCP of each FQDN rule without ports to the
   same listener. Its rules match every port of the addresses that the DNS
   proxy resolved for the domains of the rule. The chain skips a rule whose
   `toPorts` entries all hold ports and that lists port `0` only with the
   protocol UDP, because such a rule does not open every TCP port. The listener
   does not check the server name, so the chain also skips a rule when each
   `toPorts` entry that opens every TCP port has `serverNames`. The rule for the
   FQDN TLS listener takes the TCP of such a rule. TCP to an address of the
   host skips this chain too, even when a DNS answer holds such an address.
5. When a CIDR rule applies HTTP rules on port 80, a rule REDIRECTs the TCP of
   port 80 to the CIDR HTTP listener (port 15004). TCP to an address of the
   host skips that rule and goes on to the rule of port 80. See
   [CIDR HTTP rules](#cidr-http-rules).
6. When a CIDR rule applies `serverNames` on a port, a rule REDIRECTs the TCP
   of that port to the CIDR TLS listener (port 15005). TCP to an address of
   the host skips that rule and goes on to the rule of the port. See
   [CIDR server names](#cidr-server-names).
7. Per-port FQDN rules REDIRECT to the listener of the port.
   Per-port rules also REDIRECT TCP to each open TCP port to the listener of
   the port. On such a port other than 80, TCP to an address of the host skips
   the rule of the port and goes on to the catch-all rule. See
   [Open TCP ports](#open-tcp-ports).
8. TCP forward rules REDIRECT to the listener of the port.
9. When an FQDN rule applies `serverNames` on every port, a rule REDIRECTs the
   remaining TCP to the addresses of its domains to the FQDN TLS listener (port
   15006). TCP to an address of the host skips that rule and goes on to the
   catch-all rule. See [FQDN server names](#fqdn-server-names).
10. A catch-all rule REDIRECTs the remaining TCP to port 15001.

The ACCEPT verdict ends the NAT chain before a REDIRECT rule matches. The
packet keeps its original destination, so the deny rules of the filter chain
match the packet and drop it. The REDIRECT verdict rewrites the destination to
an Envoy listener on loopback, and the filter chain accepts loopback traffic
before it evaluates the deny rules.

The deny CIDR chains and the deny port rules return TCP to a loopback address
to the NAT chain before they accept any TCP. Accepted TCP keeps its
destination, and the filter chain accepts loopback traffic before it evaluates
the deny rules. So an ACCEPT for loopback TCP opens a direct path to the Envoy
listeners and to every other local service.

The allow CIDR chains and the FQDN chain return TCP to an address of the host
to the NAT chain before they redirect any TCP. The CIDR catch-all listener
forwards each connection to its original destination, and the firewall does
not filter the connections of Envoy. So a REDIRECT of that TCP opens a path
through Envoy to every local service. On port 15003 of such an address, the
REDIRECT also makes Envoy connect to its own listener again for each
connection that it forwards. Rules such as `toEntities: [world]` and
`toCIDR: ["127.0.0.0/8"]` therefore do not allow TCP to a local service on a
port without HTTP rules or `serverNames`.

A CIDR rule with HTTP rules does not allow a request to an address of the host
either. See [CIDR HTTP rules](#cidr-http-rules). A CIDR rule with `serverNames`
does not allow a connection to such an address. See
[CIDR server names](#cidr-server-names).

Specialized listeners handle ports 443 (TLS passthrough, port 15443) and 80
(HTTP forward, port 15080). Per-rule port restrictions get dedicated listeners
at ProxyPortBase (15000) + port. Non-policy traffic hits a catch-all TCP proxy
on port 15001. Envoy uses the `original_dst` listener filter to recover the
real destination from conntrack (SO_ORIGINAL_DST). The policy selects what the
catch-all TCP proxy does with a connection:

| Policy       | Catch-all TCP proxy on port 15001                   |
| ------------ | --------------------------------------------------- |
| Filtered     | Rejects the connection via a blackhole cluster      |
| Unrestricted | Forwards the connection to its original destination |

Unrestricted policies allow every TCP connection, so their listeners of ports
443 and 80 forward each connection to its original destination. That
destination is the address that the client connected to. The listener of port
443 listens on port 15443, and the listener of port 80 listens on port 15080.
The firewall sends the TCP of both ports to those listeners for every
destination address, and that includes each address of the host.

Each of the two listeners works like the listener of an
[open TCP port](#open-tcp-ports) other than 80. It forwards each connection via
the `original_dst` cluster, whether or not the connection is TLS. So port 80 of
an unrestricted policy does not get the HTTP forward listener that an open TCP
port 80 of a filtered policy gets.

The two listeners forward the bytes of each connection and do not change them:

- Envoy does not read HTTP on either port. So an HTTP request on port 80
  reaches the server as the client sent it, as it does on every other port.
  Envoy does not change the path, the header fields, or the HTTP version of the
  request, and Envoy does not answer the request itself.
- Envoy records one TCP event for each connection. It does not record an HTTP
  event for a request on port 80. So the event store does not hold the host,
  the path, or the status of that request.
- Each listener reads the server name of a TLS connection for the access log.
  It does not resolve that name.
- Each listener waits at most one second for the first bytes that the client
  sends. So in a protocol where the server sends first, such as SMTP, Envoy
  connects to the server one second after the client connects to Envoy.

Under an unrestricted policy, the listeners on ports 15001, 15080, and 15443
forward a connection to its original destination. The original destination of
a connection to one of those ports of an address of the host is the listener
itself. The firewall does not redirect the connections of Envoy. So the
`output` chain rejects the TCP of Envoy to those ports of such an address with
a TCP reset. The reject rules have these effects:

- Envoy closes the connection that it tried to forward, after one connection
  attempt. Without the rules, Envoy connects to its own listener again for each
  connection that it forwards, until it reaches its limit of downstream
  connections.
- The user process cannot reach a service of its own on one of those ports of
  an address of the container other than `127.0.0.1` and `::1`. In container
  mode, Envoy holds those ports only on `127.0.0.1` and on `::1`, and the
  rules cover every address of the container.

Each `tcpForwards` entry gets a listener at ProxyPortBase (15000) + port that
forwards every connection to the host of the entry. The listener of an entry on
port 443 replaces the listener of port 443 on port 15443. The listener of an
entry on port 80 replaces the listener of port 80 on port 15080. The `output`
chain of an unrestricted policy does not reject the TCP of Envoy to the port of
a listener that an entry replaced.

The CIDR catch-all listener forwards the TCP of CIDR rules and of FQDN rules
without ports via the `original_dst` cluster. It also runs a TLS inspector for
SNI visibility in access logs. The TLS inspector waits at most one second for
the first bytes from the client. So in a protocol where the server sends first,
such as SMTP or MySQL, Envoy connects to the server one second after the client
connects to Envoy.

A CIDR rule allows this traffic to the addresses of its CIDRs when none of its
`toPorts` entries has HTTP rules. A `toPorts` entry with `serverNames` does not
count for the table. It allows only the TLS connections that
[CIDR server names](#cidr-server-names) describes:

| Ports of the CIDR rule                               | Allowed traffic                                      |
| ---------------------------------------------------- | ---------------------------------------------------- |
| No `toPorts` and no `icmps`                          | Every protocol, such as UDP and ICMP                 |
| A `toPorts` entry without `ports`                    | Every protocol, such as UDP and ICMP                 |
| Port `0` with the protocol TCP                       | TCP on every port                                    |
| Port `0` with the protocol UDP                       | UDP on every port                                    |
| Port `0` with the protocol ANY or without a protocol | TCP and UDP on every port                            |
| A port other than `0`                                | The protocol of the port, on that port or port range |

Rules whose `toPorts` entries match several rows allow the traffic of each of
those rows. CIDR rules whose `toPorts` entries all hold ports do not allow ICMP.
So ping to their CIDRs works only when another rule allows it, such as a rule
with `icmps`. A CIDR rule with `icmps` allows only its ICMP types to its CIDRs.

An FQDN rule without ports is an FQDN rule that matches a row of this table. It
allows the traffic of that row to the addresses of its domains. A `toPorts`
entry with `serverNames` does not count for the table. It allows only the TLS
connections that [FQDN server names](#fqdn-server-names) describes:

| Ports of the FQDN rule                               | Allowed traffic                      |
| ---------------------------------------------------- | ------------------------------------ |
| No `toPorts` and no `icmps`                          | Every protocol, such as UDP and ICMP |
| A `toPorts` entry without `ports`                    | Every protocol, such as UDP and ICMP |
| Port `0` with the protocol TCP                       | TCP on every port                    |
| Port `0` with the protocol UDP                       | UDP on every port                    |
| Port `0` with the protocol ANY or without a protocol | TCP and UDP on every port            |

Rules whose `toPorts` entries match several rows allow the traffic of each of
those rows. The entries of `toPorts` and the ports of an entry are
alternatives, as in Cilium. So a rule matches a row whatever the order of its
entries and of their ports. A rule that also lists a port other than `0` still
matches the row. For example, a rule that lists port `0` and port 8443 for TCP
allows TCP on every port.

FQDN rules whose `toPorts` entries all hold ports do not allow ICMP. So ping to
their domains works only when another rule allows it, such as a rule with
`icmps`. An FQDN rule with `icmps` allows only its ICMP types to its domains.

`egressDeny` rules with `toPorts` deny the traffic of this table. A rule with
CIDRs denies that traffic to the addresses of its CIDRs, and a rule without a
destination denies it to every destination:

| Ports of the `egressDeny` rule                       | Denied traffic                                       |
| ---------------------------------------------------- | ---------------------------------------------------- |
| A `toPorts` entry without `ports`                    | Every protocol, such as UDP and ICMP                 |
| Port `0` with the protocol TCP                       | TCP on every port                                    |
| Port `0` with the protocol UDP                       | UDP on every port                                    |
| Port `0` with the protocol ANY or without a protocol | TCP and UDP on every port                            |
| A port other than `0`                                | The protocol of the port, on that port or port range |

Rules whose `toPorts` entries match several rows deny the traffic of each of
those rows. An `egressDeny` rule with CIDRs and without `toPorts` and `icmps`
denies every protocol to its CIDRs. `egressDeny` rules whose `toPorts` entries
all hold ports do not deny ICMP. So ping to their destinations still works
when an `egress` rule allows it. An `egressDeny` rule with `icmps` denies only
its ICMP types.

A rule with `toPorts` and no L3 selector selects every destination. The filter
chain accepts the traffic of this table for such a rule:

| Ports of the rule without an L3 selector             | Accepted traffic                                    |
| ---------------------------------------------------- | --------------------------------------------------- |
| A `toPorts` entry without `ports`                    | Every protocol, such as UDP and ICMP                |
| Port `0` with the protocol TCP                       | TCP on every port                                   |
| Port `0` with the protocol UDP                       | UDP on every port                                   |
| Port `0` with the protocol ANY or without a protocol | TCP and UDP on every port                           |
| A port other than `0`                                | UDP on that port or port range, TCP on a port range |

Rules whose `toPorts` entries match several rows get the accepts of each of
those rows. Rules without an L3 selector whose `toPorts` entries all hold ports
do not allow ICMP. So ping works only when another rule allows it, such as a
rule with `icmps`.

The NAT chain sends locally originated TCP to Envoy before the filter chain
evaluates it. So the accepts for TCP apply to the
[forwarded TCP](#forwarded-tcp) of daemon mode. For locally originated TCP,
[Open TCP ports](#open-tcp-ports) lists the ports that such a rule opens.

#### Open TCP ports

A rule with `toPorts` and no L3 selector opens each TCP port that it lists as
`port`, without `endPort`. Port 80 is also open when such a rule lists it inside
a range from `port` to `endPort`, inclusive. The rule opens a port only when it
lists the port for TCP, for ANY, or without a protocol. Port 80 is open as well
when such a rule opens every TCP port. Such a rule opens every TCP port when it
has a `toPorts` entry without `ports`, or when it lists port `0` for TCP, for
ANY, or without a protocol.

Envoy does not apply a policy to the TCP of an open port. This table lists how
Envoy and the per-port rule of the NAT chain handle that TCP:

| Open TCP port    | Envoy listener                                            | Envoy forwards                                      | The per-port rule matches TCP to        |
| ---------------- | --------------------------------------------------------- | --------------------------------------------------- | --------------------------------------- |
| 80               | HTTP forward, on port 15080                               | Each HTTP request, to the server of its Host header | Every address                           |
| Every other port | The listener of the port, on ProxyPortBase (15000) + port | Each connection, to its original destination        | Each address that the host does not own |

On an open TCP port other than 80, the listener forwards each connection via
the `original_dst` cluster, whether or not the connection is TLS. It runs the
TLS inspector of the CIDR catch-all listener with the same wait of one second.
On port 443, it replaces the TLS passthrough listener on port 15443.

The addresses of the host include `127.0.0.0/8`, `::1`, and the addresses of
the VM or of the container. On an open TCP port other than 80, TCP to an
address of the host goes on to the catch-all rule, and Envoy rejects it. The
listener of such a port forwards to every destination, and the firewall does
not filter the connections of Envoy. So a REDIRECT of TCP to an address of the
host opens a path through Envoy to every local service on the port. Each
listener of Envoy is such a service.

On port 80, the server of the Host header can listen on an address of the host.
So an open port 80 allows HTTP to a local service. See
[Rules without an L3 selector](docs/cnp-compatibility.md#rules-without-an-l3-selector).

#### CIDR HTTP rules

A `toCIDR`, `toCIDRSet`, or `toEntities` rule with HTTP rules on port 80 allows
only the HTTP requests whose connection goes to an address of its CIDRs. The
CIDR HTTP listener of Envoy on port 15004 applies those HTTP rules. The NAT
chain REDIRECTs the TCP of port 80 to that listener when the destination is an
address that the host does not own.

The listener reads the destination address that the workload connected to, and
that address selects the HTTP rules of the connection. The HTTP rules of a CIDR
rule apply when a CIDR of the rule covers the address and no `except` entry of
that CIDR covers it. When several CIDR rules cover the address, a request passes
when it matches an HTTP rule of one of them. The listener forwards each request
that passes to that destination address via the `original_dst` cluster, and it
answers every other request with status 403. It does not read the Host header to
find the server. So a request never reaches a server outside the CIDRs of the
rule whose HTTP rules it matches.

This table lists how Envoy handles a request on port 80 of such a policy:

| Request                                                                                                           | Result                                                                        |
| ----------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| The Host header names a domain of a `toFQDNs` rule for port 80, or a name under a wildcard pattern of such a rule | Envoy applies that rule and forwards to the server that the Host header names |
| Another Host header, to an address that a CIDR rule with HTTP rules covers                                        | Envoy applies the HTTP rules of each such rule and forwards to that address   |
| Another Host header, to an address that a CIDR rule without HTTP rules on port 80 covers                          | Envoy forwards to that address                                                |
| Another Host header, to another address                                                                           | Envoy answers with status 403 or 404                                          |

A CIDR rule that allows port 80 without HTTP rules also selects its addresses
for the listener. Every request to such an address passes. The firewall does
not send that TCP to the listener. The allow CIDR chains of the NAT output
chain send locally originated TCP to such an address to the CIDR catch-all
listener before it reaches the rule of port 80. In VM mode, the NAT prerouting
chain accepts the forwarded TCP of a container to such an address before its
rules of port 80. The VM forwards that TCP without Envoy.

A wildcard pattern of a `toFQDNs` rule takes a name at any depth under it. When
the rule has no HTTP rules on port 80, a name deeper than the label depth of the
pattern gets status 403. When the rule has HTTP rules, those HTTP rules apply to
a name at any depth. The HTTP rules of a CIDR rule do not apply to such a name.

The addresses of the host include `127.0.0.0/8`, `::1`, and the addresses of
the VM or of the container. TCP of port 80 to such an address goes to the HTTP
forward listener on port 15080, which applies only the `toFQDNs` rules. The CIDR
HTTP listener forwards to the destination address of a connection, and the
firewall does not filter the connections of Envoy. So a REDIRECT of that TCP to
the CIDR HTTP listener opens a path through Envoy to every local service on
port 80, for each request that passes the HTTP rules. Rules such as
`toEntities: [world]` with HTTP rules therefore do not allow a request to a
local service.

Envoy does not apply the HTTP rules of a CIDR rule in these cases:

- A rule [opens port 80](#open-tcp-ports), such as a rule that opens every TCP
  port. Envoy then allows every HTTP request on port 80. A rule that lists
  port 80 only for UDP does not open the port.
- A `toFQDNs` rule with `matchPattern: "*"` or `matchPattern: "**"` allows
  every domain on port 80. Envoy then allows every HTTP request on port 80.
  Such a rule has no `toPorts`
  and no `icmps`, or it has a `toPorts` entry without `serverNames`. That entry
  has no `ports`, or it covers port 80 as `port`, inside a port range, or as
  port `0`, for TCP, for ANY, or without a protocol. A rule that covers port 80
  only for UDP does not allow a request.
- Another `toPorts` entry of the same rule has no HTTP rules and no
  `serverNames`. That entry has no `ports`, or it covers port 80 as `port`,
  inside a port range, or as port `0`, for TCP, for ANY, or without a protocol.
  It allows every connection to port 80 of the CIDRs, as in Cilium. The CIDR
  catch-all listener then forwards that TCP. An entry that covers port 80 only
  for UDP allows UDP to port 80 of the CIDRs. The HTTP rules then still apply
  to the TCP of port 80.

When no CIDR rule applies HTTP rules on port 80, the bootstrap does not hold the
CIDR HTTP listener, and the NAT chain does not hold the rule for it.

Terrarium accepts the HTTP rules of a CIDR rule on a port other than 80 only
when another rule allows every connection to that port. See
[L7 HTTP rule constraints](docs/cnp-compatibility.md#l7-http-rule-constraints).

#### CIDR server names

A `toCIDR`, `toCIDRSet`, or `toEntities` rule with `serverNames` allows only
the TLS connections that go to an address of its CIDRs and name one of its
server names. The CIDR TLS listener of Envoy on port 15005 applies those
`serverNames`, on each port on which a CIDR rule applies them. The NAT chain
REDIRECTs the TCP of such a port to that listener when the destination is an
address that the host does not own.

The listener reads the destination port and the destination address that the
workload connected to, and they select the `serverNames` of the connection. The
`serverNames` of a CIDR rule apply when a CIDR of the rule covers the address
and no `except` entry of that CIDR covers it. When several CIDR rules cover the
address, a connection passes when its server name matches an entry of one of
them. An entry with a wildcard matches the label depth of its pattern, as a
wildcard domain of a `toFQDNs` rule does.

The listener forwards each connection that passes to that destination address
via the `original_dst` cluster. It does not resolve the server name to find the
server. So a connection never reaches a server outside the CIDRs of the rule
whose `serverNames` it matches.

This table lists how Envoy handles a connection to such a port. The first row
that fits the connection gives the result:

| Connection                                                                       | Result                                                                              |
| -------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| To an address of a CIDR rule that allows the port without `serverNames`          | Envoy forwards to that address, whether or not the connection is TLS                |
| TLS with a server name of a CIDR rule with `serverNames` that covers the address | Envoy forwards to that address                                                      |
| TLS with a server name that a `toFQDNs` rule for the port allows                 | Envoy applies that rule and forwards to the server that the server name resolves to |
| Another connection                                                               | Envoy closes the connection                                                         |

A CIDR rule that allows the port without `serverNames` also selects its
addresses for the listener. Every connection to such an address passes. The
listener waits for the first bytes of the client. So a connection in a protocol
where the server sends first does not pass there.

The firewall does not send that TCP to the listener. The allow CIDR chains of
the NAT output chain send locally originated TCP to such an address to the CIDR
catch-all listener before it reaches the rule of the port. In VM mode, the NAT
prerouting chain accepts the forwarded TCP of a container to such an address
before its rules of the port. The VM forwards that TCP without Envoy.

The addresses of the host include `127.0.0.0/8`, `::1`, and the addresses of
the VM or of the container. TCP of the port to such an address goes to the
listener of the port on ProxyPortBase (15000) + port. That listener applies
only the `toFQDNs` rules.

The CIDR TLS listener forwards to the destination address of a connection, and
the firewall does not filter the connections of Envoy. So a REDIRECT of TCP to
an address of the host opens a path through Envoy to every local TLS service on
the port. Each connection that names a listed server name takes that path.
Rules such as `toEntities: [world]` with `serverNames` therefore do not allow a
connection to a local service.

Envoy does not apply the `serverNames` of a CIDR rule in these cases:

- The port is 80. Envoy reads plain HTTP there, so the `serverNames` of port 80
  do not allow a connection.
- A rule [opens the port](#open-tcp-ports) as a single TCP port. The listener
  of the port then forwards every connection.
- Another `toPorts` entry of the same rule has no `serverNames` and no HTTP
  rules. That entry has no `ports`, or it covers the port as `port`, inside a
  port range, or as port `0`, for TCP, for ANY, or without a protocol. It allows
  every connection to the port of the CIDRs, as in Cilium. The CIDR catch-all
  listener then forwards that TCP. An entry that covers the port only for UDP
  allows UDP to the port of the CIDRs. The `serverNames` then still apply to the
  TCP of the port.
- The NAT chain does not hold a per-port rule for the port. A `toPorts` entry
  with `serverNames` adds that rule only for each port that it lists as `port`
  without `endPort`. An entry with a port range, with port `0`, or without
  `ports` applies its `serverNames` only on the ports that another entry adds
  such a rule for, such as a port of a `toFQDNs` rule. It does not allow a
  connection to another port.

When no CIDR rule applies `serverNames`, the bootstrap does not hold the CIDR
TLS listener, and the NAT chain does not hold a rule for it.

#### FQDN server names

A `toPorts` entry of a `toFQDNs` rule with `serverNames` allows only the TLS
connections that name one of its server names. An entry that lists a port other
than `0` or `80` applies its `serverNames` on that port. The listener of the
port, on ProxyPortBase (15000) + port, forwards each connection that passes to
the server that the server name resolves to. A port of the entry without a
`protocol` stands for TCP, so the entry does not allow UDP to the port. See
[ServerNames constraints](docs/cnp-compatibility.md#servernames-constraints).

An entry with port `0` or without `ports` applies its `serverNames` on every
TCP port. On a port other than 80 that has a listener of its own, such as a
port that another rule names, that listener also allows the server names of the
entry. The FQDN TLS listener of Envoy on port 15006 applies them on each port
without a listener of its own. The NAT chain REDIRECTs the TCP of those ports to
that listener when both of these conditions hold:

- The destination is an address that the DNS proxy resolved for a domain of the
  rule.
- The destination is an address that the host does not own.

This table lists how Terrarium handles the traffic of such an entry to an
address of a domain of its rule, on a port without a listener of its own:

| Traffic                                                | Result                                            |
| ------------------------------------------------------ | ------------------------------------------------- |
| TLS with a listed server name                          | Envoy forwards to that address                    |
| TLS with another server name, or without a server name | Envoy closes the connection                       |
| TCP that is not TLS                                    | Envoy closes the connection                       |
| UDP, ICMP, or another protocol                         | The firewall drops it, unless another rule allows |
| Forwarded IPv6 TCP of a container in daemon mode       | The firewall drops it, unless another rule allows |

The `serverNames` of an entry do not allow a connection on port 80 when the
port has a listener of its own. That listener is the HTTP forward listener on
port 15080. A rule that names port 80 gives the port that listener, also when
the rule names the port only in an entry with `serverNames`. Envoy reads plain
HTTP there, so TLS with a listed server name does not pass on port 80. The
`serverNames` allow only TLS connections, so they do not allow a plain HTTP
request either. A request whose Host header names a listed server name passes
only when another rule allows that domain on port 80.

In [daemon mode](#daemon-mode), the `nat_prerouting` chain sends the forwarded
IPv4 TCP of a container to the listener the same way. See
[Forwarded TCP](#forwarded-tcp).

An entry with a wildcard matches the label depth of its pattern, as a wildcard
domain of a `toFQDNs` rule does. The listener forwards each connection that
passes to its destination address via the `original_dst` cluster. It does not
resolve the server name to find the server. The listener waits for the first
bytes of the client, so a connection in a protocol where the server sends first
does not pass.

One listener serves every FQDN rule that applies `serverNames` on every port.
The listener does not learn which rule resolved the destination address. So a
connection to an address of a domain of one such rule also passes when it names
a server name of another such rule.

Egress rules allow the traffic that any one of them allows, as in Cilium. So
Terrarium does not apply the `serverNames` of the entry to the TCP that one of
these rules allows on a port without a listener of its own:

- Another `toPorts` entry of the same rule that has no `serverNames` and opens
  every TCP port. Such an entry has no `ports`, or it lists port `0` for TCP,
  for ANY, or without a protocol. The CIDR catch-all listener forwards that
  TCP. An entry that lists port `0` only for UDP allows UDP on every port. The
  `serverNames` of the rule then still apply to its TCP.
- A CIDR rule that allows TCP on the port to the address, or an FQDN rule that
  allows TCP on every port to the address. The CIDR catch-all listener forwards
  that TCP. In daemon mode, the VM forwards the TCP of a container without
  Envoy.
- In daemon mode, a rule without an L3 selector that
  [opens every TCP port](#open-tcp-ports) or lists a TCP port range. The VM
  forwards the TCP of a container without Envoy.

The addresses of the host include `127.0.0.0/8`, `::1`, and the addresses of
the VM or of the container. The FQDN TLS listener forwards to the destination
address of a connection, and the firewall does not filter the connections of
Envoy. So a REDIRECT of TCP to an address of the host opens a path through
Envoy to every local TLS service. A DNS answer with such an address therefore
does not allow a connection to a local service. That TCP goes on to the
catch-all rule, and Envoy rejects it.

The bootstrap holds the FQDN TLS listener only when an FQDN rule applies
`serverNames` on every port. The NAT chain holds a rule for the listener only
then too.

#### Forwarded TCP

In [daemon mode](#daemon-mode), the VM forwards the TCP of its containers, so
that TCP does not pass the NAT output chain. Forwarded TCP to port 53 goes to
the DNS proxy. The `nat_prerouting` chain sends other forwarded TCP to Envoy
only over IPv4 and only on the ports that Envoy proxies. Under an unrestricted
policy, those ports are 80, 443, and the port of each `tcpForwards` entry.
Under a filtered policy, Envoy proxies these ports:

- The TCP ports of FQDN rules.
- The TCP ports of CIDR rules with `serverNames` or HTTP rules.
- Each [open TCP port](#open-tcp-ports).
- The port of each `tcpForwards` entry.

Egress rules allow the traffic that any one of them allows, as in Cilium. The
listener of a port applies only the rules that name the port. So before its
rules for those ports, the `nat_prerouting` chain accepts forwarded IPv4 TCP to
an address that the VM does not own when one of these rules allows that TCP:

- A CIDR rule, on each TCP port of the rule that has no HTTP rules. The ports of
  a `toPorts` entry with `serverNames` do not count.
- An FQDN rule without ports. The `toPorts` entries with `serverNames` do not
  count.

That TCP keeps its destination, so it goes neither to the listener of the port
nor to the CIDR catch-all listener. The `forward` chain accepts it, and the VM
forwards it without Envoy. The `egressDeny` rules override these rules. The
chain accepts the TCP that an `egressDeny` rule denies first, and the `forward`
chain drops that TCP.

On port 80, the chain sends the other forwarded IPv4 TCP to an address that the
VM does not own to the [CIDR HTTP listener](#cidr-http-rules) when the
bootstrap holds that listener. On each port on which a CIDR rule applies
`serverNames`, the chain sends that TCP to the
[CIDR TLS listener](#cidr-server-names).

An FQDN rule can apply `serverNames` on every port. On every other port, the
chain then sends forwarded IPv4 TCP to an address of a domain of that rule to
the [FQDN TLS listener](#fqdn-server-names). The chain does not send TCP to an
address of the VM to that listener. It also leaves to the `forward` chain the
TCP that one of the rules at the end of this section allows, such as a CIDR rule
that covers the address. When a rule without an L3 selector
[opens every TCP port](#open-tcp-ports), the chain does not send any TCP to the
FQDN TLS listener.

Forwarded TCP of each IP family to the port of a transparent listener of
Envoy, such as port 15080 of any address, also goes to Envoy. The
`mangle_prerouting` chain marks that TCP, and policy routing delivers it to the
listener. The [Daemon mode](#daemon-mode) section names the ports of listeners
that the chain leaves without the mark under a filtered policy, such as port 15003.

The `forward` chain evaluates the rest of the forwarded TCP. Apart from DNS
and the TCP that the `mangle_prerouting` chain marks for a transparent
listener, the rest is this TCP:

- The IPv4 TCP on every port that Envoy does not proxy, except the TCP that
  the `nat_prerouting` chain sends to the FQDN TLS listener.
- The IPv4 TCP that an `egressDeny` rule denies on the ports that Envoy
  proxies.
- The IPv4 TCP that a CIDR rule or an FQDN rule without ports allows on the
  ports that Envoy proxies.
- The IPv6 TCP on every port.

The VM forwards the TCP that the chain accepts to its destination. That TCP
does not pass Envoy, so Envoy does not apply a policy to it and does not
record an event for it.

Under an unrestricted policy, the chain accepts all of that TCP, and the event
store does not hold an event for it. Under a filtered policy, the chain drops
the TCP that an `egressDeny` rule denies. It then accepts only the TCP that one
of these rules allows:

- A CIDR rule, on each port of the rule that has no HTTP rules. The ports of a
  `toPorts` entry with `serverNames` do not count.
- An FQDN rule without ports. The `toPorts` entries with `serverNames` do not
  count.
- A rule without an L3 selector that lists a TCP port range.
- A rule without an L3 selector that [opens every TCP port](#open-tcp-ports).
  Such a rule has a `toPorts` entry without `ports`, or it lists port `0` for
  TCP, for ANY, or without a protocol. A rule that lists port `0` only for UDP
  does not allow TCP.

The chain drops every other TCP. Over IPv6, it therefore drops the TCP of a
container to the TCP ports of FQDN rules and to the open TCP ports, unless one
of those rules also allows that TCP.

For example, under the rule `toCIDR: ["10.9.9.9/32"]`, a container connects to
port 8080 of `10.9.9.9` without Envoy. It also connects to port 443 of
`10.9.9.9` without Envoy when an FQDN rule for port 443 gives that port a
listener. With `logging.firewall.enabled`, the firewall logs the first packet
of each flow that those rules allow.

#### UDP (TPROXY)

UDP cannot use NAT REDIRECT because SO_ORIGINAL_DST only works for TCP. Instead,
nftables mangle chains and Linux policy routing implement TPROXY:

1. A mangle output chain marks all terrarium-UID UDP packets (excluding port 53)
   with fwmark 0x1.
2. A policy routing rule directs marked packets to table 100, which has a local
   default route through loopback.
3. The packet re-enters via loopback and hits a mangle prerouting chain that
   applies TPROXY, delivering it to Envoy's UDP listener on port 15002.
4. Envoy binds a transparent socket (IP_TRANSPARENT) at 0.0.0.0:15002, recovering
   the original destination from the socket address itself.

Port 53 is excluded from TPROXY marking so DNS queries reach the DNS proxy
directly on loopback. Loose reverse-path filtering (rp_filter=2) is required on
loopback because TPROXY'd packets arrive with non-local source addresses. The
`firewall` package sets `net.ipv4.conf.lo.rp_filter` and
`net.ipv4.conf.all.rp_filter` to 2 during policy routing setup, because the
effective value of an interface is `max(conf.all, conf.<iface>)`.

In daemon mode, the daemon then sets `net.ipv4.conf.all.rp_filter` to 0. The
loopback interface keeps loose mode through its own value. The value of every
other interface then decides its mode, and the bridge ports of containers need
the value 0. The [host requirements](#host-requirements) give the reason.

### Stats event store

Every egress decision (DNS allow/deny/error, Envoy HTTP/TCP allow/deny,
firewall allow/deny/leak) can be recorded into an embedded SQLite database.
The `terrarium stats` CLI surfaces the data; the daemon never reads the DB
itself. The `terrarium mcp` command serves the same data to a coding agent,
see [MCP server](#mcp-server).

```yaml
stats:
  enabled: true # opt-in; default off
  path: $XDG_DATA_HOME/terrarium/stats.db # default
  socket: /run/terrarium/accesslog.sock # gRPC ALS UDS; default for init, daemon, and generate
  firewall:
    nflogGroup: 5000 # netlink group for kernel log emission
  retention:
    maxAge: 720h # 30 days
    maxRows: 1000000
    perSource:
      firewall: 200000 # cap so chatty firewall events do not evict DNS/Envoy
  bufferBytes: 16384 # envoy gRPC ALS buffer
  flushIntervalMs: 1000 # envoy gRPC ALS flush
```

Three transports feed the store: the in-process DNS proxy (one event per
terminal branch in `handleQuery`), Envoy via a gRPC AccessLog Service over
the UDS at `socket`, and an nflog reader bound to the kernel's `log group N`
emissions when `logging.firewall.enabled` is also true. None of these paths
can block the data plane. Terrarium's writer channel uses non-blocking sends
with a drop counter; Envoy buffers internally; the nflog reader translates
kernel log records to events and emits through the same drop-on-full channel.

The default `socket` depends on the command, because a user without root
cannot create `/run/terrarium`.

| Command                                                    | Default `socket`                                                       |
| ---------------------------------------------------------- | ---------------------------------------------------------------------- |
| `terrarium init`, `terrarium daemon`, `terrarium generate` | `/run/terrarium/accesslog.sock`                                        |
| `terrarium proxy`                                          | `$XDG_RUNTIME_DIR/terrarium/accesslog-<bind-address>-<http-port>.sock` |

When `XDG_RUNTIME_DIR` is not set, as on macOS, `terrarium proxy` creates
the socket in `$XDG_STATE_HOME/terrarium`. When `XDG_STATE_HOME` is not set
either, it uses `~/.local/state/terrarium`.

The default socket name of a proxy holds its listen address, so a proxy on
`127.0.0.1:8080` uses `accesslog-127.0.0.1-8080.sock`. Proxies on different
listen addresses therefore each record their own events. When you set
`socket` for a proxy, give each proxy its own path. The proxy that starts
last on a shared path replaces the socket. It might then record the events
of the other proxy under its own instance ID, and it removes the socket
when it exits.

A Unix socket path holds at most 103 bytes on macOS and 107 bytes on Linux.
For a longer `socket`, terrarium logs a warning that names the limit and
records no Envoy events. Set `socket` to a shorter path.

`terrarium init`, `terrarium daemon`, and `terrarium proxy` still start and
enforce the policy when they cannot open the database at `path` or bind
`socket`. They log a warning that names the path. Without the database, they
do not record events. Without the socket, they do not record Envoy events. In
both cases, their Envoy runs without access loggers, so Envoy does not connect
to the socket. `terrarium proxy` starts Envoy a second time for that purpose,
see [Use as a Claude Code proxy](#use-as-a-claude-code-proxy).

Without the database, `terrarium init` and `terrarium daemon` also do not
start the nflog reader. Their firewall rules then write the firewall log to
the kernel log, as they do with `enabled: false`. With
`logging.firewall.enabled: true`, they log a second warning, which says that
they do not record the firewall log.

A reload of the daemon does not open the database or bind the socket. To
record the events again, remove the cause of the warning and restart the
daemon or the proxy.

Each reload also keeps the database, the socket, and the nflog reader of the
start when the new config changes `enabled`, `path`, or `socket`. The daemon
logs a warning that names the changed field, and a restart of the daemon
applies the change. The Envoy of the reload sends its events to the socket of
the start, even when the new config sets `enabled: false`. It takes
`bufferBytes` and `flushIntervalMs` from the new config. The firewall rules of
the reload send the firewall log to the nflog group only when the nflog reader
runs. Without the reader, they write the firewall log to the kernel log.

The table gives the events that the daemon records after each such reload,
until it restarts. The firewall column applies when `logging.firewall.enabled`
is true in the config of the start and in the new config.

| Change of the reload                    | DNS and Envoy events                   | Firewall log                               |
| --------------------------------------- | -------------------------------------- | ------------------------------------------ |
| `path` or `socket` with `enabled: true` | Recorded in the database of the start  | Recorded in the database of the start      |
| `enabled` from `true` to `false`        | Recorded in the database of the start  | Recorded in the database of the start      |
| `enabled` from `false` to `true`        | Not recorded, because no database runs | Written to the kernel log and not recorded |

The daemon starts the nflog reader only when the config of its start sets both
`enabled: true` and `logging.firewall.enabled: true`, and the database opens.
Reloads do not start the reader. So a reload can set
`logging.firewall.enabled: true` for a daemon without the reader. The firewall
rules then write the firewall log to the kernel log, and the daemon does not
record firewall events. The daemon logs a warning when the new config also
sets `enabled: true`. To record the firewall events, restart the daemon.

Envoy sends its events one time in each `flushIntervalMs`, and it does not
send the events that it still holds when it stops. Terrarium therefore keeps
an Envoy that records events running for `flushIntervalMs` plus 250
milliseconds before it stops that Envoy. The wait is 1.25 seconds with the
default interval. The store then holds an event for each request that Envoy
completed before the wait began. The table gives the moment at which the
wait begins for each stop of Envoy.

| Stop of Envoy              | Start of the wait                                 |
| -------------------------- | ------------------------------------------------- |
| `terrarium init` exits     | The user command exits.                           |
| `terrarium daemon` stops   | The daemon begins its shutdown.                   |
| `terrarium daemon` reloads | The daemon has read and validated the new config. |
| `terrarium proxy` stops    | The proxy receives SIGINT, SIGTERM, or SIGHUP.    |

Envoy still answers requests during the wait, and the store might not hold
the events of those requests. An init exit, a daemon stop, and a daemon
reload each take longer by the time of the wait.

A reload waits before it changes the installed CA certificate, the rules,
the DNS proxy, or Envoy. During the wait, the daemon therefore runs the
previous config unchanged. After the wait, the reload installs the CA
certificate and replaces the rules and the DNS proxy. It then stops the old
Envoy. The store might not hold the events of the requests that the old
Envoy completes between the end of the wait and its stop.

The wait is at most `envoy.drainTimeout`, which defaults to 5 seconds. With
a longer flush interval, the store might not hold the events of the last
interval before the wait. When terrarium starts with `stats.enabled: false`,
Envoy does not send events, and terrarium does not wait.

The store also records the policy that decides the events. `terrarium init`,
`terrarium daemon`, and `terrarium proxy` each record one policy snapshot
after they apply the config at their start. The daemon records another
snapshot after each reload that completes. A reload that the daemon rejects
records no snapshot, because the daemon keeps its previous policy.

Each event holds the ID of its instance and a time. An event maps to the
snapshot of its instance with the latest time at or before the event. That
snapshot is the policy that decided the event, except in these cases:

- `terrarium init` and `terrarium daemon` record their first snapshot at the
  end of their setup. An event from the setup maps to no snapshot.
- A reload first waits for the last events of the old Envoy. It then
  replaces the firewall rules and the DNS proxy. It stops the old Envoy, which
  drains its connections, and it starts the new Envoy after that. The daemon
  records the snapshot of the reload after the new Envoy starts. A firewall or
  DNS event during the reload can come from the new policy, but it maps to the
  previous snapshot.

Each snapshot holds these values:

- The time at which the process applied the policy.
- The absolute path of the config file.
- The security mode of the policy, which is `unrestricted`, `blocked`, or
  `filtered`.
- The policy as YAML, and the SHA-256 of that YAML.

The YAML is the config as terrarium parsed and normalized it, not the bytes
of the config file. For example, it holds each FQDN in lowercase. Every rule
of `egress` and of `egressDeny` keeps its index. Terrarium accepts the YAML as
a config file, except in one case that the redaction of header values causes.

The store also records the path of the config file for each instance. For a
proxy, it records a name that holds the listen address, such as
`127.0.0.1-8080`. The name tells apart two proxies that write to one
database.

Each snapshot holds `<redacted>` in place of every header value that the
policy sets. The header values are each `headerMatches[].value` and the value
of each `headers` entry that has one, so the entry `X-Api-Key: abc` becomes
`X-Api-Key: <redacted>`. The header values of a policy can be credentials, and
the sandboxed user can read the database. Each entry without a value stays
without one, so you can tell a redacted value from a value that the policy
does not set.

The redaction can make terrarium reject the YAML of a snapshot as a config
file. Two HTTP rules with a `mismatch` action can require different values of
one header. Terrarium then proves that one request cannot match both rules, as
[L7 HTTP rule constraints](docs/cnp-compatibility.md#l7-http-rule-constraints)
describes. The YAML holds `<redacted>` in place of both values, so that proof
fails for the YAML. When no other proof holds for the two rules, terrarium
might reject the YAML.

`retention.maxAge` bounds the snapshots too. Terrarium removes a snapshot
when the snapshot and a later snapshot of the same instance are both older
than `maxAge`. The store therefore keeps the latest snapshot of each instance
that it holds, and the policy of each instance at every time within `maxAge`.

`retention.maxAge` also bounds the instances. Terrarium removes an instance
when the store holds no event of the instance and the instance stopped more
than `maxAge` ago. It removes the heartbeat and the latest snapshot of the
instance at the same time. `terrarium stats`, `terrarium status`, and the MCP
tools then do not list the instance, and they do not read it as the default
run. An instance whose process stopped without a clean exit has no recorded
end. Terrarium removes such an instance when its latest heartbeat is older
than `maxAge` and older than two minutes.

`retention.maxRows` and `retention.perSource` count events, not snapshots or
instances. When `maxAge` is `0`, the store keeps every instance and its
latest snapshot.

Read events with the CLI:

```
terrarium stats                                          # last-24h summary
terrarium stats --source dns --since 1h                  # summary of the DNS events of the last hour
terrarium stats top  [--denied|--allowed]                # top-N by domain (default --denied)
terrarium stats top --by sni                             # group by TLS SNI
terrarium stats top --by path                            # group by HTTP path (query string stripped)
terrarium stats list                                     # raw events; --cursor for pagination
terrarium stats list --source firewall --since 1h        # firewall-source events only
terrarium stats instances                                # runs of the database, with the ID that --instance takes
```

Every `terrarium stats` command takes `--format table|json|csv` and
`--db PATH`. The summary, `terrarium stats top`, and `terrarium stats list`
read events, so they also take `--since`, `--until`,
`--source dns|envoy|firewall`, and `--instance ID`. `terrarium stats top`,
`terrarium stats list`, and `terrarium stats instances` also take `--limit`.
The summary prints one row for each pair of a source and a decision, so it
does not take `--limit`. The CLI opens the DB read-only, so it has no daemon
dependency.

With `--format json`, each `terrarium stats` command prints one array that
holds an object for each row. The array is empty when the command does not
have a row to print, such as when no event matches. The table and the CSV
then hold only their header row.

Without `--instance`, each command that reads events reads the events of the
default run, which is the first run of this order:

1. Runs that are still running come before runs that stopped.
2. `terrarium daemon` and `terrarium init` runs come before `terrarium proxy`
   runs.
3. Runs with a later start come before runs with an earlier start.

Several runs can write to one database at the same time, such as two proxies.
When the run with the latest start ends, the default run is therefore a run
that is still running. When every run stopped, the default run is the
`terrarium daemon` or `terrarium init` run with the latest start, or the
`terrarium proxy` run with the latest start in a database that holds only
proxy runs.

Each run records a heartbeat at its start and then one every minute.
Terrarium takes a run for a running one when the run did not record an end
and its latest heartbeat is at most two minutes old. The process of a run can
stop without a clean exit, and the run then does not record an end. Such a
run stays a running run for two minutes after its latest heartbeat.

`terrarium status` reports the heartbeat of the first `terrarium daemon` or
`terrarium init` run of the same order, and it prints the ID of that run as
`instance`. That run is the default run, except when the default run is a
proxy.

To read another run, pass its ID with `--instance`. For example, pass the ID
of a proxy that writes to the database of a daemon, or the ID of the earlier
of two proxies that are both still running.

`terrarium stats instances` prints the ID of each run of the database, with
the latest start first. `--limit` bounds the number of runs. Each run holds
these fields:

| Field         | Value                                                                                                 |
| ------------- | ----------------------------------------------------------------------------------------------------- |
| `id`          | The ID of the run, which `--instance` takes.                                                          |
| `mode`        | The command of the run: `init`, `daemon`, or `proxy`.                                                 |
| `name`        | The name of the run. A proxy records a name that holds its listen address, such as `127.0.0.1-8080`.  |
| `started_at`  | The start of the run.                                                                                 |
| `ended_at`    | The end of the run. It is empty for a run that is still running or that stopped without a clean exit. |
| `default`     | `true` for the default run, and `false` for every other run.                                          |
| `config_path` | The path of the config file of the run.                                                               |

Each row of the summary, of `terrarium stats top`, and of
`terrarium stats list` names the run of its events in the `instance` field.

Each event of `terrarium stats list` holds these fields that say where the
flow went and which rule decided it:

| Field        | Value                                                                              |
| ------------ | ---------------------------------------------------------------------------------- |
| `dst_ip`     | The destination address of the flow.                                               |
| `port`       | The destination port of the flow.                                                  |
| `rule_index` | The index of the `egress` rule that decided the event. The first rule has index 0. |

Firewall events hold the destination address of their packet in `dst_ip`, so
a firewall event without a `domain` still names its destination. Envoy
events hold the address of the upstream that Envoy connected to. DNS events
have no `dst_ip`, and neither do the Envoy events of requests that Envoy
denied before it chose an upstream.

Firewall events of TCP and UDP packets hold the destination port of their
packet in `port`. DNS events and the other firewall events, such as ICMP
events, have no `port`. Envoy events with an upstream hold the port of that
upstream. Envoy chooses no upstream for a request that it answers itself,
such as a request that it denies with status 403. The following table lists
the `port` of each Envoy event without an upstream.

| Request or connection without an upstream                                          | `port`                                      |
| ---------------------------------------------------------------------------------- | ------------------------------------------- |
| A `CONNECT` request, such as a request for `example.com:8443`                      | The port of the authority.                  |
| A plain HTTP request whose authority names a port                                  | The port of the authority.                  |
| A plain HTTP request whose authority names no port                                 | Port 80, which is the default port of HTTP. |
| An HTTP request inside a TLS tunnel                                                | No port.                                    |
| An HTTP request without an authority                                               | No port.                                    |
| A TCP connection, such as a tunnel whose TLS server name the policy does not allow | No port.                                    |

The authority of a `CONNECT` request always names a port. The `deny` event
of a `CONNECT` request therefore holds the port that the client asked for.

`rule_index` counts the rules of `egress` in the policy snapshot that the
event maps to. Read the rule from that snapshot, which you find by the
instance and the time of the event. The config file can change after the
event, so the same index might name another rule there.

A reload replaces the firewall rules before the daemon records the snapshot
of the reload. A firewall event during the reload can therefore hold the index
of a rule of the new policy and still map to the previous snapshot. In that
snapshot, its `rule_index` can name another rule, or no rule when the previous
`egress` list is shorter.

With `logging.firewall.enabled`, the firewall logs the first packet of each
new flow that an `egress` rule allows without Envoy. The allow event of such a
packet holds the index of the rule that accepted it. The firewall logs the
flows of these rules:

- CIDR rules.
- Open UDP ports and open TCP port ranges.
- The UDP ports of FQDN rules.
- FQDN rules without ports.
- ICMP rules.
- Port-only rules that list port `0`, for each protocol that they open on every
  port.
- Port-only rules that have a `toPorts` entry without `ports`.

When several rules allow a packet, the event holds the index of one of them,
which is not always the first one in `egress`. The firewall checks the rules
by kind and by port, not in the order of `egress`.

Port-only rules with a `toPorts` entry without `ports` allow every protocol on
every port. A policy with such a rule accepts all traffic with one firewall
rule. The firewall checks that rule after the ICMP rules. Each other allow
event of the policy holds the index of the first such rule.

With `logging.firewall.enabled`, the firewall also logs the first packet of
each new flow that an `egressDeny` rule drops. The deny event of such a packet
names the rule in `reason` as `deny-rule=N`. `N` is the index of the rule in
the `egressDeny` list of the policy snapshot, and the first rule has index 0.
The event holds no `rule_index`, because `rule_index` counts the rules of
`egress`. When several `egressDeny` rules drop a packet, the event names one
of them, which is not always the first one in `egressDeny`.

Envoy handles most TCP flows, such as the locally originated TCP flows of FQDN
rules and of CIDR rules, so their events are Envoy events. These firewall
events hold no `rule_index`:

- The allow events of a policy without `egress` rules.
- The deny events of packets that an `egressDeny` rule drops.
- The deny events of packets that no rule allows. Their `reason` is empty.
- The leak events of the postrouting guard.

DNS events and Envoy events hold no `rule_index` either.

Events without a `dst_ip` or a `rule_index` have an empty cell in the table
and in the CSV. In JSON, their `dst_ip` is the empty string and their
`rule_index` is `null`. Events without a `port` hold port `0` in every
format.

### MCP server

`terrarium mcp` serves the stats event store to a Model Context Protocol
(MCP) client, such as a coding agent, on its standard input and output. The
agent calls the tools of the server to find the requests that the policy
denied and the rule that decided an event. It therefore does not need a shell
to run `terrarium stats`. No tool writes to the database or changes the
policy.

Add the server to Claude Code:

```
claude mcp add terrarium -- terrarium mcp
```

The server reads the database that `terrarium stats` reads, and terrarium
writes that database only with `stats.enabled: true`. The server finds the
database at each tool call: the `--db` path, then `stats.path` of the config
file, then the default path. When the terrarium process reads a config file
at another path than the default, pass that path to the server:

```
claude mcp add terrarium -- terrarium --config /path/to/config.yaml mcp
```

Tool calls return an error when the config file does not enable stats, and
when the database does not exist. The error names the path of the database
and says to set `stats.enabled: true`. The server keeps running, so a later
call succeeds after terrarium creates the database.

The server has these tools:

| Tool               | Result                                                                                         |
| ------------------ | ---------------------------------------------------------------------------------------------- |
| `list_instances`   | The runs of terrarium that the store holds, latest start first.                                |
| `summarize_events` | The number of events of one run for each source and decision.                                  |
| `top_events`       | The domains, the TLS server names, or the HTTP paths with the most denied or allowed events.   |
| `list_events`      | The events of one run, the latest recorded first, one page at a time.                          |
| `get_health`       | The counters of the latest heartbeat, the time of the latest event, and the size of the store. |
| `get_policy`       | One policy snapshot of one run, as the stored YAML and as numbered rule lists.                 |
| `list_policies`    | The policy snapshots of one run, latest first, without the policy.                             |

The event tools take `since` and `until`, which accept the values of the
`--since` and `--until` flags of `terrarium stats`. A call without `since`
reads the last 24 hours. A call without `instance` reads the run that
`terrarium stats` reads without `--instance`, and `list_instances` returns the
ID of that run as `default`. Each result names the instance that the tool
read.

`get_policy` returns a policy snapshot of the store, which is the policy
that the run enforced. The config file can hold another policy by now.
Without `at`, the tool returns the latest snapshot of the run. With an RFC
3339 time as `at`, it returns the snapshot that was in force at that time.
The result holds these values:

| Field               | Value                                                          |
| ------------------- | -------------------------------------------------------------- |
| `security_mode`     | `unrestricted`, `blocked`, or `filtered`.                      |
| `applied_at`        | The time at which the run applied the policy.                  |
| `config_path`       | The path of the config file.                                   |
| `sha256`            | The SHA-256 of the stored YAML.                                |
| `yaml`              | One part of the stored YAML, at most 16384 bytes.              |
| `yaml_total_bytes`  | The length of the stored YAML, in bytes.                       |
| `egress`            | The rules of `egress`, each as its `index` and the `rule`.     |
| `egress_deny`       | The rules of `egressDeny`, each as its `index` and the `rule`. |
| `egress_total`      | The number of rules in `egress`.                               |
| `egress_deny_total` | The number of rules in `egressDeny`.                           |

To find the rule that decided a firewall event, call `get_policy` with these
arguments:

- `instance`: the `instance` of the `list_events` result that holds the
  event. A call without `instance` reads the default run, and the default run
  might not be the run of the event.
- `at`: the `time` of the event, which selects the snapshot that the event
  maps to.
- `first_rule`: the `rule_index` of the event, or `N` for a `reason` of
  `deny-rule=N`.

The `rule_index` of the event is the `index` of its rule in `egress`, so the
rule is the first entry of `egress` in the result. A `reason` of
`deny-rule=N` names the rule with `index` `N` in `egress_deny`, so that rule
is the first entry of `egress_deny`. A rule list of a large policy can end
before the rule of the event, and `first_rule` makes that rule the first
entry of its list. The time of the event selects the snapshot, so the index
names the rule of the event even after a later reload changes the policy.

An event from a reload can come from the policy of the next snapshot, because
the firewall rules and the DNS proxy switch before the run records that
snapshot. Such an event is from shortly before the `applied_at` of the next
snapshot, and `get_policy` returns the snapshot before it. When the rule does
not match the event, call `list_policies` and compare the `time` of the event
with the `applied_at` of the next snapshot.

`list_policies` returns the time, the config path, the security mode, and
the SHA-256 of each snapshot of one run. Each run records one snapshot at
its start and one after each reload. `changed` is `false` for a snapshot with
the same SHA-256 as the snapshot before it, which is a reload that did not
change the stored YAML. The stored YAML holds `<redacted>` in place of each
header value, so a reload that changes only a header value has
`changed` set to `false`. To read the policy of a snapshot, call `get_policy` with
its `applied_at` as `at` and the `instance` of the result as `instance`.

The store holds `<redacted>` in place of each header value that a `headers`
entry or a `headerMatches` entry of a policy sets. The policy tools therefore
return `<redacted>` and never the header value.

The policy tools return a result without a snapshot, not an error, when the
store holds no snapshot for the call. The `message` of the result says so.
The store holds no snapshot in these cases:

- The run recorded none, such as a run of a version of terrarium from before
  the policy snapshots.
- The `at` of the call is before the first snapshot of the run.
- The store removed the run, because the run holds no events and stopped more
  than `retention.maxAge` ago.

Each result has a bounded size. `list_instances`, `top_events`,
`list_events`, and `list_policies` take `limit`, which is 50 when the call
omits it and 200 at most. A full page of `list_events` holds `next_cursor`,
and a call with that value as `cursor` returns the next page. String values
longer than 256 bytes end in `...[truncated]`, except in the `yaml` and the
rules of `get_policy`.

`get_policy` returns the stored YAML in parts of 16384 bytes or fewer. It
also returns each rule whose JSON is longer than 16384 bytes in parts.
Clients can therefore read every byte of the stored YAML and every string
value of a rule.

The `yaml` of a call without `yaml_offset` is the first part of the stored
YAML. That part is the whole of a stored YAML of 16384 bytes or fewer. Only
the stored YAML holds the keys of the policy that are not rules, such as
`logging` and `tcpForwards`. When the stored YAML holds bytes after the part,
the result holds `yaml_next_offset`, which is the byte offset of the byte that
follows the part. To read the part that follows, call `get_policy` with these
arguments:

- `instance`: the `instance` of the result.
- `at`: the `applied_at` of the result. A call without `at` reads the latest
  snapshot, and a reload between two calls changes that snapshot.
- `yaml_offset`: the `yaml_next_offset` of the result.

The parts join, in the order of their offsets, to the stored YAML, whose
SHA-256 is the `sha256` of the result. The `yaml_offset` of a result holds the
byte offset of its part and is absent for the offset 0. Each part starts and
ends at a character boundary. When the `yaml_offset` of a call names a byte
inside a character, the part starts at the first byte of that character. When
it is at or after the end of the stored YAML, `yaml` is the empty string.

The JSON of each rule list, with the `index` of each rule, holds 16384 bytes
or fewer when the list holds more than one rule. Each rule list ends before
the rule that takes the JSON of the list past 16384 bytes. The list can
therefore hold fewer rules than `egress_total` or `egress_deny_total`. To
read the rules that follow, call `get_policy` with `first_rule` set to the
`index` after the last returned rule.

A rule whose JSON is longer than 16384 bytes, such as a rule with a long
`toCIDR` list, has `truncated` set to `true`. `get_policy` returns such a
rule in parts, and the rule is the only rule of its list. Its `rule` is a
string that holds one part, which is at most 16384 bytes of the JSON of the
rule. These fields of the rule describe the part:

| Field         | Value                                                                                              |
| ------------- | -------------------------------------------------------------------------------------------------- |
| `total_bytes` | The length of the JSON of the rule, in bytes.                                                      |
| `offset`      | The byte offset of the part in the JSON of the rule. Absent for the offset 0.                      |
| `next_offset` | The byte offset of the byte that follows the part. Absent when the part holds the end of the JSON. |

To read the part that follows, call `get_policy` with these arguments:

- `instance`: the `instance` of the result.
- `at`: the `applied_at` of the result. A call without `at` reads the latest
  snapshot, and a reload between two calls changes that snapshot.
- `first_rule`: the `index` of the rule.
- `rule_offset`: the `next_offset` of the rule.

The parts join, in the order of their offsets, to the JSON of the rule. That
JSON holds `\u003c`, `\u003e`, and `\u0026` in place of `<`, `>`, and `&`, so
a redacted header value reads `\u003credacted\u003e` in a part.

`rule_offset` applies to the rule at `first_rule` in `egress` and in
`egress_deny`. A rule that is not truncated ignores it. Each part starts and
ends at a character boundary. When `rule_offset` names a byte inside a
character, the part starts at the first byte of that character, and `offset`
holds the offset of that byte. When `rule_offset` is at or after the end of
the JSON of a truncated rule, `rule` is the empty string.

Treat the values of event fields as untrusted data. The sandboxed workload
chooses the domain names, the TLS server names, and the HTTP methods and
paths of its requests. It can therefore write text there that reads like an
instruction to the agent. The server returns those values only as JSON field
values, and its instructions tell the client not to follow them.

### Daemon mode

Daemon mode (`terrarium daemon`) runs terrarium as a VM-wide network filter,
applying policy to all processes rather than a single container UID. This is
designed for Lima VMs where containers run inside the VM via containerd/Docker
bridge networking.

Forwarded container traffic (bridge/veth) uses a separate interception path from
locally-originated traffic:

| Chain               | Hook        | Priority | Purpose                                                           |
| ------------------- | ----------- | -------- | ----------------------------------------------------------------- |
| `nat_prerouting`    | PREROUTING  | -100     | DNAT forwarded IPv4 DNS + per-port TCP to Envoy on `127.0.0.1`    |
| `bridge_prerouting` | PREROUTING  | -300     | Take forwarded UDP away from the Linux bridge of the container    |
| `mangle_prerouting` | PREROUTING  | -150     | Send forwarded UDP and IPv6 TCP DNS to Envoy or the DNS proxy     |
| `forward`           | FORWARD     | 0        | Policy-evaluate forwarded traffic without a DNAT or a TPROXY mark |
| `input`             | INPUT       | 0        | Policy-evaluate forwarded UDP before Envoy receives it            |
| `postrouting_guard` | POSTROUTING | 0        | Catch locally-originated leaks (forwarded traffic passes through) |

Forwarded IPv4 TCP to the ports that Envoy proxies uses DNAT in NAT PREROUTING.
The `forward` chain evaluates other forwarded TCP, and the VM forwards the TCP
that the chain accepts to its destination, without Envoy. See
[Forwarded TCP](#forwarded-tcp).

The `forward` chain does not evaluate two kinds of forwarded TCP:

- **DNS**: TCP to port 53 goes to the DNS proxy. The `nat_prerouting` chain
  sends the IPv4 TCP there with a DNAT, and the `mangle_prerouting` chain sends
  the IPv6 TCP there with a TPROXY mark.
- **Transparent listeners**: the `mangle_prerouting` chain marks the TCP to the
  port of a transparent listener of Envoy, so that TCP goes to Envoy. Under a
  filtered policy, the chain does not mark TCP to the port of a listener that
  forwards each connection to its original destination, such as port 15003.
  The `forward` chain evaluates that TCP, as the paragraph about the CIDR
  catch-all listener says. Under an unrestricted policy, the chain marks TCP to
  the port of every transparent listener. Those ports include 15001, 15080, and
  15443, whose listeners forward a connection to its original destination.

When `br_netfilter` is loaded (required for
bridge-networked containers), bridged frames traverse netfilter inet hooks so
terrarium's nftables rules see the traffic. DNAT is required
because `br_nf_pre_routing_finish` (the br_netfilter continuation after inet
PREROUTING hooks) only re-routes packets locally when DNAT has changed the
destination address. Without DNAT, the packet receives a fake bridge rtable
and is L2-forwarded to the original destination, bypassing Envoy entirely.
TPROXY does not modify the IP header, so it cannot trigger this re-route.

Per-port DNAT rules redirect configured TCP ports to Envoy's proxy listeners
(ProxyPortBase + port). Before those rules, the chain accepts the forwarded TCP
that an `egressDeny` rule denies:

- TCP to each IPv4 CIDR of an `egressDeny` rule.
- TCP to each port of an `egressDeny` rule that has ports and no destination.

That TCP keeps its destination, so the `forward` chain evaluates it and the
deny rules drop it. TCP to an address of the VM never reaches the `forward`
chain, so the ACCEPT rules leave that TCP to the DNAT rules. An ACCEPT for it
opens a direct path from a container to the services of the VM.

After those ACCEPT rules and before the DNAT rules, the chain accepts the
forwarded TCP that an `egress` rule allows on every port without Envoy:

- TCP to each IPv4 CIDR of a CIDR rule, on each TCP port of the rule that has
  no HTTP rules. The ports of a `toPorts` entry with `serverNames` do not
  count, and TCP to an `except` entry of the rule goes on to the next rule.
- TCP to each IPv4 address of a domain of an FQDN rule without ports. The
  `toPorts` entries with `serverNames` do not count.

That TCP keeps its destination too, so the `forward` chain evaluates it and the
`egress` rule accepts it. The listener of a port applies only the rules that
name the port, so a DNAT to that listener denies TCP that the `egress` rule
allows. These ACCEPT rules also leave TCP to an address of the VM to the DNAT
rules.

The listener of an [open TCP port](#open-tcp-ports) other than 80 forwards each
connection to its original destination. So a DNAT of TCP to an address of the
VM opens a path through Envoy from a container to the services of the VM on
that port. The DNAT rule of an open TCP port matches TCP to these addresses:

- On port 80, every address. The HTTP forward listener forwards each request to
  the server that its Host header names. That server can listen on an address
  of the VM.
- On every other open TCP port, each address that the VM does not own. TCP to
  an address of the VM keeps its destination, as on a port without a rule. That
  TCP reaches the INPUT hook, where the host firewall filters it.

When a CIDR rule applies [HTTP rules](#cidr-http-rules) on port 80, the chain
holds two DNAT rules for the port. The first one sends TCP to an address that
the VM does not own to the CIDR HTTP listener. The second one sends TCP to an
address of the VM to the HTTP forward listener.

The non-loopback interface check prevents the DNAT rules from matching
locally-generated TPROXY traffic re-entering PREROUTING on loopback. Per-port
matching avoids intercepting SSH (port 22).

IPv4 DNS (UDP and TCP port 53) also uses DNAT in NAT PREROUTING. The DNS DNAT
rules intentionally omit the non-local destination check so queries to
bridge-local resolvers (e.g., BuildKit's embedded DNS on the CNI gateway) are
also intercepted. DNS UDP DNAT requires
`net.ipv4.conf.default.route_localnet=1` so dynamically-created bridge
interfaces allow routing to 127.0.0.0/8.

IPv6 DNS (UDP and TCP port 53) uses TPROXY, because IPv6 has no
`route_localnet` and a DNAT to `::1` fails. The `mangle_prerouting` chain marks
forwarded IPv6 packets to port 53, and policy routing delivers the marked
packets to a local socket. In daemon mode, the DNS proxy listens on port 53 of
every IPv6 address, so the kernel finds its listener with the destination that
the container chose. The IPv6 rules match only a destination address that the
VM does not own.

When the DNS proxy does not run, the VM refuses IPv6 TCP DNS. IPv6 UDP DNS
falls through to the catch-all UDP TPROXY rule. When Envoy runs, such as during
a reload, Envoy forwards that UDP to the resolver that the container chose. The
`input` chain accepts UDP to port 53 without a policy check, so no egress rule
applies to that query.

Forwarded UDP to every port except IPv4 port 53 uses TPROXY. The
`mangle_prerouting` chain marks that UDP, and policy routing delivers the
marked packets to a local socket. The chain marks every datagram that travels
in the direction of the first datagram of its flow. So the datagrams after a
reply take the same path as the first datagram.

The marked packets pass the INPUT hook and never reach the `forward` chain, so
the `input` chain sends them through the policy rules that the `forward` chain
uses. Those rules drop the UDP that an `egressDeny` rule denies and the UDP
that no `egress` rule allows. UDP to a CIDR of an `egressDeny` rule skips
TPROXY and keeps its mark, so the `input` chain drops it too.

The `input` chain exists only in filtered mode. It accepts these packets
without a policy check:

- Marked UDP to port 53, which is the IPv6 DNS that the DNS proxy receives.
- Marked TCP. It includes the IPv6 TCP to port 53 that the DNS proxy receives.
  It also includes the forwarded TCP to the port of a transparent listener of
  Envoy or of the DNS proxy, such as port 15080 of any address.
- Packets from the loopback interface, which are the local UDP that the
  `output` chain evaluated.
- Packets without the mark, such as inbound traffic for the VM.

The CIDR catch-all listener on port 15003 forwards each connection to its
original destination, and it listens on that port of every address. So the
`mangle_prerouting` chain accepts forwarded TCP to port 15003 without the mark,
and the `forward` chain evaluates it. The `input` chain drops TCP to port 15003
when the `nat_output` chain did not redirect it. That TCP includes the TCP of a
container to an address of the VM on port 15003. Envoy forwards such a
connection to its own listener, and each forwarded connection makes Envoy
connect to the listener again.

The listener of each [open TCP port](#open-tcp-ports) other than 80 also
forwards each connection to its original destination. It also listens on its
port of every address. So the two chains handle TCP to the port of such a
listener as they handle TCP to port 15003. For forwarded TCP, the DNAT of the
`nat_prerouting` chain rewrites the destination to that listener. The `input`
chain therefore drops TCP to the port only when neither NAT chain rewrote its
destination.

The [CIDR HTTP listener](#cidr-http-rules) on port 15004 forwards each request
that passes its HTTP rules to the original destination of its connection. So
the two chains handle TCP to port 15004 the same way when the bootstrap holds
that listener. The [CIDR TLS listener](#cidr-server-names) on port 15005
forwards each connection that passes its `serverNames` the same way, so the two
chains also handle TCP to port 15005 that way. So does the
[FQDN TLS listener](#fqdn-server-names) on port 15006, and the two chains
handle TCP to port 15006 that way when the bootstrap holds that listener.

#### Bridge table

The `bridge_prerouting` chain makes TPROXY work for a container on a Linux
bridge. With `br_netfilter`, the `mangle_prerouting` chain sees the packets of
such a container inside the bridge. TPROXY assigns the socket of Envoy to a
packet there, but the packet loses that socket when the bridge passes it to the
network layer. The datagram then never reaches Envoy.

The `bridge_prerouting` chain is the only chain of a second `terrarium` table,
in the `bridge` family, and it runs before `br_netfilter`. It sets the broute
flag (`meta broute set 1`) on each UDP frame that a container sends to the MAC
address of the bridge. The kernel then handles the frame as a packet that the
bridge port of the container received. The bridge and `br_netfilter` never
handle it, so the `mangle_prerouting` chain sees it one time, outside the
bridge.

A policy that blocks all egress has no TPROXY rules, so the daemon does not add
the bridge table for it.

The chain takes frames only from the bridge ports of containers. It leaves the
frames of each uplink with the bridge. An uplink is a port that connects the
bridge to the network of the VM. Its frames hold the UDP that the VM receives,
such as the replies of upstream DNS servers and of DHCP servers. A socket that
is bound to the bridge receives that UDP only when the frame stays with the
bridge. The chain separates the two sorts of port by the link kind of the port
device and by the `bridgeUplinks` field of the policy:

- A port that `bridgeUplinks` names is an uplink, whatever its device.
- Every other port of the link kind `veth` or `tun` is the port of a container.
  Container runtimes attach a container with a `veth` device, or with a TAP
  device when the container runs in a virtual machine. The link kind of a TAP
  device is `tun`.
- Every port of another link kind or of none is an uplink. Physical network
  interfaces, bonds, and VLAN devices are uplinks of this sort.

When an uplink of a bridge is a `veth` or TAP device, you must name the uplink
in `bridgeUplinks`. Without the entry, the chain takes the UDP that arrives on
the uplink for the VM. A socket that is bound to the bridge then does not
receive that UDP.

```yaml
bridgeUplinks:
  - veth-up
```

Do not name the bridge port of a container in `bridgeUplinks`. The forwarded
UDP of that container then stays with the bridge and never reaches Envoy.

This command prints the link kind of a port device, or `null` when the device
has none:

```bash
ip -details -json link show dev veth-up | jq '.[0].linkinfo.info_kind'
```

The `bridge_prerouting` chain leaves these frames with the bridge:

- UDP to port 53 in a packet that holds the whole datagram. IPv4 DNS uses DNAT,
  and the DNS proxy receives IPv6 DNS on the port that the container chose.
- IPv6 UDP to a link-local address.
- Frames for another container on the same bridge.
- Frames from an uplink of the bridge.
- Every protocol except UDP.

The chain takes each fragment of a fragmented UDP datagram to port 53, as it
takes the fragments of a datagram to another port. Only the first fragment has
the UDP header, so the chain cannot keep the later fragments with the bridge.
The kernel reassembles the fragments outside the bridge, and the DNS proxy
receives the datagram.

The chain also takes the UDP that a container sends to an address of the VM.
It takes that UDP on every port except 53, and it takes each fragmented
datagram to port 53. The input interface of that UDP at the INPUT hook is
the bridge port, such as `veth0` or `tap0`, and not the bridge. The
[host requirements](#host-requirements) list what the chain needs from the
host.

#### Guard table

Terrarium manages the `terrarium` table of the `inet` family via netlink,
deleting and recreating it on every config reload. During the brief window between delete and apply (or if
the daemon crashes), there are no egress rules at all. A separate `terrarium-guard`
table at priority 10 closes this gap.

The filter output chain sets fwmark bit 0x2 on every packet that enters policy
evaluation (after loopback CIDR accepts, before any allow/deny rules). Accepted
packets carry this bit; dropped packets never leave the chain. The guard table
checks this single bit to accept policy-evaluated traffic without duplicating
terrarium-internal details like UIDs, TPROXY marks, or ICMP exceptions. When the
daemon is down (no terrarium table, no mark), the guard drops all non-loopback
egress. The guard mark coexists with the TPROXY mark (0x1) via bitwise OR:
TPROXY'd packets carry both bits (0x3), and `matchMark` uses bitmask matching so
each bit is identified independently.

Two tables are needed. A boot-time `terrarium` table provides deny-all until the
daemon starts. The daemon replaces it with policy-based rules. The
`terrarium-guard` table is never touched by the daemon and survives across
reloads:

```nft
# Boot-time deny-all (terrarium replaces this on startup).
table inet terrarium {
  chain output {
    type filter hook output priority filter; policy drop;
    oifname "lo" accept
    ct state established,related accept
  }
}

# Guard table (terrarium never touches this).
table inet terrarium-guard {
  chain output {
    type filter hook output priority 10; policy accept;
    ip daddr 127.0.0.0/8 accept
    ip6 daddr ::1 accept
    meta mark & 0x2 == 0x2 accept
    ct state established,related accept
    # Add rules here for services that need egress independent of
    # terrarium (e.g., a local DNS forwarder):
    # udp dport 53 accept
    # tcp dport 53 accept
    drop
  }
}
```

The `ct state established,related` rule appears after the mark check so
established connections survive a daemon restart (graceful draining) even without
the mark. Load both tables at boot before the daemon starts -- on NixOS use
`networking.nftables.tables`, on systemd systems use an nftables service with
a config file, or load them via `nft -f` in an init script.

#### Host requirements

Bridge-networked containers require kernel modules and sysctls that terrarium
does not configure itself (they need root and typically belong in the host's
boot configuration):

```
# Load br_netfilter so bridged L2 frames enter netfilter inet hooks.
modprobe br_netfilter

# Force bridged traffic through iptables/nftables.
sysctl net.bridge.bridge-nf-call-iptables=1
sysctl net.bridge.bridge-nf-call-ip6tables=1

# Enable IP forwarding for container routing.
sysctl net.ipv4.ip_forward=1

# Allow DNAT to 127.0.0.1 on bridge interfaces (for DNS UDP).
# Setting "default" ensures dynamically-created interfaces inherit it.
sysctl net.ipv4.conf.default.route_localnet=1

# Turn off the reverse path filter of the kernel for new interfaces,
# so that the bridge ports of containers (veth* and tap*) inherit the value 0.
sysctl net.ipv4.conf.default.rp_filter=0
```

The kernel must be version 6.4 or later, with support for nftables tables of
the `bridge` family. The [bridge table](#bridge-table) uses `meta broute`,
which earlier kernels do not have. On an earlier kernel, the daemon cannot
apply its rules and exits at startup.

The reverse path filter of the kernel (`rp_filter`) must be off for each
bridge port of a container. The bridge table passes the UDP of a container to
the network layer as a packet that the bridge port received. Bridge ports have
no IPv4 address, so the kernel drops such packets in strict mode and in loose
mode. The daemon sets `net.ipv4.conf.all.rp_filter` to 0, and the host must
give each bridge port the value 0. When `net.ipv4.conf.default.rp_filter` is
not 0, the daemon logs a warning at startup and at each reload.

On a host that runs systemd-udevd, the `default` value is not enough. systemd
ships the line `net.ipv4.conf.*.rp_filter = 2` in its `50-default.conf` file,
and udev applies that line to each interface that appears. Override the line
with the same key in a file that sorts after `50-default.conf`:

```
# /etc/sysctl.d/60-terrarium.conf
net.ipv4.conf.*.rp_filter = 0
```

On NixOS, set both values in `boot.kernel.sysctl`:

```nix
boot.kernel.sysctl = {
  "net.ipv4.conf.default.rp_filter" = 0;
  "net.ipv4.conf.*.rp_filter" = 0;
};
```

Container runtimes that manage their own NAT rules (CNI bridge `ipMasq`,
Docker's `--iptables`) can conflict with terrarium's nftables table. Disable
source NAT in the CNI bridge plugin (`"ipMasq": false`) or Docker
(`--iptables=false`) and let terrarium handle traffic interception exclusively.

If the host firewall runs a strict reverse-path filter (the NixOS default), it
must be relaxed to "loose" mode. With `br_netfilter`, bridged packets enter L3
hooks with the bridge port (veth) as iif, but routes point to the bridge master
(cni0). Strict rpfilter fails because `fib saddr . iif` has no matching route;
loose mode drops the iif constraint.

The NixOS nftables rpfilter chain (`fib saddr . mark check exists`) also
needs an exception for TPROXY-marked packets. With fwmark 0x1, the FIB lookup
uses policy routing table 100 (`local default dev lo`), which changes the
reverse path result. Without the exception, the rpfilter chain drops
TPROXY-marked forwarded packets:

```
# NixOS: networking.firewall.checkReversePath = "loose";
```

#### Host firewall

Terrarium is an egress filter, and it leaves inbound traffic to the host
firewall. In daemon mode with a filtered policy, its `input` chain evaluates the
forwarded UDP that TPROXY delivers to Envoy. It also drops the TCP to port 15003
that the `nat_output` chain did not redirect, so that Envoy does not connect to
its own CIDR catch-all listener. For the same reason, it drops the TCP to the
listener of an [open TCP port](#open-tcp-ports) other than 80 when no NAT chain
rewrote its destination. It handles the TCP to port 15004 of the
[CIDR HTTP listener](#cidr-http-rules), the TCP to port 15005 of the
[CIDR TLS listener](#cidr-server-names), and the TCP to port 15006 of the
[FQDN TLS listener](#fqdn-server-names) the same way. The chain accepts every
other packet.

Inbound filtering is the responsibility of the host firewall, such as the NixOS
firewall or iptables. In container mode, it is the responsibility of the
container runtime's bridge and port-mapping rules.

The host firewall must accept traffic patterns created by terrarium's NAT and
TPROXY interception. Without these rules, DNATted bridge-container traffic
(DNS and TCP redirected to `127.0.0.1`) and TPROXY-marked forwarded packets
(UDP and IPv6 TCP to port 53) would be dropped:

```nft
# Accept DNATted bridge-container traffic (DNS + TCP).
ct status dnat accept
# Accept TPROXY-marked forwarded packets (UDP and IPv6 TCP to port 53).
meta mark & 0x1 == 0x1 accept
```

On NixOS, add these via `extraInputRules` (appended to the `input-allow` chain
which is jumped to from the main INPUT chain for new connections):

```nix
networking.firewall = {
  enable = true;
  checkReversePath = "loose";
  allowedTCPPorts = [ 22 ];  # SSH or other management access
  extraInputRules = ''
    ct status dnat accept
    meta mark & 0x1 == 0x1 accept
  '';
  # TPROXY-marked packets use policy routing table 100, which
  # changes the FIB reverse path result. Without this exception
  # the rpfilter chain drops them.
  extraReversePathFilterRules = ''
    meta mark & 0x1 == 0x1 accept
  '';
};
```

The fwmark (`meta mark`) is a kernel-internal field on the socket buffer -- it
never appears on the wire and arrives as 0 on all inbound packets. Only local
nftables rules, TPROXY, or processes with `CAP_NET_ADMIN` can set it, so
external traffic cannot spoof the mark to bypass the firewall.

Do not match the UDP of a container by the name of its bridge, such as
`iifname "cni0"`. The [bridge table](#bridge-table) takes that UDP from the
bridge, so its input interface is the bridge port of the container. Match it by
its source address. UDP to port 53 keeps the bridge as its input interface,
except for a fragmented datagram.

The NixOS firewall does not create a FORWARD chain by default
(`networking.firewall.filterForward` is false), so there is no conflict with
terrarium's FORWARD chain.

#### Container DNS

Terrarium sends forwarded DNS (UDP and TCP port 53) to its DNS proxy, so
container DNS works regardless of what resolv.conf the container runtime
injects. For IPv4, the interception includes queries to bridge-local addresses
like a CNI gateway or BuildKit's embedded resolver. For IPv6, the interception
covers queries that leave the container's bridge for an address that the VM
does not own. The bridge forwards a query to another container on the same
bridge at L2, so the `forward` chain evaluates it like other forwarded traffic.

#### Container CA trust

When L7 rules require MITM inspection, the CA certificate is installed into the
host VM's trust store and copied to `/etc/terrarium/ca.pem`. Containers have
isolated filesystems and need separate configuration:

**Containerd registry access** (e.g., `docker pull` through L7-restricted HTTPS):

```toml
# /etc/containerd/certs.d/_default/hosts.toml
[host."https://*"]
  ca = "/etc/terrarium/ca.pem"
```

**Application HTTPS inside containers**:

- Volume mount: bind-mount `/etc/terrarium/ca.pem` and set `SSL_CERT_FILE`
- Build into image: copy and run `update-ca-certificates`
- Non-L7 rules: if rules only use FQDN/CIDR selectors without L7 matchers
  (paths/methods/headers), no MITM occurs and no CA is needed

The daemon keeps its CA in `--ca-dir`, which defaults to
`$XDG_DATA_HOME/terrarium/ca` or `~/.local/share/terrarium/ca`. It reuses that
CA on every start and on every reload, so an image that holds the CA
certificate keeps working after a reload. The daemon replaces the CA when the
stored files do not form a valid pair, or when the CA expires within a year.
After the daemon replaces the CA, rebuild each image that holds the CA
certificate. Also restart each process that loaded `/etc/terrarium/ca.pem`
before the replacement. To rotate the CA, delete the directory and run
`terrarium daemon reload`.

The daemon writes the CA certificate at the end of the system CA bundle of the
host VM, between the lines `# BEGIN terrarium CA` and `# END terrarium CA`. On
every start and on every reload, the daemon replaces those lines and removes
each other copy of the certificate. The bundle therefore holds the CA
certificate one time.

A CA certificate that the daemon replaced leaves the bundle when the daemon
wrote it between those lines. Terrarium v0.7.0 and earlier appended the CA
certificate without the lines. A bundle that such a version wrote can therefore
still hold the certificates of replaced CAs. To remove them, restore the bundle
from the package of your distribution, or delete each `Terrarium CA`
certificate outside the lines by hand.

Terrarium replaces the bundle file with a new file. It writes into the bundle
file in place instead when a bind mount covers the bundle file, or when
terrarium cannot create a file in the directory of the bundle file. When a bind
mount covers the bundle file, the source of the mount therefore also receives
the CA certificate. For example, in container mode a container runtime can
mount the bundle file from the host into the terrarium container. The file on
the host then receives the CA certificate.

MITM inspection also requires a system CA bundle on the host. When terrarium
generates the Envoy bootstrap, it writes a copy of the bundle next to the
bootstrap. The copy for the bootstrap `envoy.yaml` is `envoy-roots.pem`. Envoy
verifies the certificates of upstream servers against the copy when it
re-encrypts traffic.

The copy holds the bundle without the CA certificate of the daemon, so Envoy
rejects an upstream server that presents a certificate of that CA. The
following table shows which content of the bundle the copy holds.

| Content of the bundle                                                | In the copy |
| -------------------------------------------------------------------- | ----------- |
| The lines from `# BEGIN terrarium CA` to `# END terrarium CA`        | No          |
| Each other copy of the CA certificate that `--ca-dir` holds          | No          |
| Each other certificate, such as one of a CA that the daemon replaced | Yes         |

Envoy therefore trusts the certificate of a replaced CA that terrarium v0.7.0
or earlier appended, until you remove that certificate from the bundle.

Terrarium fails closed with an error when it does not find a system CA bundle.
Envoy refuses roots without a certificate, so terrarium also fails when the
bundle does not hold a certificate other than the CA certificate of the daemon.

Envoy reads the copy when it starts. The daemon generates the bootstrap and
writes the copy on every start and on every reload. Each of them starts an
Envoy that reads the copy. After a change to the system CA bundle, run
`terrarium daemon reload`. `terrarium init` generates the bootstrap and writes
the copy on every start for the Envoy of container mode.

Every start replaces the bootstrap that it finds. A bootstrap that terrarium
v0.7.0 or earlier generated names the system CA bundle itself, so its Envoy
trusts the CA of the daemon. The first start after an upgrade from such a
version replaces that bootstrap, so Envoy never loads it.

#### Workload confinement

Daemon-mode workloads sometimes need real kernel root (raw sockets, certain
syscalls that user namespaces mediate away), which rules out the
UID/capability model that container mode uses. `terrarium jail` is a launcher
that arms an AppArmor profile transition and execs the workload under it:

```sh
terrarium jail -- my-workload arg1 arg2
```

The `terrarium.workload` profile denies writes under `/var/lib/terrarium/**`,
`/etc/terrarium/**`, and the MITM CA directory; reads of process `environ`
and direct memory access via `/proc/*/mem`; reads of the conntrack files in
`/proc/net`, which list the connections of every process; writes under
`/etc/nixos/**`,
`/nix/store/**`, `/boot/**`, and the systemd, D-Bus, and Nix daemon sockets
(no rebuild path);
`/dev/mem`, `/dev/kmem`, and module loads; and writes to
`/proc/self/attr/**`, `/proc/thread-self/attr/**`, and
`/sys/kernel/security/apparmor/**` (no tampering with the policy itself).
Capability mediation uses an explicit allow-list -- `sys_module`,
`sys_admin`, `net_admin`, `mac_admin`, `bpf`, and other dangerous caps are
absent, so AppArmor's implicit-deny handles them (nftables mutation, for
example, requires `CAP_NET_ADMIN` and is blocked by that omission).

Granted caps include `net_bind_service`, `net_raw`, `sys_resource`,
`sys_ptrace`, `syslog`, and `perfmon`, plus `dac_override`, `kill`, `setuid`,
and the rest of the usual root set. So same-profile debugging, kernel-log
observability, and userspace profiling keep working. Cross-profile ptrace and
writes to the sysctls that widen ptrace, dmesg, or perf access for unconfined
neighbors remain denied. The profile denies `dac_read_search`, and
[Terminals](#terminals) gives the reason. See
`lima/terrarium-workload.profile` for the authoritative list.

The profile denies reads of the CA key and of the leaf keys. File
permissions do not protect the keys from a root workload. Each key file has
mode 0600. The daemon runs as root, so a root workload owns the CA key and
reads it. The Envoy user owns the leaf keys, and a root workload reads them
with `dac_override`. The two
read rules name the directories of the daemon in the Lima VM,
`/var/lib/terrarium/terrarium/ca` and `/var/lib/terrarium/terrarium/certs`.
When your daemon keeps the keys in other directories, change the two rules to
the directories of `--ca-dir` and `--certs-dir`.

Workloads cannot read the same keys from a disk, because the profile allows
reads in `/dev` only from an allow-list. [Devices](#devices) lists the reads
that the profile allows there.

The profile also denies the `packet`, `xdp`, `llc`, and `pppox` socket
families, because no policy evaluates the frames of
[link-layer sockets](#link-layer-sockets).

The boundary is the profile transition at exec, not the subcommand name.
Admin paths outside `terrarium jail` (e.g., `nixos-rebuild switch` from the
host) stay unconfined and keep working. `terrarium jail` must be called
before any privilege drop, and does not compose with `terrarium init` in
either order: init needs `CAP_NET_ADMIN` (not granted by the profile) to
spawn Envoy, and a post-drop process cannot transition into a new profile
without `CAP_MAC_ADMIN`.

Workloads cannot connect to the private socket of systemd or to the system
D-Bus socket. So they cannot stop `terrarium.service` or start a unit that
runs outside the profile. They also cannot connect to the socket of the Nix
daemon, so they cannot change the Nix store through the daemon.
[Unix sockets](#unix-sockets) describes the rules for every other unix socket.

Workloads also cannot open the pseudoterminal of another session, because
`terrarium jail` starts each workload in a mount namespace of its own.
[Terminals](#terminals) describes what the workload finds there. In that mount
namespace, workloads also cannot remove, replace, or change the mode or the
owner of the device nodes that they write, such as `/dev/null`.
[Device nodes](#device-nodes) gives the reason. The same holds for the syslog
path `/dev/log` and for the socket paths of journald and uuidd. Workloads also
cannot create one of those paths, as [Socket paths](#socket-paths) describes.

`terrarium jail` has these requirements:

- Linux 6.17 or later with AppArmor enabled.
- The AppArmor tools at version 5.0 or later.
- The `terrarium.workload` profile, loaded into the kernel.
- A caller that is root or holds `CAP_SYS_ADMIN`, because `terrarium jail`
  creates a mount namespace.
- A root directory that holds each mount of a whole devpts instance or of one
  pseudoterminal in the mount namespace of the caller, with only private mounts
  outside it. Chroots on a host do not meet this requirement, and
  [Terminals](#terminals) gives the reason.
- `lockdown=integrity` on the kernel command line, because lockdown backstops
  the `/dev/mem` and module-load denies.

On NixOS:

```nix
security.apparmor = {
  enable = true;
  policies."terrarium.workload".profile = builtins.readFile ./terrarium-workload.profile;
};
boot.kernelParams = [ "lockdown=integrity" ];
```

An example profile ships at `lima/terrarium-workload.profile`. Because
`lockdown=integrity` is a boot parameter, activating it requires a fresh
boot with the new kernel command line -- `nixos-rebuild switch` alone
does not reload it.

#### Devices

Workloads cannot read a disk. In `/dev`, they read only the paths of an
allow-list. Disks hold the bytes of every file. So a root process that reads a
block device, such as `/dev/vda`, reads the CA key and the password hashes
despite the deny rules on their paths. The names of the disks differ between
hosts, so deny rules cannot name each of them. The profile therefore allows a
read of every path outside `/dev`, and it allows only the reads of the
following table in `/dev`.

| Path in `/dev`                              | Reason for the read                                                                 |
| ------------------------------------------- | ----------------------------------------------------------------------------------- |
| Each directory                              | A read returns only the names of the entries                                        |
| `null`, `zero`, `full`, `random`, `urandom` | `abstractions/base` allows these devices                                            |
| `tty`                                       | Opens the controlling terminal of the workload                                      |
| `ptmx` and the paths in `pts`               | Name only the pseudoterminals of the workload, as [Terminals](#terminals) describes |
| The files in `shm` and `mqueue`             | Hold POSIX shared memory and POSIX message queues, not devices                      |
| `kmsg`                                      | Holds the kernel log, which the `syslog` capability lets the workload read          |

An open of each other path in `/dev` for a read fails with `EACCES`. Those
paths include the disks, the volumes in `/dev/mapper`, the serial console, and
the virtual consoles. To let the workload read another device, add a file rule
for the path of that device to the profile.

The workload keeps the terminal that it inherits from `terrarium jail`, of each
kind. When that terminal is a pseudoterminal, its path is in `/dev/pts`, so the
workload can open it again by path, such as through `/dev/stdin`. When the
workload inherits the serial console or another terminal outside `/dev/pts`,
the open of that terminal by path fails with `EACCES`.

The rules name paths. So they do not cover a device node that the host keeps
outside `/dev`, such as a node in the root directory of a chroot. The workload
cannot create such a node or mount a devtmpfs instance, because the profile
does not grant `mknod` and denies `mount`.

#### Device nodes

Workloads cannot remove or replace the device nodes that they write, and they
cannot change the mode, the owner, or the group of those nodes.
`terrarium jail` makes a read-only mount point of each path in the following
table, in the mount namespace of the workload. The workload sees these mounts in
its mount table, such as in the output of `findmnt`.

| Path                                              | Mount of `terrarium jail` on the path                                                                               |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/tty` | The device node of the path                                                                                         |
| `/dev/ptmx`                                       | The multiplexer node of the devpts instance of the workload, with the mode, the owner, and the group of `/dev/ptmx` |

A file rule that grants `w` on a path also lets a process remove the path and
create it again, and `abstractions/base` grants `rw` on `/dev/null`,
`/dev/zero`, and `/dev/full`. With the rule alone, a root workload replaces
`/dev/null` with a symbolic link to a protected file, such as `/etc/passwd`.
Each unconfined process that then writes to `/dev/null` writes to that file.
The kernel does not remove or rename a mount point. `terrarium jail` also makes
`/dev` read-only for the workload, as [Socket paths](#socket-paths) describes,
and the kernel checks that flag first. So each such call of the workload fails
with `EROFS`.

The same rule also lets a root workload change the mode, the owner, and the
group of a node. The mount shares the node with the host. After a
`chmod 600 /dev/null` of the workload, users other than root on the host cannot
open `/dev/null`. The mounts are read-only, so each such call of the workload
fails with `EROFS`. The kernel does not apply the read-only flag of a mount to
the open of a device node. So the workload still writes to each device.

An open descriptor keeps the mount through which a process opened it. The
kernel checks that mount when a process changes the mode or the owner of the
file of the descriptor, such as with `fchmod` or with `chmod` on its path in
`/proc/self/fd`. The workload often inherits a descriptor of `/dev/null` from
the caller of `terrarium jail`, for example as its standard input. The caller
opened that descriptor through its own mount, which is not read-only. So
`terrarium jail` opens each inherited descriptor of `/dev/null`, `/dev/zero`,
and `/dev/full` again through the read-only mount of the workload. The new
descriptor keeps the number, the access mode, and the status flags of the old
one.

The profile does not grant `w` on `/dev/tty` or on `/dev/ptmx`. Their mounts
keep both nodes in place when you add a rule that grants `rw` on them. A mount
of the `/dev/ptmx` node on itself breaks the node, because the kernel finds the
devpts instance of the node through its parent directory. So the workload gets
the multiplexer node of its own instance on that path, which
[Terminals](#terminals) describes.

The multiplexer node of the workload keeps the owner or the group that its
instance gives it when the user namespace of `terrarium jail` does not map the
owner or the group of `/dev/ptmx`. The user namespace that `unshare -r` creates
maps only root, for example. A user who opens `/dev/ptmx` only through that
owner or that group then cannot open the node in the workload.

The kernel reports each owner and each group that the user namespace does not
map as its overflow ID, which is 65534 unless you change
`/proc/sys/kernel/overflowuid` or `/proc/sys/kernel/overflowgid`. So the node
also keeps the owner or the group of its instance when the owner or the group of
`/dev/ptmx` is the overflow ID.

The mounts have these limits:

- **Other devices.** `terrarium jail` mounts only on the paths of the table.
  The read-only mount of `/dev` keeps each other node of that mount in place. A
  rule that grants `w` on a device node of another mount, such as a node
  outside `/dev`, also lets the workload remove or replace that node.
- **Paths without a device node.** `terrarium jail` does not mount on a path of
  the table that is not a character device. Such a path does not exist, or it
  holds another file, such as the symbolic link to `pts/ptmx` that a container
  has on `/dev/ptmx`. The read-only mount of `/dev` keeps the workload from
  creating or replacing the path.
- **Chroot.** `terrarium jail` mounts on the nodes that its root directory
  holds. In a chroot, another file system outside the root directory can hold
  device nodes. A workload that leaves the chroot can replace those nodes.
- **Terminal descriptors.** `terrarium jail` does not open an inherited
  descriptor of `/dev/tty` or `/dev/ptmx` again. A new open of `/dev/tty` opens
  the controlling terminal of the caller at that time, and a new open of
  `/dev/ptmx` allocates a new pseudoterminal. A rule that grants `w` on either
  path lets the workload change the mode and the owner of the node of the host
  through such a descriptor.
- **eCryptfs files.** `abstractions/base` also grants writes on the files that
  the user of the workload owns in the `.Private` directories of eCryptfs under
  `/root` and `/home`. For a root workload, root owns those files.
  `terrarium jail` does not mount on them, so a root workload can remove or
  replace them.

#### Terminals

A workload cannot open the pseudoterminal of another session, such as the
terminal of an SSH login. The profile lets a root workload read each path in
`/dev/pts`, and a read of another session's terminal takes the lines that the
user types there. So `terrarium jail` starts the workload in a mount namespace
of its own and mounts a devpts instance on each mount of a whole devpts
instance, such as `/dev/pts`. The following table lists what the workload finds
for each terminal.

| Terminal                                                                                               | Workload                                                       |
| ------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------- |
| The terminal that the workload inherits                                                                | Stays open, and stays the controlling terminal                 |
| Pseudoterminals of other sessions in `/dev/pts`                                                        | Do not have a path, so an open fails with `ENOENT`             |
| Pseudoterminals that the workload allocates                                                            | Have a path only in the `/dev/pts` of that workload            |
| A pseudoterminal on a mount of its own node, such as `/dev/console` in a container                     | Leads to the null device, so a read does not return input      |
| Other terminals of a host, such as the serial console `/dev/ttyS0` and the virtual console `/dev/tty1` | Keep their device nodes, but the profile does not allow a read |

Container runtimes mount one node of an instance when they bind a
pseudoterminal to `/dev/console`. LXC also binds pseudoterminals to `/dev/tty1`
and the other console devices of a container. `terrarium jail` binds
`/dev/null` over each such mount, so the path leads to the null device for the
workload. The profile does not allow a read of `/dev/console` or of
`/dev/tty1`, as [Devices](#devices) describes. So an open of such a path fails
with `EACCES` unless you add a rule for the path.

LXC binds the multiplexer node `/dev/pts/ptmx` to `/dev/ptmx` as well.
`terrarium jail` binds the multiplexer node of the new instance over that
mount, so the workload allocates its pseudoterminals in its own instance.

Other hosts have a device node on `/dev/ptmx`. `terrarium jail` binds the
multiplexer node of the new instance over that node as well. The workload then
cannot remove the node, as [Device nodes](#device-nodes) describes.

The workload cannot remove these mounts, because the profile denies
`mount` and `umount` and does not grant `sys_admin`. To allocate a
pseudoterminal, the workload needs profile rules that grant `rw` on
`/dev/ptmx` and on the paths in `/dev/pts`.

The profile denies `dac_read_search`, so the workload cannot reach the
terminals of the caller through a file handle. Each descriptor that the
workload inherits, such as the terminal on its standard input, stays on a mount
of the mount namespace of the caller. The inherited descriptors of `/dev/null`,
`/dev/zero`, and `/dev/full` are the exception, because `terrarium jail` opens
them again, as [Device nodes](#device-nodes) describes. With `dac_read_search`,
`open_by_handle_at(2)` opens a directory of the mount of the caller, and a path
from that directory leads to the `/dev/pts` of the caller. Without it, the call
fails with `EPERM`. `dac_override` still lets a root workload read every file
that the file rules of the profile allow.

The mount namespace does not separate one workload from another. The profile
lets workloads trace each other, so a root workload can open the terminal that
another workload inherited through the `/proc/<pid>/fd` directory of that
workload.

The mount namespace changes what `terrarium jail` needs and what the workload
sees:

- **Privileges.** `terrarium jail` exits with an error before it starts the
  workload when it does not hold `CAP_SYS_ADMIN`, or when its root directory
  is not a mount point.
- **Inherited directories.** `terrarium jail` exits with an error when the
  workload inherits an open directory from it. It does the same when its
  working directory is on a devpts mount, is outside its root directory, or no
  longer exists. It also exits with an error when another mount covers the
  working directory. A path relative to such a directory can lead to the
  terminals of the caller.
- **Console.** In a container, `/dev/console` leads to the null device for the
  workload. The profile does not allow an open of `/dev/console`, so the open
  fails with `EACCES`. After you add a rule that allows the open, the path
  opens the null device, which discards each write. `terrarium jail` exits
  with an error when it finds a mount of one pseudoterminal and its `/dev/null`
  is not the null device.
- **Chroot.** `terrarium jail` exits with an error when its mount namespace
  holds a mount of a whole devpts instance or of one pseudoterminal outside its
  root directory. In a chroot, the `/dev/pts` of the host is such a mount. The
  mount does not have a path from the root directory, so `terrarium jail`
  cannot mount on it. The profile grants `sys_chroot`, so a root workload can
  leave a chroot and open the pseudoterminals of that mount. `terrarium jail`
  also exits with an error when a mount outside its root directory is shared or
  a slave. Such a mount receives the mounts of another mount namespace, so a
  devpts instance can appear outside the root directory after the workload
  starts. A container runtime that changes the root directory with
  `pivot_root(2)` removes the mounts of the host from the mount namespace, so
  `terrarium jail` runs in such a container.
- **Owner and group.** Each devpts instance takes the `uid` and `gid` options
  of the mount that it covers. A user namespace might not map that owner or
  group, such as the user namespace that `unshare -r` creates. The instance
  then leaves the option out. So each pseudoterminal that the workload
  allocates takes the owner or the group of the process that allocates it.
  `terrarium jail` exits with an error when the instance shows another owner or
  group than the mount that it covers. That error can occur only in a user
  namespace whose parent is not the initial user namespace.
- **Terminal names.** The inherited terminal does not have a path in the
  `/dev/pts` of the workload. So ttyname(3) fails for it. GNU `tty` reports
  `ttyname error: No such device`, and a program that needs the name of its
  terminal fails. `test -t 0` still succeeds.
- **Later mounts.** The workload does not see a file system that the host
  mounts after `terrarium jail` starts. A file system that the host unmounts
  stays mounted for the workload until the workload exits.

#### Unix sockets

The `terrarium.workload` profile limits the unix sockets that a workload
reaches, because a root process can leave the profile through the socket of a
host service. Through the private socket of systemd or the system D-Bus
socket, a root process can stop `terrarium.service` or start a unit that runs
outside the profile. The Nix daemon treats a root client as a trusted user.
Trusted users can replace the content of a store path that other processes run.
The following table lists what the profile decides for each socket.

| Socket                                                                                                            | Workload                                                 |
| ----------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------- |
| `/run/systemd/private`, `/run/systemd/notify`, `/run/dbus/system_bus_socket`, `/nix/var/nix/daemon-socket/socket` | Cannot connect or send, and the call fails with `EACCES` |
| `/dev/log`, and `dev-log`, `socket`, and `stdout` in `/run/systemd/journal`                                       | Can connect and send, so the workload can write its logs |
| `/run/uuidd/request`                                                                                              | Can connect and send, so libuuid can ask uuidd for UUIDs |
| Sockets that the user of the workload owns in an eCryptfs `.Private` directory                                    | Can connect and send                                     |
| Every other socket path, such as `/run/systemd/journal/io.systemd.journal`                                        | Cannot connect or send, and the call fails with `EACCES` |
| Abstract sockets and unnamed sockets                                                                              | Can connect and send only to processes under the profile |

AppArmor checks a connect or a send to a socket path against the file rules of
the profile, and each needs `w` on the path. The rules of the profile itself do
not grant `w` on a socket path. `abstractions/base` grants `w` on the syslog
socket, on the `dev-log`, `socket`, and `stdout` sockets of the journal, and on
the request socket of uuidd. It also grants `w` on each file that the user of
the workload owns in the `.Private` directories that eCryptfs uses under
`/root` and `/home`. To let the workload reach another socket, add a file rule
that grants `w` on its path.

No other rule grants `w` on a socket path. So the workload cannot reach the
socket of another host service, such as nscd or containerd. Without nscd, glibc
looks up each user, group, and host name inside the process of the workload.

The profile also holds a deny rule on each socket path in the first row of the
table. Deny rules win over allow rules. So those sockets stay closed when you
add a rule that grants `w` on a directory that holds one of them.

An abstract or unnamed socket does not have a path, so the `unix` rules of the
profile decide it. The workload can create a socket pair, and it can listen on
an abstract socket for the other processes under the profile. It cannot
connect or send to an abstract socket of a host process. Processes outside the
profile cannot connect to an abstract socket of the workload.

AppArmor does not check reads and writes on a connected stream socket that the
workload inherits from an unconfined process. Such a socket stays usable, for
example the journal stream that systemd connects to the output of a unit.
Datagram sockets do not get that exception. AppArmor checks each send on a
datagram socket by the rules of the table, also when the workload inherited the
socket. So a send on an inherited datagram socket fails with `EACCES` when an
unconfined process holds the other end of the socket pair. The send also fails
when the unconfined process connected the socket to a path that no rule grants
`w` on.

The kernel checks unix sockets only for a profile of the AppArmor 5.0 ABI, so
the profile declares `abi <abi/5.0>`. A host that does not meet the
requirements behaves as follows:

- **AppArmor before 5.0.** The tools do not ship the ABI file, so
  `apparmor_parser` does not load the profile. `terrarium jail` then refuses
  to start a workload.
- **Linux before 6.17.** The kernel loads the profile but does not check unix
  sockets. So the profile does not keep a root workload from the sockets of
  systemd, D-Bus, and the Nix daemon. `terrarium jail` refuses to start a
  workload on that kernel. Its error names `network_v9/af_unix`, which is the
  AppArmor feature that the kernel does not have.

#### Socket paths

Workloads cannot create, remove, or replace the syslog path `/dev/log` or the
socket paths of journald and uuidd. They also cannot change the mode or the
owner of those paths. `terrarium jail` gives the workload a read-only mount of
each directory in the following table that exists, in the mount namespace of
the workload. The workload sees these mounts in its mount table, such as in the
output of `findmnt`.

| Directory                                                       | Protected paths                                           | Read-only mounts                      |
| --------------------------------------------------------------- | --------------------------------------------------------- | ------------------------------------- |
| `/run/systemd/journal`, and the same directory under `/var/run` | The `dev-log`, `socket`, and `stdout` sockets of journald | The directory and each mount under it |
| `/run/uuidd`, and the same directory under `/var/run`           | The `request` socket of uuidd                             | The directory and each mount under it |
| `/dev`                                                          | `/dev/log`                                                | Only the mount of `/dev`              |

A file rule that grants `w` on a socket path lets a process send to the socket.
It also lets the process remove the path and create it again, and a bind of a
socket creates its path. `abstractions/base` grants `w` on the syslog path and
on the socket paths of journald and uuidd that [Unix sockets](#unix-sockets)
lists. With the rules alone, a root workload removes
`/run/systemd/journal/socket` and binds a socket of its own on that path. Each
unconfined process that then starts to log, such as `sudo` or `sshd`, sends its
messages to the workload. The journal does not receive them.

The kernel refuses to remove, rename, or create an entry of a directory through
a read-only mount. It also refuses to change the mode or the owner of an entry.
Each such call fails with `EROFS`. A connect or a send to a socket does not
write the file system. So the workload still writes its logs and asks uuidd for
UUIDs. Each mount shows the directory of the host, so the workload also finds a
socket that a service creates again while the workload runs.

`/dev` also holds the device nodes and the mounts of other file systems, such
as `/dev/pts` and `/dev/shm`. So `terrarium jail` makes only the mount of `/dev`
read-only, and each mount under `/dev` keeps its flags. The kernel does not
apply the read-only flag of a mount to the open of a device node. So the
workload still writes to each device that the profile allows. On most hosts,
`/dev` is a mount point. When it is not, as in some chroots, `terrarium jail`
first mounts the directory on itself.

The read-only mount of `/dev` protects `/dev/log` on each kind of host in the
following table.

| Host                       | `/dev/log` of the host                                                            | Workload                                                                     |
| -------------------------- | --------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| Runs systemd               | A symbolic link to `/run/systemd/journal/dev-log`                                 | Cannot remove the link or change its owner                                   |
| Runs another syslog daemon | The socket of the daemon, which removes the path and binds it again at each start | Cannot replace the path, also between the removal and the bind of the daemon |
| Has no syslog daemon       | Does not exist                                                                    | Cannot create the path                                                       |

`abstractions/base` grants the same `w` on the paths under `/var/run`. AppArmor
matches a rule against the path of a file without its symbolic links. So
`terrarium jail` mounts on a directory under `/var/run` only when no symbolic
link leads to the directory. On a host that links `/var/run` to `/run`, the
mounts under `/run` cover both paths.

The mounts have these limits:

- **Other sockets.** A rule that grants `w` on a socket path outside these
  directories also lets the workload remove or replace that path.
- **Files in `/dev`.** The workload cannot create, remove, or rename a file of
  the mount of `/dev`, and it cannot write a regular file there. A rule that
  grants `w` on such a path does not change that. The limit does not apply to
  the mounts under `/dev`.
- **Directories that do not exist.** `terrarium jail` does not mount on a
  directory that does not exist when the workload starts. The workload cannot
  create one of the directories, because no rule grants `w` on a directory.
  When the host creates one of the directories while the workload runs, the
  workload can remove or replace the sockets in it.
- **Chroot.** `terrarium jail` mounts on the directories that its root
  directory holds. A workload that leaves a chroot can remove or replace the
  socket paths outside it.
- **Inherited descriptors.** `terrarium jail` does not open inherited
  descriptors again for these paths. A descriptor that the caller opened with
  `O_PATH` can name a socket path or the `/dev/log` link. Through such an
  inherited descriptor, the workload can change the mode and the owner of that
  file.

#### Link-layer sockets

No policy evaluates the frames that a process sends through a link-layer
socket. The kernel transmits those frames on the interface without passing
them through the inet hooks, so the `terrarium` table and the
[guard table](#guard-table) never see them. The following table lists the
socket families that send such frames on an Ethernet interface.

| Family      | Socket        | Frames                                  | Capability to open |
| ----------- | ------------- | --------------------------------------- | ------------------ |
| `AF_PACKET` | Packet socket | Any frame                               | `CAP_NET_RAW`      |
| `AF_XDP`    | XDP socket    | Any frame                               | `CAP_NET_RAW`      |
| `AF_LLC`    | LLC socket    | IEEE 802.2 frames to any MAC address    | `CAP_NET_RAW`      |
| `AF_PPPOX`  | PPPoE socket  | PPPoE session frames to any MAC address | None               |

The `terrarium.workload` profile grants `CAP_NET_RAW` and denies each of these
socket families, so a workload under `terrarium jail` cannot open those
sockets. Tools that need a packet socket, such as `tcpdump` or a DHCP client,
do not work under the profile.

Processes that hold `CAP_NET_RAW` in the network namespace of the VM and run
outside the profile can send any frame past every policy. The root processes of
the VM are such processes. So are the containers that share the network
namespace of the VM (`--network host`), because containerd and Docker give
`CAP_NET_RAW` to each container by default. To keep an untrusted workload from
sending those frames, run it under `terrarium jail`, or run it without
`CAP_NET_RAW`, for example with the `--cap-drop NET_RAW` flag of the container
runtime.

Every process outside the profile can send PPPoE session frames, because PPPoE
sockets do not need a capability. The capability-less user process of
container mode can send them as well, on the interface of the container.

Containers on a bridge network send their frames in their own network
namespaces. Those frames enter the VM on the bridge port of the container. The
`terrarium` table evaluates the IP packets in them like every other forwarded
packet. By default, `br_netfilter` passes an IP packet to the inet hooks only
when the frame carries no VLAN tag and no PPPoE header. The bridge forwards
every other frame at layer 2, so no policy evaluates it.

A bridge with an [uplink](#bridge-table), such as a physical interface, a bond,
or a VLAN device, forwards those frames out of the VM. On such a bridge, a
container that holds `CAP_NET_RAW` can send any non-IP frame, or any frame with
a VLAN tag, out the uplink past every policy. Every process of a container on that bridge can send PPPoE session
frames out the uplink, whatever its capabilities. To keep an untrusted
container from sending frames other than PPPoE out the uplink, run it with
`--cap-drop NET_RAW`.

### IPv6

The entire stack is dual-stack. nftables uses a single inet-family table that
covers both IPv4 and IPv6 (replacing four legacy iptables tables). In daemon
mode, the [bridge table](#bridge-table) holds one more chain. FQDN IP sets
are created in pairs: one `TypeIPAddr` set for A records and one `TypeIP6Addr`
set for AAAA records, both with per-element TTLs. The mangle prerouting chain
has per-AF UDP TPROXY rules for `NFPROTO_IPV4` and `NFPROTO_IPV6`. Policy
routing setup installs a rule and a route for `AF_INET`. On a host with IPv6
enabled, it installs them for `AF_INET6` too. The DNS proxy listens on both
`127.0.0.1:53` and `[::1]:53`. NAT OUTPUT REDIRECT rules intercept port 53 for
both address families, so no `/etc/resolv.conf` modification is needed.

In container mode, each TCP listener of Envoy listens on `127.0.0.1` and on
`[::1]`. The REDIRECT verdict rewrites the destination of a connection to the
loopback address of its address family. So Envoy receives the redirected TCP
of both address families.

Under every policy, the `output` chain accepts the ICMPv6 neighbor discovery
messages that the kernel sends: router solicitations, neighbor solicitations,
and neighbor advertisements. The kernel resolves the link-layer address of each
IPv6 next hop with these messages, and it answers the solicitations of its
neighbors with them. IPv6 on a link fails without them.

Under every policy, the `output` chain also accepts the Multicast Listener
Discovery (MLD) messages that the kernel sends to multicast destinations: MLDv1
listener reports, MLDv1 listener done messages, and MLDv2 listener reports. The
kernel reports each multicast group that it joins with these messages, such as
the solicited-node group of each IPv6 address. Switches that do MLD snooping
forward the neighbor solicitations for an address only to the hosts that
reported its solicited-node group, so IPv6 on their links fails without the
reports.

The `output` chain accepts these messages only when the kernel sends them. The
kernel sends them from its own sockets, which have no owner. It sets the hop
limit of each neighbor discovery message to 255 and the hop limit of each MLD
message to 1. The `kernel_icmpv6` chain accepts a message only when it has no
socket owner and the hop limit of its protocol.

A process that holds `CAP_NET_RAW` can send ICMPv6 of the same types through a
raw socket. The `kernel_icmpv6` chain does not accept those packets, so the
policy decides their verdict, like the verdict of every other ICMPv6 packet of
the process. Under a blocked policy, the firewall drops them. Under a filtered
policy, the firewall accepts them only when a rule of the policy allows them,
such as an `egress` rule with `icmps`. For example, `systemd-networkd` sends
its own router solicitations. In daemon mode, a filtered policy accepts them
only when an `egress` rule allows the `RouterSolicitation` type.

The `egress` and `egressDeny` rules with `icmps` do not apply to the neighbor
discovery messages and the MLD messages of the kernel. In daemon mode, those
rules apply to the ICMPv6 that containers send through the VM.

At startup, init checks whether IPv6 is actually available via
`net.ipv6.conf.all.disable_ipv6`. If the stack appears disabled, IPv6 is
explicitly turned off via sysctl on all interfaces as defense-in-depth. The
`ipv6Disabled` flag is threaded through to the DNS proxy so it skips binding
`[::1]`. The kernel rejects an IPv6 route through an interface on which IPv6 is
disabled. So when the flag is set, policy routing setup installs only the rule
and the route of `AF_INET`. Envoy binds `[::1]` with `IP_FREEBIND`, so its
listeners start on a host whose loopback interface does not hold that address.

A host can disable IPv6 on the loopback interface only, with
`net.ipv6.conf.lo.disable_ipv6`. The loopback interface of such a host does not
hold `[::1]`, and the kernel rejects the IPv6 policy route, which goes through
that interface. The policy then cannot apply to the IPv6 traffic of the other
interfaces. So when IPv6 is available, init sets that sysctl to 0 and logs a
warning. When init cannot write the sysctl, it stops with an error that names
`net.ipv6.conf.lo.disable_ipv6`. Each reload of the daemon runs the same
checks.

### Lifecycle

1. Capture upstream DNS from `/etc/resolv.conf`
2. Generate the Envoy bootstrap, its roots file (if the policy has L7 rules), and the MITM certificates (if L7 rules need MITM)
3. Install CA certificates (if L7 rules need MITM)
4. Apply nftables rules atomically via netlink
5. Set up policy routing for TPROXY (if egress is not blocked)
6. Start DNS proxy (nftables NAT OUTPUT redirects port 53 to loopback)
7. Start Envoy (if egress is not blocked), wait until that Envoy accepts connections
8. Create ready-file if configured (signals all infrastructure is up)
9. Drop privileges, exec user command
10. Forward signals to user command, reap zombies
11. On exit: wait for the last stats events of Envoy (if stats is enabled), drain Envoy, stop DNS proxy, remove policy routes, flush nftables

Init and the daemon generate the Envoy bootstrap on every start, from the
config file as it is at that start. Every start replaces the bootstrap that it
finds, such as the bootstrap of an earlier start or of `terrarium generate`.
Envoy therefore enforces the HTTP rules of the same config file as the
firewall and the DNS proxy.

Init exits with the exit code of the user command. When a signal ends
the user command, init logs the signal and exits with 128 plus the
signal number, as a shell does. For example, init exits with 143 after
SIGTERM ends the user command.

Init and the daemon learn from Envoy itself that it accepts connections.
They add a listener on a Unix domain socket to the Envoy that they
start. That Envoy answers a request there after its other listeners
accept connections.

Each Envoy start gets a directory of its own in `/run/terrarium` for the
socket. Only the user that runs terrarium and the group of Envoy can
open the directory, and terrarium removes the directory when the wait
ends. Init and the daemon create `/run/terrarium` when it does not
exist. When the root file system is read-only, you must mount a writable
file system at `/run/terrarium`.

The wait for the answer ends when Envoy exits. Envoy exits when another
process holds one of its listener ports, and when it rejects its
bootstrap. Init and the daemon then exit with an error that gives the
exit status of Envoy, and they do not wait for `envoy.startupTimeout`.

When Envoy keeps running and does not answer, the wait ends after
`envoy.startupTimeout`, which defaults to 10 seconds. Init and the
daemon then stop Envoy and exit with an error. After either error, init
does not create the ready file.

Init and the daemon create the ready file after every other step of the
start. When they cannot create the file, they stop Envoy and the DNS
proxy. They also remove the policy routes and the nftables rules of
terrarium, and they exit with an error. For example, they cannot create
a file in a directory that does not exist.

A daemon reload that does not complete ends in one of two ways:

- The daemon cannot read or validate the new config. It logs the error
  and reports to systemd that it is ready. It keeps the installed CA
  certificate, the rules, the DNS proxy, and the Envoy of the previous
  config.
- The daemon started to replace the installed CA certificate, the rules,
  the DNS proxy, or Envoy, and one step does not succeed. For example,
  the new Envoy does not answer. The daemon does not report that it is
  ready. It stops the DNS proxy and Envoy and exits with an error, so
  systemd can restart it.

The nftables rules stay in place after that exit. The guard table drops
egress when the rules are missing, so the VM remains fail-closed.

The restarted daemon generates its configs from the config file again,
as every start does. A corrected config file therefore takes effect on
the next restart.

`terrarium daemon reload` makes three checks before it sends the
signal:

- The config parses.
- The daemon runs.
- The daemon wrote the reload status file that this section describes
  below, and the file names the PID of that daemon.

When one of the checks does not pass, the command returns an error and
does not send the signal. A daemon that an older build of terrarium
started writes no status file, so restart the daemon after you upgrade
terrarium. Until that restart, `terrarium daemon reload` and
`systemctl reload terrarium` return an error. The restart generates the
Envoy bootstrap of the new build.

After the signal, the command waits until the daemon finishes the reload
or exits. The command does not limit the time of that wait. It returns
without an error only when the daemon runs the new config. It returns an
error in each of these cases:

- The daemon keeps the previous config. The error includes the reason
  that the daemon logged.
- The reload ends the daemon. The error includes the step that did not
  succeed.
- The daemon exits during the wait for another reason, such as a
  termination signal.

The daemon records the outcome of each reload in a status file, and the
command reads the outcome from that file. The path of the status file is
the path of the PID file with `.reload` at its end, which is
`/run/terrarium/terrarium.pid.reload` by default. When you start the
daemon with `--pid-file`, pass the same value to
`terrarium daemon reload`.

After a reload that ends the daemon, the daemon leaves the status file
in place, so the command can read the step that did not succeed. systemd
removes the `RuntimeDirectory` of a unit when the daemon exits. When
that directory holds the status file, systemd can remove the file before
the command reads the outcome. The error then says only that the daemon
exited, and the log of the daemon names the step.

One case stays open. A process that starts to listen on a listener port
after Envoy binds the port, and before Envoy starts its workers, takes
the port. Envoy then keeps running without that listener and still
answers, so init and the daemon report that they are ready. The interval
lasts a few milliseconds. When the `host` of a `tcpForwards` entry is a
host name, the interval also includes the DNS lookup of that name.
