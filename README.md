# Recon

[![CI](https://github.com/XENON-github/recon/actions/workflows/ci.yml/badge.svg)](https://github.com/XENON-github/recon/actions/workflows/ci.yml)
[![CodeQL](https://github.com/XENON-github/recon/actions/workflows/codeql.yml/badge.svg)](https://github.com/XENON-github/recon/actions/workflows/codeql.yml)
[![License: GPL v3](https://img.shields.io/badge/license-GPLv3-blue.svg)](LICENSE)
![Platform: Linux](https://img.shields.io/badge/platform-linux-lightgrey)
![C++17/20](https://img.shields.io/badge/C%2B%2B-17%20%2F%2020-blue)

**A fast, safe-by-default TCP/UDP port, service and OS scanner in modern C++.** Find what is listening, learn what is behind each port,
and get an honest confidence score for every answer, plus drift detection built for CI.

- **Honest by design.** Every result carries a confidence score, and versions are labelled `reported` (the service claimed it) or `inferred` (a guess). A silent port is `unknown`, never a made-up version.
- **Safe by default.** Conservative rate limits, bounded resource use, hard time budgets, a `--dry-run` preview, a hardened build, and parsers that treat every byte from the network as hostile (fuzzed under sanitizers).
- **Built for automation.** Stable JSON and CSV output, defined exit codes, and `--baseline` drift detection that fails a pipeline when a new port opens.

> **Authorization.** Only scan systems you own or have explicit written permission to test. Defaults are conservative
> (500 probes/s, 128 sockets in flight) and a notice is printed on every run.

**Contents:** [See it in action](#see-it-in-action) · [Install](#install) · [Your first scan](#your-first-scan) · [Everyday commands](#everyday-commands) · [Use it in CI](#use-it-in-ci) · [How it works](#how-it-works) · [Features](#features) · [Testing and quality](#testing-and-quality) · [Documentation](#documentation) · [Known gaps](#known-gaps) · [Roadmap](#roadmap)

## See it in action

https://github.com/user-attachments/assets/0e1231f0-7e5e-40ef-a3a7-7672d5c5637d

Real output from a scan of a local test lab (seven mock services on `127.0.0.1`, the last one deliberately silent):

```text
================================================================================================
TARGET: 127.0.0.1
================================================================================================
PORT       STATE          SERVICE         CONF  VERSION / DETAILS
------------------------------------------------------------------------------------------------
20021/tcp  open           ftp             92    vsftpd 3.0.5
20022/tcp  open           ssh             98    OpenSSH 9.6p1 (protocol 2.0; Ubuntu-3ubuntu13.5)
20025/tcp  open           smtp            92    Postfix
20080/tcp  open           http            95    nginx 1.24.0 (Ubuntu)
20306/tcp  open           mysql           95    MySQL 8.0.36-0ubuntu0.22.04.1
26379/tcp  open           redis           92    Redis 7.0.11
29999/tcp  open           unknown         0     [no banner]

================================================================================================
Scan completed in 2.31s | hosts 1 | probes 7 | open 7 | closed 0 | filtered 0 | retries 0
CPU 0.01s, peak RSS 11.86 MiB
Version column shows what the service reports; confidence < 50 marks port-number guesses (?).
```

Read it left to right: **CONF** is how sure recon is that the service name is right (90+ means the response passed strict protocol validation),
and the last column shows what the service itself reported. The silent port at the bottom is `unknown` with confidence 0, because recon will not guess a version.

<details>
<summary><b>Preview a scan before sending anything</b> (<code>--dry-run</code>)</summary>

```text
Dry run: nothing was sent.
  targets:   256 host(s): 192.168.1.0, 192.168.1.1, 192.168.1.2, 192.168.1.3, 192.168.1.4, ...
  scan:      connect (TCP 68 ports, UDP 0 ports) -> 17408 probes
  detection: on (intensity 5), OS inference off
  pacing:    500 probes/s, 128 in flight, timeout 1500 ms, 1 retries
  estimate:  >= 34.816 s of probing (lower bound; excludes timeouts, retries and service detection)
```

</details>

<details>
<summary><b>Machine-readable output</b> (<code>--json</code>, one port record shown)</summary>

```json
{
  "port": 20022,
  "protocol": "tcp",
  "state": "open",
  "rtt_ms": 0.111,
  "attempts": 1,
  "service": {
    "name": "ssh",
    "product": "OpenSSH",
    "version": "9.6p1",
    "version_quality": "reported",
    "confidence": 98,
    "method": "banner",
    "extra": "protocol 2.0; Ubuntu-3ubuntu13.5",
    "os_hint": "Ubuntu Linux",
    "banner": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5",
    "tls": false
  }
}
```

</details>

<details>
<summary><b>Drift detection</b> (the same lab, compared with an earlier scan that had no Redis; exit code 5)</summary>

```text
================================================================================================
TARGET: 127.0.0.1
================================================================================================
PORT       STATE          SERVICE         CONF  VERSION / DETAILS
------------------------------------------------------------------------------------------------
20021/tcp  open           ftp             92    vsftpd 3.0.5
20022/tcp  open           ssh             98    OpenSSH 9.6p1 (protocol 2.0; Ubuntu-3ubuntu13.5)
20025/tcp  open           smtp            92    Postfix
20080/tcp  open           http            95    nginx 1.24.0 (Ubuntu)
20306/tcp  open           mysql           95    MySQL 8.0.36-0ubuntu0.22.04.1
26379/tcp  open           redis           92    Redis 7.0.11
29999/tcp  open           unknown         0     [no banner]

DRIFT vs baseline baseline.json
  + NEW OPEN   127.0.0.1 26379/tcp (redis)

================================================================================================
Scan completed in 2.31s | hosts 1 | probes 7 | open 7 | closed 0 | filtered 0 | retries 0
CPU 0.01s, peak RSS 12.36 MiB
Version column shows what the service reports; confidence < 50 marks port-number guesses (?).
```

</details>

## Install

Linux only. The default install is per-user (`~/.local`) and needs no `sudo`.

| Method | Command | Needs | Status |
|---|---|---|---|
| **Install script** (recommended) | `./scripts/install.sh` | a C++17 compiler (CMake optional) | Primary |
| Install script, system-wide | `sudo ./scripts/install.sh` | same | Primary |
| Script + missing dependencies | `./scripts/install.sh --install-deps` | asks before using `sudo` for your distro's package manager | Primary |
| CMake | `cmake -S . -B build && cmake --build build -j && sudo cmake --install build` | CMake >= 3.16 | Built by CI (see the badge above) |
| Docker | `docker build -t recon . && docker run --rm --network host recon <target> -pCT` | Docker | Dockerfile provided; not yet published to a registry |

Start with:

```bash
git clone https://github.com/XENON-github/recon.git && cd recon
./scripts/install.sh
recon --version
```

The script builds, runs `recon --version` to verify, warns if the install directory is not on your `PATH`, and installs the man page, manual and shell completions.
Handy flags: `--test` (run the whole test suite first), `--prefix DIR`, `--no-openssl`, `--build-only`, `--uninstall`, `--deps` (print the dependency command for your distro).
OpenSSL (`libssl-dev`) is optional and adds TLS certificate inspection. Uninstall removes only the files the script installed.

**About prebuilt releases.** There is **no published release yet**, so build from source (about a minute). Pushing a version tag (for example `v2.1.0`) runs the release workflow, which builds,
tests and publishes a `.tar.gz` and a `.deb` together with a `SHA256SUMS` file and a build-provenance attestation. Once a release exists you will be able to verify a download with
`sha256sum -c SHA256SUMS` and `gh attestation verify <file> --repo XENON-github/recon`.

## Your first scan

No real target needed: scan a throwaway web server on your own machine (about a minute).

**1. Install** (see above), then confirm it works:

```bash
recon --version
```

**2. Start a test server** in one terminal. It listens on loopback only:

```bash
python3 -m http.server 8000 --bind 127.0.0.1
```

**3. Scan it** from another terminal:

```bash
recon 127.0.0.1 -p 8000
```

You should see something like this (your Python version will differ):

```text
================================================================================================
TARGET: 127.0.0.1
================================================================================================
PORT       STATE          SERVICE         CONF  VERSION / DETAILS
------------------------------------------------------------------------------------------------
8000/tcp   open           http            95    SimpleHTTP 0.6 (Python/3.12.3; title: Directory listing for /)

================================================================================================
Scan completed in 0.30s | hosts 1 | probes 1 | open 1 | closed 0 | filtered 0 | retries 0
CPU 0.00s, peak RSS 12.36 MiB
Version column shows what the service reports; confidence < 50 marks port-number guesses (?).
```

recon connected, saw an HTTP response, and read the `Server` header: **95** confidence that it is `http`, with the product and version *as the server reported them*.

**4. Explore.** The same scan as JSON, and a preview of a bigger scan that sends nothing:

```bash
recon 127.0.0.1 -p 8000 --json
recon 127.0.0.1 -pCT --dry-run
```

No Python? Scan your own machine's common ports instead: `recon localhost -pCT`.
Stop the test server with Ctrl-C when you are done.

## Everyday commands

```bash
recon localhost -pCT                              # common TCP ports + service/version detection
recon 192.168.1.0/24 -pCT --dry-run               # preview: hosts, probe count, time estimate; sends nothing
recon 192.168.1.0/24 -p 22,80,443 --rate 200     # a subnet with a capped rate
recon app.example.lan -A                          # + OS inference
recon app.example.lan --profile stealth           # slow and quiet (20 probes/s, 8 sockets)
sudo recon app.example.lan -sS -pAT               # half-open SYN scan of all ports (or: setcap cap_net_raw+ep)
```

If a service you know is there shows up as `unknown`, it may greet slowly (SSH with reverse-DNS, FTP ident): try `--banner-wait 3000`, or `--intensity 6` for non-standard ports.
Every option is documented in the [manual](docs/MANUAL.md#5-command-reference) and in `recon --help`.

## Use it in CI

Fail the pipeline when something new opens:

```bash
recon prod.example.internal -pCT --json -q -o today.json --baseline last_known_good.json
echo $?        # 0 = no change, 5 = NEW open ports (listed under "drift" in the JSON), 130 = interrupted
```

`scripts/drift_cron.sh` wraps this for scheduled monitoring (the alert repeats until you acknowledge it), and `scripts/cert_expiry.py` warns about expiring TLS certificates.

| Exit code | Meaning |
|---|---|
| 0 | scan completed |
| 1 | open ports found (`--fail-on-open`) |
| 2 | usage error |
| 3 | target could not be resolved or expanded |
| 4 | runtime or I/O error, no raw-socket permission for `-sS`, or every probe errored |
| 5 | new open ports compared with `--baseline` |
| 130 | interrupted; partial results are still written with `status: "cancelled"` |

## How it works

```mermaid
flowchart LR
    A["CLI and options"] --> B["Target resolver"] --> C["Scan orchestrator"]
    C --> D["epoll reactor<br/>(or SYN scanner)"]
    D --> E[("Bounded queue")] --> F["Worker pool<br/>probe engine + matchers"]
    F --> G[("Result store")] --> H["Table / JSON / CSV<br/>+ exit code"]
    I["Baseline and drift"] -.-> H
```

One reactor thread owns all scan sockets. Open ports flow through a bounded queue to a worker pool that identifies the service. Each
service gets a confidence score and a `reported`/`inferred` version quality, and everything a remote host sends is treated as hostile.
The full map (stages, components, files, and the TCP, SYN and UDP flows) is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Features

| Area | What you get |
|---|---|
| **Scanning** | Connect scan (no privileges needed), raw-socket SYN scan, UDP scan. IPv4 and IPv6 targets, hostnames, CIDR ranges and target files. Named profiles: `quick`, `standard`, `full`, `stealth` |
| **Service detection** | 16 protocol parsers (SSH, HTTP/HTTPS, FTP, SMTP, POP3, IMAP, MySQL, PostgreSQL, Redis, SMB, VNC, Telnet, DNS, NTP, NetBIOS, TLS). Handles slow greeters and `tcpwrapped` ports. TLS certificate details in OpenSSL builds |
| **Honest results** | Confidence 0-100 on every service; versions marked `reported` or `inferred`; a silent port stays `unknown` |
| **Safe by default** | Rate-limited (500 probes/s), bounded sockets and memory, hard time budgets, `--dry-run` preview, Ctrl-C returns partial results, hardened build |
| **Output** | Table (colour on a terminal), JSON with a stable schema, CSV that is safe to open in a spreadsheet; report files are created private (`0600`) |
| **Automation** | Defined exit codes, `--fail-on-open`, `--baseline` drift detection, helper scripts for cron jobs and certificate-expiry checks |

## Testing and quality

The numbers below come from full local runs (GCC 13, Linux). The CI badges at the top show the live status on GitHub.

| What is checked | Result | Run it yourself |
|---|---|---|
| Unit and integration tests | 109 tests, all passing | `./scripts/install.sh --build-only --test` or `ctest --test-dir build` |
| End-to-end tests | 21 tests run the real binary against mock services, including real TLS 1.2/1.3 servers | `python3 tests/integration/test_cli.py build/recon` |
| Memory and thread safety | Clean under AddressSanitizer, UBSan and ThreadSanitizer | configure with `-DRECON_SANITIZER="address;undefined"` or `-DRECON_SANITIZER=thread`, then `ctest` |
| Fuzzing | 3 fuzz targets (protocol parsers, JSON, input parsing), 300k inputs each in the last run, no crashes | configure with `-DRECON_BUILD_FUZZERS=ON` |
| Do the tests catch real bugs? | 19 deliberately re-introduced bugs, every one caught by the suite | see rule 1 in [CONTRIBUTING.md](CONTRIBUTING.md) |
| Documentation | Every `recon` command in this README and the manual is executed, every `--help` option must be documented, and sample output must match | `python3 tests/doc_test.py build/recon docs/MANUAL.md man/recon.1` |

*What a "mutation check" is:* break the code on purpose (for example, remove a safety flag) and confirm a test fails. If no test notices, the test suite has a gap, so a new test is written.

### Bugs that tests and fuzzing found

- **SIGPIPE** killed the whole scan when a service reset a connection (exit 141, no output). This was in the original code; it is reproduced, fixed and regression-tested.
- **Endianness:** MySQL packet lengths and SMB2 fields are little-endian; a big-endian reader would have rejected every real MySQL server. Caught by wire-accurate test vectors.
- **`strchr` NUL pitfall:** `strchr(set, '\0')` is non-null, so a NUL byte in a banner counted as a valid version character. Found by the fuzzer, not by hand-written tests.
- **TCP self-connect:** connecting to `127.0.0.1:P` with `P` in the ephemeral range can connect a socket *to itself*, producing phantom "open" ports in full-range loopback sweeps. Reproduced and fixed.
- **Spoofed SYN-ACKs:** the SYN scanner only believes replies that acknowledge its own random sequence number; tested by flooding forged replies at every source port.
- **Output-file hijacking:** `-o` follows no symlinks and creates `0600` files; tested against a planted symlink.

## Security

Recon treats everything a remote host sends as hostile: parsers are bounds-checked pure functions, text is sanitized and length-capped, responses and JSON baselines are size- and depth-limited,
and release builds are hardened (bounds-checked containers, `_FORTIFY_SOURCE`, stack protector, PIE, full RELRO). See [SECURITY.md](SECURITY.md) for the threat model and how to report a vulnerability privately.

## Documentation

| I want to... | Go to |
|---|---|
| Install and run a first scan | [Install](#install) and [Your first scan](#your-first-scan) |
| Look up an option | [Manual: command reference](docs/MANUAL.md#5-command-reference), `recon --help`, or `man recon` |
| Understand what the output means | [Manual: output reference](docs/MANUAL.md#6-output-reference) and [interpreting results](docs/MANUAL.md#10-interpreting-results) |
| Make scans faster, slower or quieter | [Manual: tuning guide](docs/MANUAL.md#9-tuning-guide) |
| Fix an error message or odd result | [Manual: troubleshooting](docs/MANUAL.md#11-troubleshooting) |
| See exactly what recon sends on the network | [Manual: network footprint](docs/MANUAL.md#12-what-recon-sends-on-the-network) |
| Understand how it is built | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Report a security issue | [SECURITY.md](SECURITY.md) |
| Contribute a change | [CONTRIBUTING.md](CONTRIBUTING.md) |
| See what changed between versions | [CHANGELOG.md](CHANGELOG.md) |

The [User Manual](docs/MANUAL.md) is the complete reference. `recon <target> <options> --dry-run` previews any scan without sending a packet.

## Known gaps

- Linux only (`epoll`, raw sockets).
- The SYN scan is IPv4 only, does not parse ICMP unreachables (blocked ports time out and are reported `filtered`), and does not drop capabilities after opening its raw sockets. Prefer `setcap cap_net_raw+ep` to running as root, and never install it setuid.
- IPv6 parsing and CIDR expansion are unit-tested, but IPv6 *networking* was not exercised end to end.
- TLS certificate inspection needs OpenSSL. It compiles cleanly against OpenSSL 3 headers; its end-to-end test (a real TLS server) only runs in builds that include OpenSSL, so check that job in CI.
- SMB2 negotiation is unit-tested against a wire-accurate response but was not checked against a real Windows or Samba server.
- OS detection is evidence aggregation, not fingerprinting (TTL-only evidence is capped at 40-50%); IPv6 hop-limit probing is not implemented.
- UDP closed-port detection depends on ICMP, which Linux rate-limits, so large UDP sweeps under-report `closed`.
- Servers that greet slowly may look silent unless you raise `--banner-wait`.
- Developed and tested against GCC 13. Clang builds are exercised by CI only.

## Roadmap

**In progress**
- Publishing the first tagged release (`.tar.gz` and `.deb` with checksums and provenance).

**Planned (next)**
- ICMP unreachable handling in the SYN scanner, and dropping capabilities after raw-socket setup.
- An external signature database (YAML/JSON), so new probes can be added without recompiling.

**Ideas (not committed)**
- IPv6 SYN scan, an IPv6 end-to-end CI lab, and ICMPv6 OS probing.
- Host discovery (ARP/ICMP/TCP ping) and scan resume.
- Published comparisons against other scanners on real multi-host lab topologies.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md): every behaviour change needs a test you have seen fail, parsers treat input as hostile, and docs are tested.
Please report security issues privately as described in [SECURITY.md](SECURITY.md); other bugs and ideas go to the [issue tracker](https://github.com/XENON-github/recon/issues).

## License

GPL-3.0, see [LICENSE](LICENSE). The optional TLS inspection links OpenSSL; OpenSSL 3.x is Apache-2.0 licensed and compatible with the GPL-3.0.
OpenSSL 1.1.x uses a license that is **not** GPL-compatible without an exception, so build with `--no-openssl` (or `-DRECON_WITH_OPENSSL=OFF`) if you target OpenSSL 1.1.
(This is a general note, not legal advice.)
