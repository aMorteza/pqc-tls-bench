# pqc-tls-bench
[![demo](https://github.com/aMorteza/pqc-tls-bench/actions/workflows/demo.yml/badge.svg)](https://github.com/aMorteza/pqc-tls-bench/actions/workflows/demo.yml)
**After you switch TLS to post-quantum cryptography, will a new connection's handshake still finish in one round trip?**

## What this is about

**TLS** is the protocol that encrypts almost all internet traffic: websites (HTTPS), mobile apps,
APIs, email transport and traffic between services in a data center. Every new TLS connection
starts with a **handshake** that does two things before any data flows:

- **Key exchange:** client and server agree on a fresh secret key.
- **Authentication:** the server proves who it is by sending a **certificate chain** (its own
  certificate plus the intermediate certificate that vouches for it) and a **signature**.

**TLS 1.3** (RFC 8446) is the current version, and it is where post-quantum cryptography is being
deployed: browsers, CDNs and major TLS libraries already offer the hybrid X25519 + ML-KEM key
exchange in TLS 1.3, while the IETF has stopped adding features to TLS 1.2. A TLS 1.3 handshake
takes one network **round trip** on top of the one TCP needs to open the connection:

```mermaid
sequenceDiagram
    participant C as Client (browser, app, service)
    participant S as Server
    C->>S: TCP SYN
    S->>C: TCP SYN-ACK
    Note over C,S: round trip 1 opens the TCP connection
    C->>S: ClientHello + key share
    S->>C: ServerHello + key share, certificate chain, signature, Finished
    Note over C,S: round trip 2 is the TLS 1.3 handshake. The server's reply is its "first flight".
    C->>S: Finished + first request (data can flow)
```

This repo focuses on the size of that **server first flight**. A new TCP connection may
send only about **14.6 KB** (10 packets, RFC 6928) before it must stop and wait for the client to
acknowledge them. If the first flight is larger, the handshake needs a third round trip. That adds
the network delay once more to every new connection: about +50 ms across a continent and +600 ms
over a satellite link.

## Background

- **TLS handshakes must move to post-quantum cryptography,** because a future quantum computer
  could break today's key exchanges and signatures. US federal deadlines for high-value systems
  are 2030 for key exchange and 2031 for signatures [4].
- **Pressure increased in late 2026.** New quantum algorithms for the lattice structure behind
  ML-KEM and ML-DSA appeared. Their authors state they are not practical for the standardized
  parameters [1]. Even so, US agencies are calling for faster migration [2, 3], and Germany's BSI
  advises hybrid deployment with non-lattice alternatives ready, such as HQC and FrodoKEM [5]. NIST
  asks organizations to be able to swap algorithms quickly (crypto agility) [6].
- **Post-quantum algorithms are fast but large.** An ML-DSA-44 signature is 2,420 bytes and its
  public key is 1,312 bytes. ECDSA P-256 needs about 64 and 65 bytes. Every certificate in the
  chain carries one of each, so the first flight grows quickly.
- **CPU benchmarks don't show the round-trip cost.** It depends on the bytes, and on the exact
  combination of certificate algorithm, key exchange and the fallback you might be forced into.

**Key terms:** a *key share* is the key-exchange data each side sends in its hello message. A
*hybrid key exchange* combines a classical algorithm (X25519) with a post-quantum
one, so an attacker must break both. *Resumption* reconnects using a ticket from an earlier
session, which skips the certificate chain. *RTT* (round-trip time) is the time for a message to
reach the other side and come back.

## The question

For each certificate chain (ECDSA, ML-DSA-44/65/87, Falcon-512) and each key exchange (classical
X25519, or X25519 combined with ML-KEM-768, HQC-128 or FrodoKEM-640), this repo asks:

1. How many bytes does the server send in its first flight?
2. Does that fit in TCP's initial window?
3. If not, what does the extra round trip cost in time?
4. How much does session resumption recover?

## Short answer

- **ML-KEM is cheap:** about 2.3 KB and 0.1 ms of compute per handshake, and it stays within one
  round trip. Chrome measured about a 4% handshake-time increase in the field [9].
- **The certificate chain decides the round-trip count.** An ML-DSA-44 chain fits in one round
  trip with ML-KEM. An ML-DSA-65 chain needs an extra round trip with every key exchange tested.
- **Fallbacks are costly.** Switching ML-KEM to HQC or FrodoKEM pushes even an ML-DSA-44
  handshake past the window.
- **Resumption skips the chain** but still costs one round trip and a fresh key share.

## What the repo does

It is an independent, personal research project, meant to help engineers and architects
who run production TLS (web servers, load balancers, CDNs, service-to-service traffic) plan their
post-quantum migration with measured numbers, not estimates. One command builds everything from
open-source code (OpenSSL, Open Quantum Safe) and runs the full matrix: 5 certificate chains ×
4 key exchanges × full and resumed handshakes. It writes the tables and figures shown below to
[`results/`](results/).

## The answer in one picture

![Does the server's first flight fit in one round trip?](results/fig1_round_trip_map.png)

Each cell is the server's first flight in a full TLS 1.3 handshake, with the server sending a
leaf + intermediate certificate chain. **Green** fits in TCP's initial window (14,600 B), so the
handshake completes in one TLS round trip. **Red** doesn't, and costs one extra round trip on a
real network. ML-KEM keeps ML-DSA-44 green. Switching to a fallback key exchange (HQC or
FrodoKEM) turns it red.

## Findings

### 1. ML-KEM is cheap. The fallback key exchanges are not.

![Cost of each key exchange](results/fig4_kex_cost.png)

With the certificate chain held fixed, adding ML-KEM-768 to X25519 costs about 2.3 KB on the wire
and 0.1 ms of compute. That is small, but not zero: in the field, Chrome measured about a 4%
handshake slowdown from these bytes [9]. HQC-128 costs about 3× those bytes (consistent with
Cloudflare's estimate of about 7 kB for HQC-1 [9]) and 12 ms of compute in this build. FrodoKEM-640
costs more than 8× the bytes. If ML-KEM ever has to be replaced, the replacement will cost more.

### 2. The certificate chain is the biggest cost.

![Where the server's bytes come from](results/fig2_where_bytes_go.png)

An ML-DSA-65 chain alone is 11.2 KB, and its CertificateVerify signature adds another 3.3 KB.
That is enough to cross the window before any post-quantum key share is added. The fallback key
shares are large too: about 4.5 KB for HQC and 9.8 KB for FrodoKEM, against about 1.1 KB for
ML-KEM. Falcon-512 has the smallest post-quantum chain (3.7 KB), but its standard (FN-DSA, FIPS 206)
is still a draft.

### 3. Above 14.6 KB, you pay a full round trip.

![Cost of crossing the window](results/fig3_rtt_cost.png)

In the model, the extra round trip costs 50 ms on a cross-country link and 600 ms on a satellite
link: a 1.2 s handshake becomes 1.8 s. The extra local computation, measured in milliseconds, barely shows
next to that.

### 4. Resumption removes the chain, not the key share.

![Full vs resumed handshakes](results/fig5_resumption.png)

Session resumption drops the server's bytes back under the window in every case, because the
chain is not resent. It still takes one round trip, and it still carries a fresh key share: 241 B
classical, 1.3 KB ML-KEM, 4.7 KB HQC, 10 KB FrodoKEM.

All numbers come from [results/REPORT.md](results/REPORT.md), which has the full tables: bytes in
both directions, median/p95 latency, certificate sizes and primitive timings. They were measured on
a 2-core Xeon VM with OpenSSL 3.5.10, liboqs 0.16.0 and oqs-provider 0.12.0.

## What this means for deployments

- **Budget the first flight, not just CPU.** Add up chain + signature + key share for your current
  configuration and for every fallback you might switch to, and keep the total under the initial
  window.
- **Keep chains short.** Send only what clients need, and follow the standards that shrink chains:
  certificate compression (RFC 8879) and Merkle Tree Certificates [7].
- **Use resumption and connection reuse** on high-latency paths.
- **Test your fallback before you need it.** Moving from ML-KEM to HQC or FrodoKEM changes more on
  the wire than moving from classical to ML-KEM did.

## Quick start

```bash
git clone https://github.com/aMorteza/pqc-tls-bench.git && cd pqc-tls-bench
./demo.sh --build-openssl      # ~15 min the first time; later runs reuse the build
```

Everything is built into `./deps`; nothing is installed system-wide.

| Command | What it does |
|---|---|
| `./demo.sh --build-openssl` | Full matrix. Builds OpenSSL 3.5, which is needed for post-quantum certificates in TLS. |
| `./demo.sh` | Uses the system OpenSSL. Below 3.2 (e.g. Ubuntu 24.04's 3.0), only ECDSA chains are tested. |
| `./demo.sh --quick` | 50 handshakes per configuration instead of 200. |
| `N=500 ./scripts/handshake.sh` | Rerun only the handshake matrix, with more samples. |
| `GROUPS_TO_TEST="X25519MLKEM768 x25519_hqc1" ./scripts/handshake.sh` | Choose the key exchanges. |

**Requirements:** Linux or WSL with `git`, `cmake`, `ninja`, a C compiler, Python 3 and
`matplotlib`:

```bash
sudo apt-get install -y git cmake ninja-build build-essential python3-matplotlib
```

Without `--build-openssl` you also need `libssl-dev`. macOS should work with `--build-openssl`
after `brew install cmake ninja`, but this has not been tested.

## How it works

1. **Primitives** (`scripts/bench_primitives.sh`): liboqs timings for ML-KEM, HQC, FrodoKEM,
   ML-DSA, Falcon and SLH-DSA.
2. **Handshakes** (`scripts/handshake.sh`, `src/hsbench.c`). Each signature algorithm gets its own
   root → intermediate → leaf PKI, and the server sends leaf + intermediate. `hsbench` is a small
   C client: it opens fresh TCP connections, performs full handshakes (or resumed ones with `-r`),
   and records the handshake time and the exact bytes sent and received on the socket.
3. **Round-trip model** (`scripts/report.py`). Loopback has a 64 KB MTU, so local runs never hit
   TCP's initial window. The report applies RFC 6928 slow start (10 segments × 1,460 B, window
   doubling each round) to the measured server bytes. Estimated time = (1 TCP + 1 TLS + extra
   rounds) × RTT + measured local time.

## Limitations

- **The round-trip model is a lower bound.** Cloudflare's 2021 experiment found that extra bytes
  slow handshakes even before the window is full. With an initial window of 30 packets, 35 kB of
  extra data still made the median handshake 40% slower [10].
- **These handshakes are smaller than real web handshakes.** A typical web handshake carries
  5 signatures and 2 public keys, including two certificate-transparency signatures (SCTs) [9].
  This repo sends 3 signatures and 2 public keys (leaf, intermediate, handshake signature). With
  ML-DSA-44, the two SCTs alone would add about 4.8 KB.
- **Middlebox failures are not tested.** Cloudflare and Chrome saw real clients and middleboxes
  fail on ClientHellos split across packets and on certificate chains above about 10 kB [9, 10].
- Latency is measured on localhost. The per-RTT columns are a model, not network emulation; they
  ignore loss, delayed ACKs and pacing. To check them on a real path, run the server and
  `hsbench` on two machines, or add delay with `tc netem`.
- The window boundary is sharp and deployment-specific. With TCP timestamps the MSS is often
  1,448 B (window 14,480 B), and some servers and CDNs use larger initial windows. Rows close to
  the line (ML-DSA-65 + X25519, Falcon-512 + FrodoKEM) can change sides.
- HQC comes from liboqs 0.16, which implements the August 2025 HQC specification. Version 5.1
  (November 2026) adjusts some parameters [8]. HQC's local timings reflect this implementation and
  may improve.
- SLH-DSA (hash-based) certificates are not tested in TLS because OpenSSL 3.5 disables them there.
  Its primitive timings are included.
- Post-quantum algorithms come from oqs-provider (liboqs), even where OpenSSL 3.5 has native
  ML-KEM/ML-DSA. This is a performance study, not a security evaluation.

## Related work

This repo builds on earlier measurements. In 2021, Cloudflare inflated certificate chains on
about a million real connections. They found both a gradual slowdown with every extra kilobyte
and a "wall" at the initial window, and set a target of 9 kB for all post-quantum signatures and
keys in a handshake [10]. Their 2025 update estimates that a drop-in ML-DSA-44 migration adds about
15 kB per web handshake, and reviews field data on resumption and protocol ossification [9].
Merkle Tree Certificates aim to shrink the handshake to one signature, one public key and a short
inclusion proof [7, 11]. Academic work has measured post-quantum TLS 1.3 authentication [12] and
its effect on time-to-last-byte for data-heavy connections [13].

What this repo adds is a small benchmark of the current standards that anyone can rerun with one
command. It includes the non-lattice fallbacks (HQC, FrodoKEM) that recent guidance asks
organizations to keep ready, and it reports exact bytes per handshake for each combination.

## Repository layout

```
demo.sh                     one command: build, benchmark, report
src/hsbench.c               TLS 1.3 handshake client (latency + bytes, full or resumed)
scripts/build.sh            builds OpenSSL (optional), liboqs, oqs-provider, hsbench into deps/
scripts/bench_primitives.sh primitive timings
scripts/handshake.sh        PKI generation, test server, handshake matrix
scripts/report.py           tables, round-trip model, figures -> results/
results/                    sample results (CSV, REPORT.md, PNG)
```

## References

1. Anthropic, "Galactic quasi-polynomial quantum algorithms for integral and module lattices," November 2026.
2. ONCD, NSA and CISA, "Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities," December 2, 2026.
3. NSA, "NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems," press release, December 2, 2026.
4. Executive Order 14412, "Securing the Nation Against Advanced Cryptographic Attacks," [91 FR 38483](https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks), June 2026.
5. BSI, "Notes on recent developments concerning Classic McEliece," September 29, 2026.
6. NIST CSWP 39-upd1, "Considerations for Achieving Crypto Agility," [doi:10.6028/NIST.CSWP.39-upd1](https://doi.org/10.6028/NIST.CSWP.39-upd1), June 2026. See also NIST IR 8547, [doi:10.6028/NIST.IR.8547](https://doi.org/10.6028/NIST.IR.8547).
7. D. Benjamin et al., "Merkle Tree Certificates," [draft-ietf-plants-merkle-tree-certs](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/), work in progress.
8. HQC team, "Hamming Quasi-Cyclic (HQC)," specification v5.1, [pqc-hqc.org](https://pqc-hqc.org), November 2026.

9. B. Westerbaan, "State of the post-quantum Internet in 2025," Cloudflare blog, October 28, 2025.
10. B. Westerbaan, "Sizing Up Post-Quantum Signatures," Cloudflare blog, November 8, 2021.
11. L. Valenta, C. Patton, V. Gonçalves and B. Westerbaan, "Keeping the Internet fast and secure: introducing Merkle Tree Certificates," Cloudflare blog, October 28, 2025.

12. D. Sikeridis, P. Kampanakis and M. Devetsikiotis, "Post-Quantum Authentication in TLS 1.3: A Performance Study," NDSS 2020.
13. P. Kampanakis, "The impact of data-heavy, post-quantum TLS 1.3 on the Time-To-Last-Byte of real-world connections," NIST 5th PQC Standardization Conference, 2024.

Standards: FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), draft FIPS 206 (FN-DSA);
RFC 6928 (initial window); RFC 8879 (certificate compression). Software:
[Open Quantum Safe](https://openquantumsafe.org/) and [OpenSSL](https://www.openssl.org/).

## About

This is an independent, personal research project by Amirhosein Morteza. It is not affiliated
with, sponsored by or endorsed by any employer or organization. It uses only public standards,
open-source software and measurements produced by the code in this repository. Issues and pull
requests are welcome.

## License

MIT. See [LICENSE](LICENSE).
