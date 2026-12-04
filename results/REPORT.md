# Post-quantum TLS 1.3 handshake report

```
date:     2026-12-04 02:23 UTC
openssl:  OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)
liboqs:   0.16.0   oqs-provider: 0.12.0
cpu:      Intel(R) Xeon(R) Processor @ 2.10GHz
os:       Linux 6.18.44-fc-v1252
```

## Highlights

- Largest server flight: ML-DSA-87 + X25519 + FrodoKEM-640, 29,766 B (23.1x classical).
- X25519 (classical): fits in one round trip with ECDSA P-256, ML-DSA-44, Falcon-512.
- X25519 + ML-KEM-768: fits in one round trip with ECDSA P-256, ML-DSA-44, Falcon-512.
- X25519 + HQC-128: fits in one round trip with ECDSA P-256, Falcon-512.
- X25519 + FrodoKEM-640: fits in one round trip with ECDSA P-256, Falcon-512.
- Resumed handshakes skip the certificate chain, so the server flight depends only on the key exchange (X25519 (classical): 241 B, X25519 + ML-KEM-768: 1,343 B, X25519 + HQC-128: 4,688 B, X25519 + FrodoKEM-640: 10,007 B). Resumption still takes one TLS round trip.

## 1. Does the server's first flight fit in one round trip? (model)

TCP starts with an initial congestion window of 10 segments (RFC 6928), about 14,600 bytes at an MSS of 1460. A TLS 1.3 server sends ServerHello through Finished in one flight; a larger flight waits for ACKs and costs extra round trips. Loopback hides this (64 KB MTU), so this table applies slow start to the measured byte counts: RTTs = 1 (TCP) + 1 (TLS) + extra rounds, plus the measured local time. Loss and delayed ACKs are ignored.

| certificate chain | key exchange          | server first flight (B) | fits 14,600 B window? | RTTs | est. ms @ LAN 1 ms | est. ms @ WAN 50 ms | est. ms @ satellite 600 ms |
|-------------------|-----------------------|-------------------------|-----------------------|------|--------------------|---------------------|----------------------------|
| ECDSA P-256       | X25519 (classical)    | 1,288                   | yes                   | 2    | 3                  | 101                 | 1,201                      |
| ECDSA P-256       | X25519 + ML-KEM-768   | 2,390                   | yes                   | 2    | 3                  | 101                 | 1,201                      |
| ECDSA P-256       | X25519 + HQC-128      | 5,734                   | yes                   | 2    | 15                 | 113                 | 1,213                      |
| ECDSA P-256       | X25519 + FrodoKEM-640 | 11,055                  | yes                   | 2    | 7                  | 105                 | 1,205                      |
| ML-DSA-44         | X25519 (classical)    | 10,819                  | yes                   | 2    | 3                  | 101                 | 1,201                      |
| ML-DSA-44         | X25519 + ML-KEM-768   | 11,921                  | yes                   | 2    | 4                  | 102                 | 1,202                      |
| ML-DSA-44         | X25519 + HQC-128      | 15,266                  | no (+1 RTT)           | 3    | 17                 | 164                 | 1,814                      |
| ML-DSA-44         | X25519 + FrodoKEM-640 | 20,585                  | no (+1 RTT)           | 3    | 8                  | 155                 | 1,805                      |
| ML-DSA-65         | X25519 (classical)    | 14,766                  | no (+1 RTT)           | 3    | 5                  | 152                 | 1,802                      |
| ML-DSA-65         | X25519 + ML-KEM-768   | 15,868                  | no (+1 RTT)           | 3    | 5                  | 152                 | 1,802                      |
| ML-DSA-65         | X25519 + HQC-128      | 19,213                  | no (+1 RTT)           | 3    | 17                 | 164                 | 1,814                      |
| ML-DSA-65         | X25519 + FrodoKEM-640 | 24,532                  | no (+1 RTT)           | 3    | 9                  | 156                 | 1,806                      |
| ML-DSA-87         | X25519 (classical)    | 20,000                  | no (+1 RTT)           | 3    | 5                  | 152                 | 1,802                      |
| ML-DSA-87         | X25519 + ML-KEM-768   | 21,102                  | no (+1 RTT)           | 3    | 5                  | 152                 | 1,802                      |
| ML-DSA-87         | X25519 + HQC-128      | 24,447                  | no (+1 RTT)           | 3    | 17                 | 164                 | 1,814                      |
| ML-DSA-87         | X25519 + FrodoKEM-640 | 29,766                  | no (+1 RTT)           | 3    | 9                  | 156                 | 1,806                      |
| Falcon-512        | X25519 (classical)    | 4,681                   | yes                   | 2    | 5                  | 103                 | 1,203                      |
| Falcon-512        | X25519 + ML-KEM-768   | 5,780                   | yes                   | 2    | 5                  | 103                 | 1,203                      |
| Falcon-512        | X25519 + HQC-128      | 9,126                   | yes                   | 2    | 17                 | 115                 | 1,215                      |
| Falcon-512        | X25519 + FrodoKEM-640 | 14,443                  | yes                   | 2    | 8                  | 106                 | 1,206                      |

## 2. Handshake size and local latency (measured)

Bytes are counted on the client's socket during one handshake. Times are over n=200 fresh connections on localhost. Ratios compare with ECDSA P-256 + X25519 in the same mode. Resumed handshakes use a session ticket (PSK with a fresh key exchange).

| certificate chain | key exchange          | mode    | client sent (B) | server sent (B) | total (B) | bytes vs classical | median ms | p95 ms | time vs classical |
|-------------------|-----------------------|---------|-----------------|-----------------|-----------|--------------------|-----------|--------|-------------------|
| ECDSA P-256       | X25519 (classical)    | full    | 401             | 1288            | 1689      | 1.00x              | 1.064     | 1.462  | 1.00x             |
| ECDSA P-256       | X25519 (classical)    | resumed | 672             | 241             | 913       | 1.00x              | 0.421     | 0.675  | 1.00x             |
| ECDSA P-256       | X25519 + ML-KEM-768   | full    | 1577            | 2390            | 3967      | 2.35x              | 1.205     | 1.710  | 1.13x             |
| ECDSA P-256       | X25519 + ML-KEM-768   | resumed | 1848            | 1343            | 3191      | 3.50x              | 0.710     | 1.130  | 1.69x             |
| ECDSA P-256       | X25519 + HQC-128      | full    | 2634            | 5734            | 8368      | 4.95x              | 13.273    | 17.643 | 12.47x            |
| ECDSA P-256       | X25519 + HQC-128      | resumed | 2905            | 4688            | 7593      | 8.32x              | 12.515    | 16.650 | 29.73x            |
| ECDSA P-256       | X25519 + FrodoKEM-640 | full    | 10009           | 11055           | 21064     | 12.47x             | 4.847     | 6.172  | 4.56x             |
| ECDSA P-256       | X25519 + FrodoKEM-640 | resumed | 10280           | 10007           | 20287     | 22.22x             | 4.501     | 6.343  | 10.69x            |
| ML-DSA-44         | X25519 (classical)    | full    | 401             | 10819           | 11220     | 6.64x              | 1.377     | 2.436  | 1.29x             |
| ML-DSA-44         | X25519 (classical)    | resumed | 672             | 241             | 913       | 1.00x              | 0.577     | 0.794  | 1.37x             |
| ML-DSA-44         | X25519 + ML-KEM-768   | full    | 1577            | 11921           | 13498     | 7.99x              | 2.106     | 3.869  | 1.98x             |
| ML-DSA-44         | X25519 + ML-KEM-768   | resumed | 1848            | 1343            | 3191      | 3.50x              | 0.775     | 1.054  | 1.84x             |
| ML-DSA-44         | X25519 + HQC-128      | full    | 2634            | 15266           | 17900     | 10.60x             | 13.547    | 19.153 | 12.73x            |
| ML-DSA-44         | X25519 + HQC-128      | resumed | 2905            | 4688            | 7593      | 8.32x              | 12.741    | 16.972 | 30.26x            |
| ML-DSA-44         | X25519 + FrodoKEM-640 | full    | 10009           | 20585           | 30594     | 18.11x             | 5.040     | 6.771  | 4.74x             |
| ML-DSA-44         | X25519 + FrodoKEM-640 | resumed | 10280           | 10007           | 20287     | 22.22x             | 4.538     | 5.739  | 10.78x            |
| ML-DSA-65         | X25519 (classical)    | full    | 401             | 14766           | 15167     | 8.98x              | 1.751     | 4.413  | 1.65x             |
| ML-DSA-65         | X25519 (classical)    | resumed | 672             | 241             | 913       | 1.00x              | 0.583     | 1.025  | 1.38x             |
| ML-DSA-65         | X25519 + ML-KEM-768   | full    | 1577            | 15868           | 17445     | 10.33x             | 1.981     | 4.376  | 1.86x             |
| ML-DSA-65         | X25519 + ML-KEM-768   | resumed | 1848            | 1343            | 3191      | 3.50x              | 0.905     | 1.167  | 2.15x             |
| ML-DSA-65         | X25519 + HQC-128      | full    | 2634            | 19213           | 21847     | 12.93x             | 14.081    | 21.007 | 13.23x            |
| ML-DSA-65         | X25519 + HQC-128      | resumed | 2905            | 4688            | 7593      | 8.32x              | 13.894    | 18.847 | 33.00x            |
| ML-DSA-65         | X25519 + FrodoKEM-640 | full    | 10009           | 24532           | 34541     | 20.45x             | 6.301     | 8.978  | 5.92x             |
| ML-DSA-65         | X25519 + FrodoKEM-640 | resumed | 10280           | 10007           | 20287     | 22.22x             | 4.538     | 6.473  | 10.78x            |
| ML-DSA-87         | X25519 (classical)    | full    | 401             | 20000           | 20401     | 12.08x             | 2.050     | 4.093  | 1.93x             |
| ML-DSA-87         | X25519 (classical)    | resumed | 672             | 241             | 913       | 1.00x              | 0.511     | 0.667  | 1.21x             |
| ML-DSA-87         | X25519 + ML-KEM-768   | full    | 1577            | 21102           | 22679     | 13.43x             | 2.459     | 4.134  | 2.31x             |
| ML-DSA-87         | X25519 + ML-KEM-768   | resumed | 1848            | 1343            | 3191      | 3.50x              | 0.682     | 0.920  | 1.62x             |
| ML-DSA-87         | X25519 + HQC-128      | full    | 2634            | 24447           | 27081     | 16.03x             | 13.882    | 18.084 | 13.05x            |
| ML-DSA-87         | X25519 + HQC-128      | resumed | 2905            | 4688            | 7593      | 8.32x              | 12.714    | 16.639 | 30.20x            |
| ML-DSA-87         | X25519 + FrodoKEM-640 | full    | 10009           | 29766           | 39775     | 23.55x             | 5.635     | 8.553  | 5.30x             |
| ML-DSA-87         | X25519 + FrodoKEM-640 | resumed | 10280           | 10007           | 20287     | 22.22x             | 5.360     | 6.867  | 12.73x            |
| Falcon-512        | X25519 (classical)    | full    | 401             | 4681            | 5082      | 3.01x              | 2.848     | 3.849  | 2.68x             |
| Falcon-512        | X25519 (classical)    | resumed | 672             | 241             | 913       | 1.00x              | 0.432     | 0.598  | 1.03x             |
| Falcon-512        | X25519 + ML-KEM-768   | full    | 1577            | 5780            | 7357      | 4.36x              | 2.816     | 3.604  | 2.65x             |
| Falcon-512        | X25519 + ML-KEM-768   | resumed | 1848            | 1343            | 3191      | 3.50x              | 0.688     | 1.052  | 1.63x             |
| Falcon-512        | X25519 + HQC-128      | full    | 2634            | 9126            | 11760     | 6.96x              | 14.520    | 20.623 | 13.65x            |
| Falcon-512        | X25519 + HQC-128      | resumed | 2905            | 4688            | 7593      | 8.32x              | 13.746    | 20.977 | 32.65x            |
| Falcon-512        | X25519 + FrodoKEM-640 | full    | 10009           | 14443           | 24452     | 14.48x             | 6.179     | 8.885  | 5.81x             |
| Falcon-512        | X25519 + FrodoKEM-640 | resumed | 10280           | 10007           | 20287     | 22.22x             | 4.771     | 6.654  | 11.33x            |

## 3. Certificate sizes (DER)

| signature   | leaf (B) | intermediate (B) | chain sent by server (B) |
|-------------|----------|------------------|--------------------------|
| ECDSA P-256 | 468      | 444              | 912                      |
| ML-DSA-44   | 4061     | 4033             | 8094                     |
| ML-DSA-65   | 5590     | 5562             | 11152                    |
| ML-DSA-87   | 7548     | 7520             | 15068                    |
| Falcon-512  | 1872     | 1846             | 3718                     |

## 4. Primitive operations (liboqs)

| algorithm              | operation | mean (µs) | iterations |
|------------------------|-----------|-----------|------------|
| ML-KEM-512             | keygen    | 5.563     | 359549     |
| ML-KEM-512             | encaps    | 6.399     | 312536     |
| ML-KEM-512             | decaps    | 8.163     | 245017     |
| ML-KEM-768             | keygen    | 9.070     | 220504     |
| ML-KEM-768             | encaps    | 9.641     | 207442     |
| ML-KEM-768             | decaps    | 12.386    | 161473     |
| ML-KEM-1024            | keygen    | 12.732    | 157079     |
| ML-KEM-1024            | encaps    | 13.783    | 145102     |
| ML-KEM-1024            | decaps    | 17.570    | 113831     |
| HQC-1                  | keygen    | 1553.270  | 1288       |
| HQC-1                  | encaps    | 3085.918  | 649        |
| HQC-1                  | decaps    | 4672.387  | 429        |
| FrodoKEM-640-SHAKE     | keygen    | 550.878   | 3631       |
| FrodoKEM-640-SHAKE     | encaps    | 630.026   | 3175       |
| FrodoKEM-640-SHAKE     | decaps    | 727.739   | 2749       |
| ML-DSA-44              | keypair   | 18.953    | 105525     |
| ML-DSA-44              | sign      | 70.258    | 28468      |
| ML-DSA-44              | verify    | 20.462    | 97743      |
| ML-DSA-65              | keypair   | 31.323    | 63852      |
| ML-DSA-65              | sign      | 109.951   | 18190      |
| ML-DSA-65              | verify    | 32.341    | 61841      |
| ML-DSA-87              | keypair   | 49.212    | 40641      |
| ML-DSA-87              | sign      | 126.994   | 15749      |
| ML-DSA-87              | verify    | 48.275    | 41430      |
| Falcon-512             | keypair   | 6920.837  | 289        |
| Falcon-512             | sign      | 236.371   | 8462       |
| Falcon-512             | verify    | 48.833    | 40956      |
| SLH_DSA_PURE_SHA2_128F | keypair   | 1267.963  | 1578       |
| SLH_DSA_PURE_SHA2_128F | sign      | 29710.618 | 68         |
| SLH_DSA_PURE_SHA2_128F | verify    | 1634.395  | 1224       |

## Figures

![fig1_round_trip_map](fig1_round_trip_map.png)
![fig2_where_bytes_go](fig2_where_bytes_go.png)
![fig3_rtt_cost](fig3_rtt_cost.png)
![fig4_kex_cost](fig4_kex_cost.png)
![fig5_resumption](fig5_resumption.png)
![handshake_bytes](handshake_bytes.png)
![handshake_latency](handshake_latency.png)
![primitives](primitives.png)
