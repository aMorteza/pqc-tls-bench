#!/usr/bin/env python3
"""Turn results/*.csv into a terminal summary, results/REPORT.md and figures."""
import csv
import sys
from pathlib import Path

RESULTS = Path(__file__).resolve().parent.parent / "results"

MSS = 1460       # typical Ethernet TCP payload per segment
INITCWND = 10    # RFC 6928 initial congestion window, in segments
WINDOW = INITCWND * MSS
RTT_PROFILES = {"LAN 1 ms": 1, "WAN 50 ms": 50, "satellite 600 ms": 600}

SIG_NAMES = {"ecdsa_p256": "ECDSA P-256", "mldsa44": "ML-DSA-44", "mldsa65": "ML-DSA-65",
             "mldsa87": "ML-DSA-87", "falcon512": "Falcon-512"}
GROUP_NAMES = {"x25519": "X25519 (classical)", "x25519mlkem768": "X25519 + ML-KEM-768",
               "mlkem768": "ML-KEM-768", "x25519_hqc1": "X25519 + HQC-128",
               "x25519_frodo640shake": "X25519 + FrodoKEM-640"}


def sig(r):
    return SIG_NAMES.get(r["signature"], r["signature"])


def grp(r):
    return GROUP_NAMES.get(r["group"].lower(), r["group"])


def extra_rtts(segments):
    """Slow-start rounds beyond the first: the window doubles each round."""
    sent, window, rounds = 0, INITCWND, 0
    while sent < segments:
        sent += window
        window *= 2
        rounds += 1
    return max(0, rounds - 1)


def flight_extra(r):
    return extra_rtts(-(-int(r["client_recv_B"]) // MSS))


def read(name):
    p = RESULTS / name
    if not p.exists():
        return []
    with p.open() as f:
        return list(csv.DictReader(f))


def table(headers, rows):
    """Markdown table that also reads well in a terminal."""
    rows = [[str(x) for x in r] for r in rows]
    widths = [max(len(x) for x in col) for col in zip(headers, *rows)]
    fmt = "| " + " | ".join(f"{{:<{w}}}" for w in widths) + " |"
    lines = [fmt.format(*headers), "|" + "|".join("-" * (w + 2) for w in widths) + "|"]
    lines += [fmt.format(*r) for r in rows]
    return "\n".join(lines)


def main():
    env = (RESULTS / "env.txt").read_text().strip() if (RESULTS / "env.txt").exists() else ""
    prims, certs, hs = read("primitives.csv"), read("certs.csv"), read("handshakes.csv")
    full = [r for r in hs if r["mode"] == "full"]
    res = [r for r in hs if r["mode"] == "resumed"]
    out = ["# Post-quantum TLS 1.3 handshake report", ""]
    if env:
        out += ["```", env, "```", ""]

    if full:
        out += ["## Highlights", ""] + highlights(full, res) + [""]

        frow = []
        for r in full:
            extra = flight_extra(r)
            rtts = 2 + extra  # TCP handshake + TLS 1.3 handshake + slow-start rounds
            local = float(r["median_ms"])
            frow.append([sig(r), grp(r), f"{int(r['client_recv_B']):,}",
                         "yes" if extra == 0 else f"no (+{extra} RTT)", rtts]
                        + [f"{rtts * rtt + local:,.0f}" for rtt in RTT_PROFILES.values()])
        hdr = ["certificate chain", "key exchange", "server first flight (B)",
               f"fits {WINDOW:,} B window?", "RTTs"]
        hdr += [f"est. ms @ {name}" for name in RTT_PROFILES]
        out += ["## 1. Does the server's first flight fit in one round trip? (model)", "",
                f"TCP starts with an initial congestion window of {INITCWND} segments "
                f"(RFC 6928), about {WINDOW:,} bytes at an MSS of {MSS}. A TLS 1.3 server sends "
                "ServerHello through Finished in one flight; a larger flight waits for ACKs and "
                "costs extra round trips. Loopback hides this (64 KB MTU), so this table applies "
                "slow start to the measured byte counts: RTTs = 1 (TCP) + 1 (TLS) + extra rounds, "
                "plus the measured local time. Loss and delayed ACKs are ignored.", "",
                table(hdr, frow), ""]

    if hs:
        ref = {m: next((r for r in hs if r["mode"] == m and r["signature"] == "ecdsa_p256"
                        and r["group"].lower() == "x25519"), None) for m in ("full", "resumed")}
        rows = []
        for r in hs:
            total = int(r["client_sent_B"]) + int(r["client_recv_B"])
            b = ref[r["mode"]]
            rb = rt = "-"
            if b:
                rb = f"{total / (int(b['client_sent_B']) + int(b['client_recv_B'])):.2f}x"
                rt = f"{float(r['median_ms']) / float(b['median_ms']):.2f}x"
            rows.append([sig(r), grp(r), r["mode"], r["client_sent_B"], r["client_recv_B"],
                         total, rb, r["median_ms"], r["p95_ms"], rt])
        out += ["## 2. Handshake size and local latency (measured)", "",
                "Bytes are counted on the client's socket during one handshake. Times are over "
                f"n={hs[0]['n']} fresh connections on localhost. Ratios compare with ECDSA P-256 + "
                "X25519 in the same mode. Resumed handshakes use a session ticket (PSK with a "
                "fresh key exchange).", "",
                table(["certificate chain", "key exchange", "mode", "client sent (B)",
                       "server sent (B)", "total (B)", "bytes vs classical", "median ms",
                       "p95 ms", "time vs classical"], rows), ""]

    if certs:
        out += ["## 3. Certificate sizes (DER)", "",
                table(["signature", "leaf (B)", "intermediate (B)", "chain sent by server (B)"],
                      [[SIG_NAMES.get(c["signature"], c["signature"]), c["leaf_cert_B"],
                        c["intermediate_cert_B"], c["chain_sent_B"]] for c in certs]), ""]

    if prims:
        out += ["## 4. Primitive operations (liboqs)", "",
                table(["algorithm", "operation", "mean (µs)", "iterations"],
                      [[p["algorithm"], p["operation"], p["mean_us"], p["iterations"]]
                       for p in prims]), ""]

    figs = make_readme_figures(hs, certs) + make_figures(full, prims)
    if figs:
        out += ["## Figures", ""] + [f"![{f.stem}]({f.name})" for f in figs] + [""]

    report = "\n".join(out)
    (RESULTS / "REPORT.md").write_text(report)
    print(report)
    print(f"\nSaved {RESULTS / 'REPORT.md'}" + (f" and {len(figs)} figure(s)" if figs else ""))


def highlights(full, res):
    lines = []
    base = next((r for r in full if r["signature"] == "ecdsa_p256"
                 and r["group"].lower() == "x25519"), None)
    big = max(full, key=lambda r: int(r["client_recv_B"]))
    if base:
        lines.append(f"- Largest server flight: {sig(big)} + {grp(big)}, "
                     f"{int(big['client_recv_B']):,} B "
                     f"({int(big['client_recv_B']) / int(base['client_recv_B']):.1f}x classical).")
    by_group = {}
    for r in full:
        by_group.setdefault(grp(r), []).append(r)
    for g, rs in by_group.items():
        fits = [sig(r) for r in rs if flight_extra(r) == 0]
        lines.append(f"- {g}: fits in one round trip with "
                     + (", ".join(fits) if fits else "no tested certificate chain") + ".")
    if res:
        per = {}
        for r in res:
            per[grp(r)] = max(per.get(grp(r), 0), int(r["client_recv_B"]))
        lines.append("- Resumed handshakes skip the certificate chain, so the server flight depends "
                     "only on the key exchange (" + ", ".join(f"{g}: {b:,} B" for g, b in per.items())
                     + "). Resumption still takes one TLS round trip.")
    return lines


def make_figures(full, prims):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("(matplotlib not installed: skipping figures; pip install matplotlib)",
              file=sys.stderr)
        return []
    figs = []
    colors = ["#8C8C8C", "#4C72B0", "#DD8452", "#55A868", "#C44E52"]

    def grouped(metric, ylabel, title, fname, line=None):
        sigs = list(dict.fromkeys(sig(r) for r in full))
        groups = list(dict.fromkeys(grp(r) for r in full))
        w = 0.8 / len(groups)
        fig, ax = plt.subplots(figsize=(max(7, 1.6 * len(sigs)), 4.5))
        for i, g in enumerate(groups):
            vals = [next((metric(r) for r in full if sig(r) == s and grp(r) == g), 0)
                    for s in sigs]
            xs = [k + (i - (len(groups) - 1) / 2) * w for k in range(len(sigs))]
            ax.bar(xs, vals, width=w, label=g, color=colors[i % len(colors)])
        if line:
            ax.axhline(line[0], color="red", linestyle="--", linewidth=1, label=line[1])
        top = max(metric(r) for r in full)
        if line:
            top = max(top, line[0])
        ax.set_ylim(0, top * 1.4)  # headroom so the legend never covers a bar
        ax.set_xticks(range(len(sigs)))
        ax.set_xticklabels(sigs)
        ax.set_xlabel("certificate chain (leaf + intermediate)")
        ax.set_ylabel(ylabel)
        ax.set_title(title)
        ax.legend(fontsize=8, ncol=2, loc="upper left")
        fig.tight_layout()
        p = RESULTS / fname
        fig.savefig(p, dpi=150)
        plt.close(fig)
        figs.append(p)

    if full:
        grouped(lambda r: int(r["client_recv_B"]), "server first flight (bytes)",
                "Server first flight of a full TLS 1.3 handshake", "handshake_bytes.png",
                (WINDOW, f"TCP initial window ({WINDOW:,} B): above this, +1 round trip"))
        grouped(lambda r: float(r["median_ms"]), "median handshake time (ms, localhost)",
                "Full TLS 1.3 handshake time on localhost", "handshake_latency.png")
    if prims:
        labels = [f"{p['algorithm']}\n{p['operation']}" for p in prims]
        vals = [float(p["mean_us"]) for p in prims]
        fig, ax = plt.subplots(figsize=(max(7, 0.42 * len(prims)), 4.5))
        ax.bar(labels, vals, color="#8172B2")
        ax.set_yscale("log")
        ax.set_ylabel("mean time (µs, log scale)")
        ax.set_title("Post-quantum primitive cost (liboqs)")
        ax.tick_params(axis="x", labelsize=6, rotation=60)
        fig.tight_layout()
        p = RESULTS / "primitives.png"
        fig.savefig(p, dpi=150)
        plt.close(fig)
        figs.append(p)
    return figs


def make_readme_figures(hs, certs):
    """One figure per headline finding; embedded in README.md."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        from matplotlib.colors import ListedColormap
    except ImportError:
        return []
    full = {(r["signature"], r["group"].lower()): r for r in hs if r["mode"] == "full"}
    resumed = {(r["signature"], r["group"].lower()): r for r in hs if r["mode"] == "resumed"}
    chain = {c["signature"]: int(c["chain_sent_B"]) for c in certs}
    sigs = [s for s in SIG_NAMES if any(k[0] == s for k in full)]
    groups = [g for g in GROUP_NAMES if any(k[1] == g for k in full)]
    if not full or "x25519" not in groups:
        return []
    flight = lambda s, g: int(full[(s, g)]["client_recv_B"])
    figs = []
    plt.rcParams.update({"font.size": 10, "axes.spines.top": False, "axes.spines.right": False})
    GREEN, AMBER, RED, GREY = "#2E9E5B", "#F2B134", "#D64545", "#9A9A9A"
    KCOL = {"x25519": GREY, "x25519mlkem768": "#4C72B0", "mlkem768": "#4C72B0",
            "x25519_hqc1": "#DD8452", "x25519_frodo640shake": "#55A868"}

    def save(fig, name):
        fig.tight_layout()
        path = RESULTS / name
        fig.savefig(path, dpi=160)
        plt.close(fig)
        figs.append(path)

    # Fig 1: the answer in one picture (fits / does not fit the initial window)
    fig, ax = plt.subplots(figsize=(1.9 * len(groups) + 2.2, 0.75 * len(sigs) + 1.6))
    status = [[0 if flight(s, g) <= 0.95 * WINDOW else 1 if flight(s, g) <= WINDOW else 2
               for g in groups] for s in sigs]
    ax.imshow(status, cmap=ListedColormap([GREEN, AMBER, RED]), vmin=0, vmax=2, aspect="auto")
    for i, s in enumerate(sigs):
        for j, g in enumerate(groups):
            b = flight(s, g)
            tag = ["1 round trip", "1 round trip (barely)", "+1 round trip"][status[i][j]]
            ax.text(j, i, f"{b:,} B\n{tag}", ha="center", va="center", fontsize=8.5,
                    color="black" if status[i][j] == 1 else "white", fontweight="bold")
    ax.set_xticks(range(len(groups)))
    ax.set_xticklabels([GROUP_NAMES[g].replace(" + ", " +\n") for g in groups])
    ax.set_yticks(range(len(sigs)))
    ax.set_yticklabels([SIG_NAMES[s] for s in sigs])
    ax.set_xlabel("key exchange")
    ax.set_ylabel("certificate chain (leaf + intermediate)")
    ax.set_title(f"Server's first flight vs. TCP's initial window ({WINDOW:,} B)", fontweight="bold")
    for side in ax.spines.values():
        side.set_visible(False)
    ax.tick_params(length=0)
    save(fig, "fig1_round_trip_map.png")

    # Fig 2: where the bytes come from (chain vs signature/framing vs key share)
    picks = [(s, "x25519mlkem768") for s in sigs if (s, "x25519mlkem768") in full]
    picks = [("ecdsa_p256", "x25519")] + picks
    picks += [("mldsa44", g) for g in ("x25519_hqc1", "x25519_frodo640shake") if ("mldsa44", g) in full]
    labels, parts = [], []
    for s, g in picks:
        total = flight(s, g)
        kshare = total - flight(s, "x25519") + 32  # increase over X25519, plus X25519's 32 B
        ch = chain.get(s, 0)
        parts.append((ch, kshare, max(0, total - ch - kshare)))
        labels.append(f"{SIG_NAMES[s]}  |  {GROUP_NAMES[g]}")
    fig, ax = plt.subplots(figsize=(9.5, 0.5 * len(picks) + 1.6))
    y = list(range(len(picks)))[::-1]
    left = [0] * len(picks)
    for k, (name, col) in enumerate([("certificate chain", "#7B5EA7"),
                                     ("server key share", "#4C9BE8"),
                                     ("CertificateVerify signature + TLS framing", "#C9C9C9")]):
        vals = [p[k] for p in parts]
        ax.barh(y, vals, left=left, color=col, label=name)
        left = [a + b for a, b in zip(left, vals)]
    ax.axvline(WINDOW, color=RED, linestyle="--", linewidth=1.5)
    ax.text(WINDOW, len(picks) - 0.35, f" initial window {WINDOW:,} B", color=RED, fontsize=8.5,
            va="bottom")
    for yi, tot in zip(y, left):
        ax.text(tot + 250, yi, f"{tot:,} B", va="center", fontsize=8.5)
    ax.set_yticks(y)
    ax.set_yticklabels(labels, fontsize=8.5)
    ax.set_xlabel("bytes the server sends in its first flight")
    ax.set_xlim(0, max(left) * 1.18)
    ax.set_title("Where the server's bytes come from", fontweight="bold")
    ax.legend(loc="upper center", bbox_to_anchor=(0.45, -0.13), ncol=3, fontsize=8.5,
              frameon=False)
    save(fig, "fig2_where_bytes_go.png")

    # Fig 3: what crossing the window costs as the RTT grows (model)
    cfgs = [("ecdsa_p256", "x25519"), ("mldsa44", "x25519mlkem768"), ("falcon512", "x25519mlkem768"),
            ("mldsa65", "x25519mlkem768"), ("mldsa44", "x25519_hqc1"),
            ("mldsa44", "x25519_frodo640shake")]
    cfgs = [c for c in cfgs if c in full]
    fits = [c for c in cfgs if flight_extra(full[c]) == 0]
    over = [c for c in cfgs if flight_extra(full[c]) > 0]
    if fits and over:
        rtts = list(range(0, 601, 10))
        est = lambda c, t: ((2 + flight_extra(full[c])) * t + float(full[c]["median_ms"])) / 1000
        lo = [max(est(c, t) for c in fits) for t in rtts]
        hi = [min(est(c, t) for c in over) for t in rtts]
        name = lambda c: f"{SIG_NAMES[c[0]]} + {GROUP_NAMES[c[1]].replace('X25519 + ', '')}"
        fig, ax = plt.subplots(figsize=(9, 4.8))
        ax.plot(rtts, lo, color=GREEN, linewidth=2.5,
                label="fits the window, 2 RTTs:  " + ", ".join(name(c) for c in fits))
        ax.plot(rtts, hi, color=RED, linewidth=2.5,
                label="over the window, 3 RTTs:  " + ", ".join(name(c) for c in over))
        ax.fill_between(rtts, lo, hi, color=RED, alpha=0.12)
        for x, txt, ha, dx, yf in ((50, "50 ms: cross-country", "left", 6, 0.55),
                                   (600, "600 ms: satellite", "right", -6, 0.03)):
            ax.axvline(x, color="#777777", linestyle=":", linewidth=1)
            ax.text(x + dx, yf, txt, ha=ha, va="bottom", fontsize=8, color="#555555",
                    transform=ax.get_xaxis_transform())
        k = rtts.index(600)
        ax.annotate("", xy=(600, hi[k]), xytext=(600, lo[k]),
                    arrowprops=dict(arrowstyle="<->", color="black", lw=1.2))
        ax.text(588, (hi[k] + lo[k]) / 2, f"+{hi[k] - lo[k]:.1f} s", ha="right", va="center",
                fontsize=11, fontweight="bold")
        ax.text(612, lo[k], f"{lo[k]:.1f} s", va="center", fontsize=9, color=GREEN)
        ax.text(612, hi[k], f"{hi[k]:.1f} s", va="center", fontsize=9, color=RED)
        ax.set_xlim(0, 660)
        ax.set_ylim(0, hi[k] * 1.45)
        ax.set_xlabel("network round-trip time (ms)")
        ax.set_ylabel("estimated handshake time (s)")
        ax.set_title("Crossing the window costs one full round trip (model)", fontweight="bold")
        ax.legend(fontsize=7.8, frameon=False, loc="upper left")
        ax.grid(alpha=0.25)
        save(fig, "fig3_rtt_cost.png")

    # Fig 4: cost of each post-quantum key exchange vs X25519 (ECDSA chain isolates the KEM)
    kex = [g for g in groups if g != "x25519" and ("ecdsa_p256", g) in full]
    if kex:
        base = full[("ecdsa_p256", "x25519")]
        tot = lambda r: int(r["client_sent_B"]) + int(r["client_recv_B"])
        db = [tot(full[("ecdsa_p256", g)]) - tot(base) for g in kex]
        dt = [float(full[("ecdsa_p256", g)]["median_ms"]) - float(base["median_ms"]) for g in kex]
        names = [GROUP_NAMES[g] for g in kex]
        cols = [KCOL[g] for g in kex]
        fig, (a1, a2) = plt.subplots(1, 2, figsize=(10, 4))
        for ax, vals, unit, title in ((a1, db, "B", "extra bytes on the wire (both directions)"),
                                      (a2, dt, "ms", "extra handshake time on localhost")):
            ax.bar(names, vals, color=cols)
            for k, v in enumerate(vals):
                ax.text(k, v, f"+{v:,.0f} {unit}" if unit == "B" else f"+{v:.1f} {unit}",
                        ha="center", va="bottom", fontsize=9, fontweight="bold")
            ax.set_title(title, fontsize=10)
            ax.set_ylim(0, max(vals) * 1.2 if max(vals) > 0 else 1)
            ax.tick_params(axis="x", labelsize=8.5)
        fig.suptitle("Cost of each post-quantum key exchange vs. X25519 alone (ECDSA chain)",
                     fontweight="bold")
        save(fig, "fig4_kex_cost.png")

    # Fig 5: resumption removes the chain, not the key exchange
    s5 = "mldsa65" if any(k[0] == "mldsa65" for k in resumed) else sigs[0]
    g5 = [g for g in groups if (s5, g) in full and (s5, g) in resumed]
    if g5:
        fig, ax = plt.subplots(figsize=(8.5, 4.2))
        w = 0.38
        xs = range(len(g5))
        fv = [flight(s5, g) for g in g5]
        rv = [int(resumed[(s5, g)]["client_recv_B"]) for g in g5]
        ax.bar([x - w / 2 for x in xs], fv, w, color="#7B5EA7", label="full handshake")
        ax.bar([x + w / 2 for x in xs], rv, w, color="#4C9BE8", label="resumed (session ticket)")
        for x, a, b in zip(xs, fv, rv):
            ax.text(x - w / 2, a, f"{a:,}", ha="center", va="bottom", fontsize=8.5)
            ax.text(x + w / 2, b, f"{b:,}", ha="center", va="bottom", fontsize=8.5)
        ax.axhline(WINDOW, color=RED, linestyle="--", linewidth=1.2, label=f"initial window ({WINDOW:,} B)")
        ax.set_xticks(list(xs))
        ax.set_xticklabels([GROUP_NAMES[g] for g in g5], fontsize=8.5)
        ax.set_ylabel("server bytes in the handshake")
        ax.set_ylim(0, max(fv) * 1.3)
        ax.set_title(f"Resumption drops the {SIG_NAMES[s5]} chain but keeps the key share",
                     fontweight="bold")
        ax.legend(fontsize=8.5, frameon=False, loc="upper left")
        save(fig, "fig5_resumption.png")
    return figs


if __name__ == "__main__":
    main()
