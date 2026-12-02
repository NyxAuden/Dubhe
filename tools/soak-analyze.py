import csv, sys
from collections import OrderedDict

rows = list(csv.DictReader(open("samples.csv")))
print("total samples:", len(rows))

ph = OrderedDict()
for r in rows:
    t = r["tag"]
    if t not in ph:
        ph[t] = [r, r]
    else:
        ph[t][1] = r

hdr = "%-14s %9s %10s %9s %9s %6s %6s %9s" % (
    "phase", "t_from", "t_to", "rss_from", "rss_to", "fd0", "fd1", "rss_peak")
print(hdr)
print("-" * len(hdr))
for t, (a, b) in ph.items():
    peak = max(int(x["rss_kb"]) for x in rows if x["tag"] == t and x["rss_kb"])
    print("%-14s %9.0f %10.0f %9s %9s %6s %6s %9d" % (
        t, float(a["t_sec"]), float(b["t_sec"]),
        a["rss_kb"], b["rss_kb"], a["fd"], b["fd"], peak))

print()
print("=== failure counters (sum over all samples) ===")
for k in ("s_timeout", "s_reset", "s_mismatch", "s_att", "s_ok",
          "l_att", "l_ok"):
    total = sum(int(r[k]) for r in rows if r[k])
    print("  %-12s %d" % (k, total))

print()
print("=== final counters ===")
last = rows[-1]
for k in ("conns", "tcp_flows", "udp_assoc", "uplink", "downlink",
          "rejected", "s_ok", "s_att", "s_timeout", "s_reset", "s_mismatch",
          "l_ok", "l_att"):
    print("  %-12s %s" % (k, last[k]))

print()
print("=== RSS drift ===")
first_biz = next(r for r in rows if r["tag"].startswith("biz"))
print("  first biz RSS:", first_biz["rss_kb"], "kB")
print("  last  RSS    :", last["rss_kb"], "kB")
print("  delta        :", int(last["rss_kb"]) - int(first_biz["rss_kb"]), "kB")
