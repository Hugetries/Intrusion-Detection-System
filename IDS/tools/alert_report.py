"""Summarise Suricata alerts from eve.json.

Usage:
    python alert_report.py [/var/log/suricata/eve.json] [--top 10] [--min-severity 2]
"""
import argparse
import json
import sys
from collections import Counter

SEVERITY_NAMES = {1: "HIGH", 2: "MEDIUM", 3: "LOW"}


def load_alerts(lines, max_severity=3):
    """Yield alert events from eve.json lines. Skips other events and broken lines.

    Suricata severity: 1 is most severe, so keep alerts with severity <= max_severity.
    """
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            continue  # partial line while Suricata is still writing
        if event.get("event_type") == "alert" and event["alert"].get("severity", 3) <= max_severity:
            yield event


def summarise(alerts):
    sigs, sources, ports, sev = Counter(), Counter(), Counter(), Counter()
    first = last = None
    for a in alerts:
        info = a["alert"]
        sigs[(info.get("signature_id"), info.get("signature", "?"), info.get("severity", 3))] += 1
        sources[a.get("src_ip", "?")] += 1
        ports[f'{a.get("dest_port") or "-"}/{a.get("proto", "?")}'] += 1  # ICMP has no port
        sev[info.get("severity", 3)] += 1
        ts = a.get("timestamp")
        if ts:
            first = ts if first is None or ts < first else first
            last = ts if last is None or ts > last else last
    return {"total": sum(sev.values()), "first": first, "last": last,
            "signatures": sigs, "sources": sources, "ports": ports, "severity": sev}


def render(s, top=10):
    if not s["total"]:
        return "No alerts found."
    out = [f"Alerts: {s['total']}   ({s['first']}  ->  {s['last']})",
           "Severity: " + ", ".join(f"{SEVERITY_NAMES.get(k, k)}={v}" for k, v in sorted(s["severity"].items())),
           "", f"{'Count':>6}  {'Sev':<6}  {'SID':<8}  Signature"]
    for (sid, name, sev), n in s["signatures"].most_common(top):
        out.append(f"{n:>6}  {SEVERITY_NAMES.get(sev, sev):<6}  {sid!s:<8}  {name}")
    out += ["", "Top sources:"] + [f"{n:>6}  {ip}" for ip, n in s["sources"].most_common(top)]
    out += ["", "Top targeted ports:"] + [f"{n:>6}  {p}" for p, n in s["ports"].most_common(top)]
    return "\n".join(out)


def main(argv=None):
    p = argparse.ArgumentParser(description="Summarise Suricata alerts from eve.json.")
    p.add_argument("eve", nargs="?", default="/var/log/suricata/eve.json")
    p.add_argument("--top", type=int, default=10, help="rows per table (default 10)")
    p.add_argument("--min-severity", type=int, default=3, choices=(1, 2, 3),
                   help="1 = HIGH only, 2 = HIGH+MEDIUM, 3 = all (default)")
    args = p.parse_args(argv)
    try:
        with open(args.eve, encoding="utf-8", errors="replace") as f:
            print(render(summarise(load_alerts(f, args.min_severity)), args.top))
    except OSError as e:
        sys.exit(f"Cannot read {args.eve}: {e}")


if __name__ == "__main__":
    main()
