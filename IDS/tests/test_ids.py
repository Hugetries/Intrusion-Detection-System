"""Offline checks for the rules file and the alert report. Run: python -m unittest discover IDS/tests

These do not replace `suricata -T` (see README); they catch SID mistakes and regex regressions.
"""
import json
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import alert_report  # noqa: E402

RULES = [l for l in (ROOT / "rules" / "local.rules").read_text().splitlines()
         if l.strip() and not l.lstrip().startswith("#")]


def opt(rule, name):
    m = re.search(rf"\b{name}:([^;]+);", rule)
    return m.group(1) if m else None


def pcre_for(sid):
    rule = next(r for r in RULES if opt(r, "sid") == str(sid))
    body = re.search(r'pcre:"/(.*)/([a-zA-Z]*)"', rule)
    flags = re.I if "i" in body.group(2) else 0
    return re.compile(body.group(1), flags)


class RuleFile(unittest.TestCase):
    def test_sids_unique_and_local_range(self):
        sids = [int(opt(r, "sid")) for r in RULES]
        self.assertEqual(len(sids), len(set(sids)), "duplicate SID")
        self.assertTrue(all(s >= 1_000_000 for s in sids), "SIDs below 1000000 are reserved")

    def test_required_options(self):
        for r in RULES:
            for name in ("msg", "sid", "rev", "classtype"):
                self.assertIsNotNone(opt(r, name), f"{name} missing: {r[:60]}")
            self.assertTrue(r.startswith("alert ") and r.endswith(";)"), r[:60])


class RuleRegexes(unittest.TestCase):
    CASES = {
        1000001: (["/p?id=1 UNION SELECT user,pass", "/p?id=1/**/union/**/all/**/select 1", "/p?id=1+union+all+select+1"],
                  ["/news/union-select-committee", "/union/members?select=all"]),
        1000002: (["/login?u=admin' OR 1=1--", "/item?id=1 or 1=1", "/item?id=1+OR+1=1", "/x?q=' or 'a'='a"],
                  ["/search?q=colors or flavors", "/x?a=1 or 2=3", "/x?q=for x=xylophone"]),
        1000013: (["/q?<img src=x onerror=alert(1)>", "/q?url=javascript:alert(1)"],
                  ["/q?<b>bold</b>", "/blog/javascript-tips"]),
        1000014: (["/files?f=../../etc/passwd", "/f?f=%2e%2e%2fetc", "/f?f=..%2fetc", "/f?f=%252e%252e%252f"],
                  ["/docs/v1.2/readme", "/a/b...c"]),
    }

    def test_attacks_match_benign_do_not(self):
        for sid, (bad, good) in self.CASES.items():
            rx = pcre_for(sid)
            for s in bad:
                self.assertRegex(s, rx, f"SID {sid} missed attack")
            for s in good:
                self.assertNotRegex(s, rx, f"SID {sid} false positive")

    def test_body_rules_share_uri_regex(self):
        self.assertEqual(pcre_for(1000001).pattern, pcre_for(1000011).pattern)
        self.assertEqual(pcre_for(1000002).pattern, pcre_for(1000012).pattern)


def eve(sid, sig, sev, src, port, ts):
    return json.dumps({"timestamp": ts, "event_type": "alert", "src_ip": src, "dest_ip": "192.168.1.10",
                       "dest_port": port, "proto": "TCP",
                       "alert": {"signature_id": sid, "signature": sig, "severity": sev}})


class AlertReport(unittest.TestCase):
    LINES = [
        eve(1000001, "SQLi", 1, "10.0.0.5", 80, "2026-12-11T10:00:02.000000+0000"),
        eve(1000001, "SQLi", 1, "10.0.0.5", 80, "2026-12-11T10:00:01.000000+0000"),
        eve(1000004, "NULL scan", 2, "10.0.0.9", 443, "2026-12-11T10:05:00.000000+0000"),
        eve(1000006, "Ping sweep", 3, "10.0.0.9", None, "2026-12-11T10:06:00.000000+0000"),
        json.dumps({"event_type": "flow", "src_ip": "1.2.3.4"}),
        '{"event_type": "alert", "trunc',  # half-written line
    ]

    def test_counts_and_time_range(self):
        s = alert_report.summarise(alert_report.load_alerts(self.LINES))
        self.assertEqual(s["total"], 4)
        self.assertEqual(s["signatures"].most_common(1)[0], ((1000001, "SQLi", 1), 2))
        self.assertEqual(s["sources"]["10.0.0.9"], 2)
        self.assertEqual(s["ports"]["-/TCP"], 1)  # missing port shown as "-", not "None"
        self.assertEqual(s["first"], "2026-12-11T10:00:01.000000+0000")
        self.assertEqual(s["last"], "2026-12-11T10:06:00.000000+0000")

    def test_severity_filter(self):
        s = alert_report.summarise(alert_report.load_alerts(self.LINES, max_severity=1))
        self.assertEqual(s["total"], 2)

    def test_render(self):
        text = alert_report.render(alert_report.summarise(alert_report.load_alerts(self.LINES)))
        self.assertIn("Alerts: 4", text)
        self.assertIn("HIGH=2", text)
        self.assertEqual(alert_report.render(alert_report.summarise([])), "No alerts found.")


if __name__ == "__main__":
    unittest.main()
