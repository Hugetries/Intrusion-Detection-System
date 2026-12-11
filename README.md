# Intrusion Detection System (Suricata on Kali Linux)

A network IDS built on [Suricata](https://suricata.io/). It uses custom rules for web attacks, port scans, brute force and post-exploitation activity.
A Python report tool turns Suricata's `eve.json` log into a readable summary.

```
IDS/
├── config/suricata.yaml   # Suricata config (HOME_NET, eth0 capture, eve.json output)
├── rules/local.rules      # 15 custom detection rules (SIDs 1000001-1000015)
├── tools/alert_report.py  # eve.json -> alert summary
└── tests/test_ids.py      # offline rule + report tests
```

## Detection rules

| SID | Detects | How |
|---|---|---|
| 1000001 / 1000011 | SQL injection: `UNION [ALL] SELECT` in URI / POST body | `http.uri` / `http.request_body` + PCRE (handles `+`, spaces, `/**/` comments) |
| 1000002 / 1000012 | SQL injection tautology: `' OR 1=1`, `' or 'a'='a` | PCRE with back-reference: only fires when both sides of `=` match |
| 1000003 | XSS: `<script` tag in URI | `http.uri` (URL-decoded) |
| 1000013 | XSS: event handlers (`onerror=`) and `javascript:` URIs | PCRE on `http.uri` |
| 1000014 | Directory traversal: `../`, `%2e%2e%2f`, double-encoded | PCRE on `http.uri.raw` (before normalisation) |
| 1000004 / 1000005 / 1000015 | Nmap NULL / XMAS / FIN scans | TCP flags, max 1 alert per source per minute |
| 1000006 | ICMP ping sweep | 10+ echo requests from one source in 10 s |
| 1000007 | SSH brute force | 5+ new connections to port 22 from one source in 60 s |
| 1000008 | FTP brute force | 5+ `530` (login failed) replies to one client in 60 s |
| 1000009 | `/etc/passwd` access | content match on inbound traffic |
| 1000010 | `whoami` sent to a host | content match (common first post-exploitation command) |

Design choices:
- **HTTP buffers rather than the raw stream.** The original SQLi rule matched `or` and `1=1` anywhere in a request, so ordinary words like "color" plus any `=` could trigger it. The rules now inspect only the URI or body, and the PCRE checks the actual injection pattern.
- **Thresholds.** One scan sends thousands of packets. `threshold: type limit/both` turns those into one alert per source, so the analyst is not flooded.
- **SID range.** SIDs below 1,000,000 are reserved for public rule sets. All local rules use 1,000,000 and above. This fixed `sid:100010` → `1000010`.

## Setup (Kali Linux)

```bash
sudo apt update && sudo apt install -y suricata
sudo cp IDS/config/suricata.yaml /etc/suricata/suricata.yaml
sudo mkdir -p /var/lib/suricata/rules
sudo cp IDS/rules/local.rules /var/lib/suricata/rules/local.rules

# Edit HOME_NET (line ~19) and the af-packet interface (default eth0) to match your lab, then:
sudo suricata -T -c /etc/suricata/suricata.yaml -v      # validate config + rules
sudo suricata -c /etc/suricata/suricata.yaml -i eth0     # start sniffing
```

## Testing the rules (in your own lab only)

Run these from an attacker VM against a target VM you own, e.g. Metasploitable or DVWA.
Replace `TARGET` with the target's IP.

```bash
curl "http://TARGET/?id=1%20UNION%20SELECT%20user,pass"     # 1000001
curl "http://TARGET/login?u=admin'%20OR%201=1--"             # 1000002
curl "http://TARGET/?q=<script>alert(1)</script>"            # 1000003
curl --path-as-is "http://TARGET/../../etc/passwd"           # 1000014 + 1000009
sudo nmap -sN TARGET; sudo nmap -sX TARGET; sudo nmap -sF TARGET   # 1000004/5/15
ping -c 15 TARGET                                             # 1000006
hydra -l root -P /usr/share/wordlists/rockyou.txt ssh://TARGET -t 4   # 1000007
```

Watch alerts live:

```bash
sudo tail -f /var/log/suricata/fast.log
```

## Alert report

```bash
python3 IDS/tools/alert_report.py /var/log/suricata/eve.json
python3 IDS/tools/alert_report.py /var/log/suricata/eve.json --top 5 --min-severity 1   # HIGH only
```

```
Alerts: 4   (2026-12-11T10:00:01.000000+0000  ->  2026-12-11T10:06:00.000000+0000)
Severity: HIGH=2, MEDIUM=1, LOW=1

 Count  Sev     SID       Signature
     2  HIGH    1000001   IDS: SQL Injection Attempt (UNION SELECT) in URI
     1  MEDIUM  1000004   IDS: Nmap NULL Scan Detected
     1  LOW     1000006   IDS: ICMP Ping Sweep Detected

Top sources:
     2  10.0.0.5
     2  10.0.0.9
...
```

Standard library only (Python 3.8+). Lines Suricata is still writing are skipped safely.

## Tests

```bash
python3 -m unittest discover -s IDS/tests -t IDS/tests -v
```

The tests check that SIDs are unique and in the local range and that each rule has its required options.
They also run each rule's PCRE against attack strings, which must match, and benign strings, which must not.
They do not replace `suricata -T`, which validates the rules inside Suricata itself.

## Limitations

- HTTPS traffic is encrypted, so the HTTP rules only see plain HTTP. Production setups add TLS termination or host-based monitoring.
- The content-only rules (1000009, 1000010) can fire on legitimate traffic, such as an admin reading documentation. Tune them with `threshold.config` or a `suppress` entry.
- The SSH rule counts connection attempts, not failed logins. A busy legitimate client can trigger it.
