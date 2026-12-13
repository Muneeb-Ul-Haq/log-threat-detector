# log-threat-detector

A small, dependency-free Python tool that analyzes server logs and flags
attack patterns for SOC-style triage. Point it at Apache/Nginx access logs
and SSH `auth.log` files; it groups findings by severity, shows the evidence
behind each one, and suggests the next action.

Defensive tooling only: it reads logs you already have and reports what
attackers did — nothing here attacks anything.

## Why

Raw logs hide attacks in noise. A brute-force run is 200 near-identical
lines; a vulnerability scan looks like a pile of 404s. This tool turns that
noise into a short, prioritized list an analyst can act on, and its exit
code makes it usable in cron jobs, CI, or a SIEM ingestion script.

## Detections

| Rule | Severity | What it catches |
| --- | --- | --- |
| `success_after_brute_force` | critical | A successful SSH login from an IP that just failed repeatedly — possible account compromise |
| `ssh_brute_force` | high / critical | ≥ threshold failed passwords from one IP inside the time window (critical at 2× threshold) |
| `credential_stuffing` | high | ≥ threshold *distinct* usernames tried from one IP inside the window |
| `web_attack_probes` | medium / high | SQL injection, XSS, path traversal, and sensitive-path probing (`/.env`, `/.git`, `/wp-admin`, …) in request URLs, including URL-encoded payloads |
| `http_scanning` | medium / high | An IP whose requests are mostly 4xx — enumeration/scanning behaviour |

Every finding includes the source IP, evidence count, time window, sample
requests where relevant, and a concrete remediation step.

## Quickstart

Requires Python 3.10+. No dependencies.

```bash
git clone https://github.com/Muneeb-Ul-Haq/log-threat-detector.git
cd log-threat-detector

# Run from source without installing:
PYTHONPATH=src python3 -m log_threat_detector scan examples/access.log examples/auth.log

# Or install it:
pip install .
log-threat-detector scan /var/log/nginx/access.log /var/log/auth.log
```

### Example output

Real output from the bundled synthetic examples (documentation IPs,
invented users — see `examples/`):

```text
Log Threat Detector — scan summary
Parsed events: 40   Skipped lines: 1   Findings: 5

By severity: critical=2, high=3

=== CRITICAL ===

[CRITICAL] Successful login after repeated failures — 203.0.113.77 (rule: success_after_brute_force, evidence: 12)
  User 'deploy' logged in successfully from this IP after 12 failed attempts in the preceding 10 minutes. This may be a compromised account.
  Window: 2026-12-13T10:12:00+00:00 → 2026-12-13T10:16:40+00:00
  Action: Treat as a potential breach: lock/reset the account, review session activity and authorized_keys, and check for persistence before re-enabling access.

[CRITICAL] SSH brute-force login attempts — 203.0.113.77 (rule: ssh_brute_force, evidence: 12)
  12 failed password attempts within 10 minutes (12 failures total from this IP); targeted usernames: admin, deploy, git, oracle, postgres, root, support, test…
  ...

=== HIGH ===

[HIGH] Web attack probes in request URLs — 203.0.113.66 (rule: web_attack_probes, evidence: 11)
  Sensitive path probing: 7; SQL injection probe: 2; Cross-site scripting (XSS) probe: 1; Path traversal probe: 1
  sample: /.env
  sample: /.git/config
  ...
```

The process exits `1` when any high/critical finding exists, `0` when the
logs are clean, and `2` on usage/file errors — so it drops straight into a
cron alert or CI step.

## Usage

```text
log-threat-detector scan [--window-minutes N] [--threshold N]
                         [--format text|json] FILE [FILE ...]
```

- `FILE ...` — one or more log files. Access and auth logs can be mixed;
  the format is auto-detected per line, and unparseable lines are counted
  and skipped rather than crashing the run.
- `--window-minutes` — burst-detection window (default `10`).
- `--threshold` — failed attempts / distinct usernames that trigger auth
  alerts (default `5`).
- `--format json` — machine-readable summary + findings for SIEM ingestion.

Supported formats:

- **Apache/Nginx combined access log** —
  `IP - user [13/Dec/2026:10:15:01 +0000] "GET /path HTTP/1.1" 200 1234 "-" "UA"`
- **SSH auth.log** — `Failed password for …` / `Accepted password for …`
  sshd lines (classic syslog timestamps carry no year, so the current year
  is assumed; only relative spacing matters for the window checks).

## How it works

```
log files ──► parsers.py    normalize each line into an Event
          ──► detectors.py  pure rules over the event list → Findings
          ──► cli.py        text/JSON report + exit code
```

Detectors are pure functions of the parsed events, which keeps every rule
unit-testable in isolation. Burst rules use a sliding time window, so slow
drips below the window density don't false-positive, and web-probe patterns
run against repeatedly URL-decoded paths so `%252e%252e%252f` can't hide a
traversal attempt.

## Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

14 tests cover both parsers, every detection rule, window behaviour,
encoded-payload handling, benign traffic producing no high findings, and
the CLI's JSON output and exit codes.

## Limitations

- Pattern-based detection: it catches known attack shapes, not novel
  payloads, and a determined attacker can stay under thresholds by going
  slow or rotating IPs. Treat findings as triage leads, not proof.
- Only the two log formats above are parsed; JSON access logs, Windows
  Event Logs, and cloud audit trails are not supported yet.
- It analyzes files offline — it does not tail logs, block IPs, or replace
  fail2ban, a WAF, or a real SIEM. It tells you where to look first.

## Roadmap

- [ ] JSON access-log and AWS CloudTrail parsers
- [ ] `--follow` tail mode with periodic summaries
- [ ] GeoIP / ASN enrichment and allowlist support
- [ ] Baseline mode: learn normal 4xx rates per IP before alerting
- [ ] Sigma-style rule export for SIEMs

## License

MIT — see [LICENSE](LICENSE).
