import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from log_threat_detector.cli import main
from log_threat_detector.detectors import run_all
from log_threat_detector.parsers import Event, parse_line, parse_lines

BASE = datetime(2026, 12, 13, 10, 0, tzinfo=timezone.utc)
ATTACKER = "203.0.113.66"
USER_IP = "198.51.100.23"


def auth(ip, minute, kind="auth_failure", user="admin"):
    return Event(
        source="auth",
        ip=ip,
        timestamp=BASE + timedelta(minutes=minute),
        kind=kind,
        username=user,
    )


def http(ip, minute, path="/", status=200):
    return Event(
        source="access",
        ip=ip,
        timestamp=BASE + timedelta(minutes=minute),
        kind="http",
        method="GET",
        path=path,
        status=status,
    )


def rules(findings):
    return {f.rule for f in findings}


class ParserTests(unittest.TestCase):
    def test_parses_combined_access_log(self):
        event = parse_line(
            '203.0.113.10 - alice [13/Dec/2026:10:15:01 +0000] '
            '"GET /index.html HTTP/1.1" 200 1234 "-" "curl/8.0"'
        )
        self.assertIsNotNone(event)
        self.assertEqual(event.ip, "203.0.113.10")
        self.assertEqual(event.path, "/index.html")
        self.assertEqual(event.status, 200)
        self.assertEqual(event.username, "alice")

    def test_parses_ssh_failure_and_success(self):
        fail = parse_line(
            "Dec 13 10:15:01 server sshd[123]: Failed password for invalid "
            "user admin from 203.0.113.10 port 51234 ssh2"
        )
        ok = parse_line(
            "Dec 13 10:16:01 server sshd[123]: Accepted password for alice "
            "from 198.51.100.7 port 51235 ssh2"
        )
        self.assertEqual((fail.kind, fail.username), ("auth_failure", "admin"))
        self.assertEqual((ok.kind, ok.username), ("auth_success", "alice"))

    def test_unparseable_lines_are_skipped_and_counted(self):
        events, skipped = parse_lines(
            ["not a log line", "", "Dec 13 10:17:01 host CRON[1]: (root) CMD (true)"]
        )
        self.assertEqual(events, [])
        self.assertEqual(skipped, 2)


class AuthDetectionTests(unittest.TestCase):
    def test_brute_force_detected_at_threshold(self):
        events = [auth(ATTACKER, i) for i in range(6)]
        findings = run_all(events, threshold=5, window_minutes=10)
        self.assertIn("ssh_brute_force", rules(findings))

    def test_slow_failures_outside_window_not_flagged(self):
        events = [auth(ATTACKER, i * 30) for i in range(6)]  # one per 30 min
        findings = run_all(events, threshold=5, window_minutes=10)
        self.assertNotIn("ssh_brute_force", rules(findings))

    def test_credential_stuffing_many_usernames(self):
        users = ["admin", "root", "ubuntu", "test", "oracle", "postgres"]
        events = [auth(ATTACKER, i, user=u) for i, u in enumerate(users)]
        findings = run_all(events, threshold=5, window_minutes=10)
        self.assertIn("credential_stuffing", rules(findings))

    def test_success_after_failures_is_critical(self):
        events = [auth(ATTACKER, i, user="deploy") for i in range(6)]
        events.append(auth(ATTACKER, 7, kind="auth_success", user="deploy"))
        findings = run_all(events, threshold=5, window_minutes=10)
        critical = [f for f in findings if f.rule == "success_after_brute_force"]
        self.assertEqual(len(critical), 1)
        self.assertEqual(critical[0].severity, "critical")

    def test_occasional_typo_then_login_is_benign(self):
        events = [
            auth(USER_IP, 0, user="alice"),
            auth(USER_IP, 1, kind="auth_success", user="alice"),
        ]
        self.assertEqual(run_all(events), [])


class WebDetectionTests(unittest.TestCase):
    def test_web_probes_all_categories(self):
        paths = [
            "/search?q=' OR 1=1--",
            "/item?id=1 UNION SELECT password FROM users",
            "/c?text=<script>alert(1)</script>",
            "/files?name=../../../../etc/passwd",
            "/.env",
            "/wp-admin/",
        ]
        events = [http(ATTACKER, i, path=p, status=404) for i, p in enumerate(paths)]
        findings = run_all(events)
        probe = [f for f in findings if f.rule == "web_attack_probes"]
        self.assertEqual(len(probe), 1)
        self.assertEqual(probe[0].severity, "high")
        self.assertEqual(probe[0].evidence_count, len(paths))

    def test_encoded_traversal_still_detected(self):
        events = [http(ATTACKER, 0, path="/f?name=%252e%252e%252fetc%252fpasswd", status=403)]
        self.assertIn("web_attack_probes", rules(run_all(events)))

    def test_scanning_high_4xx_rate(self):
        events = [http(ATTACKER, i, path=f"/probe-{i}", status=404) for i in range(14)]
        events.append(http(ATTACKER, 15, path="/", status=200))
        findings = run_all(events)
        scan = [f for f in findings if f.rule == "http_scanning"]
        self.assertEqual(len(scan), 1)
        self.assertEqual(scan[0].severity, "high")

    def test_benign_traffic_no_high_findings(self):
        events = [
            http(USER_IP, i, path=p, status=200)
            for i, p in enumerate(["/", "/about", "/search?q=keyboard", "/products"])
        ]
        events.append(http(USER_IP, 5, path="/favicon.ico", status=404))
        events.append(auth(USER_IP, 6, kind="auth_success", user="alice"))
        findings = run_all(events)
        self.assertFalse(
            [f for f in findings if f.severity in ("critical", "high")],
            f"unexpected findings: {findings}",
        )


class CliTests(unittest.TestCase):
    def test_cli_json_and_exit_code_on_attack(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "auth.log"
            log.write_text(
                "\n".join(
                    f"Dec 13 10:0{i}:00 host sshd[1]: Failed password for "
                    f"invalid user admin from {ATTACKER} port 4000{i} ssh2"
                    for i in range(6)
                )
            )
            import contextlib
            import io

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main(["scan", str(log), "--format", "json"])
            self.assertEqual(code, 1)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["summary"]["parsed_events"], 6)
            self.assertGreaterEqual(payload["summary"]["findings"], 1)

    def test_cli_missing_file_exit_2(self):
        self.assertEqual(main(["scan", "/nonexistent/nope.log"]), 2)


if __name__ == "__main__":
    unittest.main()
