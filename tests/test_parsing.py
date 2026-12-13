import unittest
from datetime import datetime, timezone
from pathlib import Path

from log_triage.parsing import load_signins, load_win_events, normalize_signin, parse_auth_line, top_offenders

DATA = Path(__file__).resolve().parent.parent / "sample_data"


class TestParsing(unittest.TestCase):
    def test_failed_invalid_user(self):
        r = parse_auth_line("Dec  3 02:14:07 web01 sshd[2211]: Failed password for invalid user admin "
                            "from 198.51.100.23 port 52144 ssh2")
        self.assertEqual((r["day"], r["result"], r["user"], r["invalid_user"], r["ip"], r["port"]),
                         (3, "failed", "admin", True, "198.51.100.23", 52144))

    def test_accepted_publickey(self):
        r = parse_auth_line("Dec 12 08:13:42 web01 sshd[2000]: Accepted publickey for yi from 192.0.2.44 "
                            "port 50000 ssh2: ED25519 SHA256:k3Yx9q")
        self.assertEqual((r["result"], r["method"], r["day"]), ("accepted", "publickey", 12))

    def test_noise_is_none(self):
        self.assertIsNone(parse_auth_line("Dec  1 08:18:42 web01 CRON[2001]: pam_unix(cron:session): session opened"))
        self.assertIsNone(parse_auth_line(""))

    def test_top_offenders(self):
        lines = (DATA / "auth.log").read_text(encoding="utf-8").splitlines()
        self.assertEqual(top_offenders(lines, 2), [("198.51.100.23", 40), ("203.0.113.9", 6)])

    def test_normalize(self):
        e = normalize_signin({"time": "2026-12-01T08:01:04Z", "user": " Anna@X.is ", "ip": "198.51.100.10",
                              "country": "IS", "lat": "64.1", "lon": "-21.9", "result": "success",
                              "error_code": "0", "app": "Teams"})
        self.assertEqual(e["time"], datetime(2026, 12, 1, 8, 1, 4, tzinfo=timezone.utc))
        self.assertEqual(e["user"], "anna@x.is")
        self.assertIs(e["success"], True)

    def test_loaders(self):
        s = load_signins(DATA / "signins.csv")
        self.assertEqual(len(s), 323)
        self.assertTrue(all(a["time"] <= b["time"] for a, b in zip(s, s[1:])))
        w = load_win_events(DATA / "win_events.csv")
        self.assertEqual(w[0][1], "win:4624")


if __name__ == "__main__":
    unittest.main()
