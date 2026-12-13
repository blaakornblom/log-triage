import json
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from log_triage.detect import (detect_bruteforce, detect_impossible_travel, detect_spray,
                               detect_success_after_failures, haversine_km)
from log_triage.parsing import load_signins

DATA = Path(__file__).resolve().parent.parent / "sample_data"
T0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
RVK, CPH, SIN = (64.1466, -21.9426), (55.6761, 12.5683), (1.3521, 103.8198)


def ev(minutes, user="u@x.is", ok=False, ip="192.0.2.1", where=RVK):
    return {"time": T0 + timedelta(minutes=minutes), "user": user, "src_ip": ip, "success": ok,
            "error_code": 0 if ok else 50126, "country": "IS", "lat": where[0], "lon": where[1]}


class TestRules(unittest.TestCase):
    def test_bruteforce_window(self):
        self.assertEqual(detect_bruteforce([ev(i) for i in range(10)]), {"u@x.is"})
        self.assertEqual(detect_bruteforce([ev(i * 2) for i in range(10)]), set())
        self.assertEqual(detect_bruteforce([ev(0), ev(10)], threshold=2), {"u@x.is"})

    def test_spray_counts_distinct_users(self):
        self.assertEqual(detect_spray([ev(i, user=f"u{i}", ip="203.0.113.77") for i in range(12)]), {"203.0.113.77"})
        self.assertEqual(detect_spray([ev(i, ip="203.0.113.77") for i in range(30)]), set())

    def test_success_after_failures(self):
        self.assertEqual(detect_success_after_failures([ev(i) for i in range(5)] + [ev(6, ok=True)]), {"u@x.is"})
        self.assertEqual(detect_success_after_failures([ev(i) for i in range(5)] + [ev(60, ok=True)]), set())

    def test_travel(self):
        self.assertAlmostEqual(haversine_km(*RVK, *CPH), 2120, delta=15)
        self.assertEqual(detect_impossible_travel([ev(0, ok=True), ev(90, ok=True, where=SIN)]), {"u@x.is"})
        self.assertEqual(detect_impossible_travel([ev(0, ok=True), ev(360, ok=True, where=CPH)]), set())


class TestSampleData(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events = load_signins(DATA / "signins.csv")
        cls.labels = json.loads((DATA / "labels.json").read_text(encoding="utf-8"))

    def test_all_rules_match_labels(self):
        self.assertEqual(detect_bruteforce(self.events), set(self.labels["bruteforce_users"]))
        self.assertEqual(detect_spray(self.events), set(self.labels["spray_ips"]))
        self.assertEqual(detect_success_after_failures(self.events), set(self.labels["success_after_failures_users"]))
        self.assertEqual(detect_impossible_travel(self.events), set(self.labels["impossible_travel_users"]))


if __name__ == "__main__":
    unittest.main()
