import unittest
from datetime import datetime, timedelta, timezone

from log_triage.timeline import events_between, merge_timelines

T = datetime(2026, 12, 7, 2, 0, tzinfo=timezone.utc)


def at(m, src):
    return (T + timedelta(minutes=m), src, "")


class TestTimeline(unittest.TestCase):
    def test_merge_and_ties(self):
        merged = merge_timelines([at(0, "a"), at(5, "a")], [at(1, "b"), at(5, "b")])
        self.assertEqual([(e[0].minute, e[1]) for e in merged], [(0, "a"), (1, "b"), (5, "a"), (5, "b")])
        self.assertEqual(merge_timelines(), [])

    def test_between_inclusive(self):
        tl = [at(m, "s") for m in (0, 5, 10, 15)]
        got = events_between(tl, T + timedelta(minutes=5), T + timedelta(minutes=10))
        self.assertEqual([e[0].minute for e in got], [5, 10])


if __name__ == "__main__":
    unittest.main()
