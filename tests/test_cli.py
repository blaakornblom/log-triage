import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from log_triage.cli import main

DATA = Path(__file__).resolve().parent.parent / "sample_data"


class TestEndToEnd(unittest.TestCase):
    def test_report_on_sample_data(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "report.md"
            with redirect_stdout(io.StringIO()):
                rc = main(["--signins", str(DATA / "signins.csv"), "--authlog", str(DATA / "auth.log"),
                           "--winevents", str(DATA / "win_events.csv"), "--out", str(out)])
            self.assertEqual(rc, 0)
            text = out.read_text(encoding="utf-8")
        for needle in ["Password spray", "203.0.113.77", "gudrun@fyrirtaeki.is", "jon@fyrirtaeki.is",
                       "bjorn@fyrirtaeki.is", "anna@fyrirtaeki.is", "198.51.100.23", "win:1102",
                       "## Cross-source IPs", "| `203.0.113.50` | entra, windows |"]:
            self.assertIn(needle, text)
        self.assertNotIn("helga@fyrirtaeki.is` |", text)   # legitimate trip must not alert


if __name__ == "__main__":
    unittest.main()
