"""Compute precision and recall for every detection rule on the sample data.

    python scripts/evaluate.py
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))          # so that `import log_triage` works from scripts/

from log_triage.detect import (detect_bruteforce, detect_impossible_travel,  # noqa: E402
                               detect_spray, detect_success_after_failures)
from log_triage.parsing import load_signins  # noqa: E402

DATA = ROOT / "sample_data"

# (rule name, detector function, key in labels.json)
RULES = [
    ("Brute force", detect_bruteforce, "bruteforce_users"),
    ("Password spray", detect_spray, "spray_ips"),
    ("Success after failures", detect_success_after_failures, "success_after_failures_users"),
    ("Impossible travel", detect_impossible_travel, "impossible_travel_users"),
]


def precision_recall(predicted: set, actual: set) -> tuple:
    """Return (precision, recall). Use 0.0 when a denominator is 0."""
    tp = predicted & actual
    fp = predicted - actual
    fn = actual - predicted
    return len(tp)/(len(tp)+len(fp)) if (len(tp)+len(fp))!= 0 else 0, len(tp)/(len(tp)+len(fn)) if len(tp)+len(fn)!=0 else 0


def main():
    events = load_signins(DATA / "signins.csv")
    with open(DATA / "labels.json", encoding="utf-8") as f:
        labels = json.load(f)

    print("| Rule | Precision | Recall |")
    print("|---|---|---|")
    for name, detector, key in RULES:
        predicted = detector(events)
        actual = set(labels[key])
        precision, recall = precision_recall(predicted, actual)
        print(f"| {name} | {precision:.2f} | {recall:.2f} |")

    print()
    print("Brute force with threshold=3:")
    predicted = detect_bruteforce(events, 3)
    actual = set(labels['bruteforce_users'])
    precision, recall = precision_recall(predicted, actual)
    print(f"precision, recall = {precision:.2f} , {recall:.2f}")
    print(f"extra alerts: {predicted - actual}")


if __name__ == "__main__":
    main()