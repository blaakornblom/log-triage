"""Find source IPs that appear in more than one log source, and show what they did.

    python scripts/cross_source.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))          # so that `import log_triage` works from scripts/

from log_triage.correlate import cross_source_ips, ips_by_source  # noqa: E402
from log_triage.parsing import load_signins, load_win_events      # noqa: E402

DATA = ROOT / "sample_data"


def main():
    signins = load_signins(DATA / "signins.csv")
    with open(DATA / "auth.log", encoding="utf-8") as f:
        auth_lines = f.read().splitlines()
    win_events = load_win_events(DATA / "win_events.csv")
    
    hits = cross_source_ips(ips_by_source(signins=signins,auth_lines=auth_lines, win_events=win_events))

    for ip, sources in hits.items():
        print(f"\n== {ip} seen in: {', '.join(sources)}")
        for e in signins:
            if e['src_ip'] == ip:
                print(f'{e['time']}, {e['user']}, {e['success']}')

        for time, source, text in win_events:
            if ip in text:
                print(f'{time}, {source}, {text}')

if __name__ == "__main__":
    main()