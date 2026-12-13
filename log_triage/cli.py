"""Command-line entry point (provided).

    python -m log_triage --signins sample_data/signins.csv \
        --authlog sample_data/auth.log --winevents sample_data/win_events.csv \
        --out report.md
"""
import argparse
import sys
from pathlib import Path

from . import detect, parsing, report, timeline, correlate


def build_parser():
    p = argparse.ArgumentParser(prog="log-triage",
                                description="Parse auth logs, run detection rules, build a timeline and a triage report.")
    p.add_argument("--signins", type=Path, help="Entra-style sign-in CSV")
    p.add_argument("--authlog", type=Path, help="Linux auth.log (sshd)")
    p.add_argument("--winevents", type=Path, help="Windows security events CSV")
    p.add_argument("--year", type=int, default=2026, help="year for syslog lines, which carry none (default 2026)")
    p.add_argument("--out", type=Path, help="write the Markdown report here (default: stdout)")
    g = p.add_argument_group("rule thresholds")
    g.add_argument("--bf-threshold", type=int, default=10)
    g.add_argument("--bf-window", type=int, default=10, help="minutes")
    g.add_argument("--spray-users", type=int, default=10)
    g.add_argument("--spray-window", type=int, default=30, help="minutes")
    g.add_argument("--saf-failures", type=int, default=5)
    g.add_argument("--saf-window", type=int, default=30, help="minutes")
    g.add_argument("--travel-kmh", type=float, default=900.0)
    g.add_argument("--travel-km", type=float, default=500.0)
    g.add_argument("--context-minutes", type=int, default=15)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if not (args.signins or args.authlog or args.winevents):
        build_parser().error("give at least one of --signins, --authlog, --winevents")
    cfg = {k: getattr(args, k) for k in ("bf_threshold", "bf_window", "spray_users", "spray_window",
                                          "saf_failures", "saf_window", "travel_kmh", "travel_km",
                                          "context_minutes")}
    streams, sources, signins, ssh_top = [], [], [], []
    lines = []
    win = []
    if args.signins:
        signins = parsing.load_signins(args.signins)
        streams.append(parsing.signins_to_timeline(signins))
        sources.append(args.signins.name)
    if args.authlog:
        lines = args.authlog.read_text(encoding="utf-8").splitlines()
        streams.append(parsing.auth_to_timeline(lines, args.year))
        ssh_top = parsing.top_offenders(lines, 5)
        sources.append(args.authlog.name)
    if args.winevents:
        streams.append(parsing.load_win_events(args.winevents))
        sources.append(args.winevents.name)
        win = parsing.load_win_events(args.winevents)
        streams.append(win)

    tl = timeline.merge_timelines(*streams)
    alerts = detect.run_all(signins, cfg) if signins else []
    cross = correlate.cross_source_ips(correlate.ips_by_source(signins, lines, win))
    text = report.render(alerts, tl, ssh_top, sources, cfg, cross)

    if args.out:
        args.out.write_text(text, encoding="utf-8")
        print(f"{len(alerts)} alerts, {len(tl)} timeline events -> {args.out}")
        for a in alerts:
            r = detect.RULES[a.rule]
            print(f"  [{r.severity:6}] {r.name:24} {a.entity}")
    else:
        sys.stdout.write(text + "\n")
    return 0
