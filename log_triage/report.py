"""Render the triage report as Markdown (provided)."""
from datetime import timedelta

from .detect import RULES, haversine_km
from .timeline import events_between


def _fmt(t):
    return t.strftime("%Y-%m-%d %H:%M:%S")


def render(alerts, timeline, ssh_top, sources, cfg, cross) -> str:
    lines = ["# log-triage report", ""]
    lines.append("Sources: " + ", ".join(f"`{s}`" for s in sources))
    lines.append(f"Timeline events: {len(timeline)}  |  Alerts: {len(alerts)}")
    lines.append("")

    lines += ["## Summary", "", "| Severity | Rule | Entity | ATT&CK |", "|---|---|---|---|"]
    for a in alerts:
        r = RULES[a.rule]
        lines.append(f"| {r.severity} | {r.name} | `{a.entity}` | {r.attack_id} |")
    if not alerts:
        lines.append("| - | no alerts | - | - |")
    lines.append("")

    if ssh_top:
        lines += ["## SSH: top failing sources", "", "| Source IP | Failures |", "|---|---|"]
        lines += [f"| `{ip}` | {n} |" for ip, n in ssh_top]
        lines.append("")

    if cross:
        lines += ["## Cross-source IPs", "",
                  "Source IPs seen in more than one log source. Likely one actor across systems.", "",
                  "| Source IP | Seen in |", "|---|---|"]
        lines += [f"| `{ip}` | {', '.join(srcs)} |" for ip, srcs in cross.items()]
        lines.append("")

    lines += ["## Alerts", ""]
    for i, a in enumerate(alerts, 1):
        r = RULES[a.rule]
        ev = a.evidence
        lines.append(f"### {i}. {r.name}: `{a.entity}`")
        lines.append("")
        lines.append(f"- **What the rule looks for:** {r.description}")
        lines.append(f"- **ATT&CK:** {r.attack_id}  |  **Severity:** {r.severity}")
        if ev:
            fails = sum(1 for e in ev if not e["success"])
            oks = len(ev) - fails
            ips = sorted({e["src_ip"] for e in ev})
            countries = sorted({e["country"] for e in ev})
            users = sorted({e["user"] for e in ev})
            lines.append(f"- **Evidence:** {fails} failed / {oks} successful sign-ins, "
                         f"{_fmt(ev[0]['time'])} to {_fmt(ev[-1]['time'])} UTC")
            lines.append(f"- **Source IPs:** {', '.join(ips[:8])}{' ...' if len(ips) > 8 else ''}  "
                         f"|  **Countries:** {', '.join(countries)}")
            if a.rule == "impossible_travel" and len(ev) >= 2:
                km = haversine_km(ev[0]["lat"], ev[0]["lon"], ev[1]["lat"], ev[1]["lon"])
                hours = (ev[1]["time"] - ev[0]["time"]).total_seconds() / 3600
                speed = f"{km / hours:,.0f} km/h" if hours else "same instant"
                lines.append(f"- **Distance:** {km:,.0f} km in {hours:.1f} h ({speed})")
            if r.key == "src_ip":
                lines.append(f"- **Targeted users ({len(users)}):** {', '.join(users[:10])}"
                             f"{' ...' if len(users) > 10 else ''}")
                compromised = sorted({e["user"] for e in ev if e["success"]})
                if compromised:
                    lines.append(f"- **Successful from this source:** {', '.join(compromised)}  <- check first")
            # context window around the alert
            start = ev[0]["time"] - timedelta(minutes=cfg["context_minutes"])
            end = ev[-1]["time"] + timedelta(minutes=cfg["context_minutes"])
            ctx = [e for e in events_between(timeline, start, end)
                   if a.entity in e[2] or not e[1].startswith("entra")]
            if ctx:
                lines.append("")
                lines.append(f"Context (+/- {cfg['context_minutes']} min, other sources included):")
                lines.append("")
                lines.append("```")
                for t, src, text in ctx[:25]:
                    lines.append(f"{_fmt(t)}  {src:<11} {text}")
                if len(ctx) > 25:
                    lines.append(f"... {len(ctx) - 25} more")
                lines.append("```")
        lines.append("- **Not known yet:** _fill in during triage (MFA? device? user confirmation?)_")
        lines.append("")

    win = [e for e in timeline if e[1].startswith("win:")]
    suspicious = [e for e in win if e[1][4:] in {"4625", "4720", "4732", "1102", "7045"}]
    if suspicious:
        lines += ["## Windows: suspicious events", "", "```"]
        lines += [f"{_fmt(t)}  {src:<9} {text}" for t, src, text in suspicious]
        lines += ["```", ""]
    return "\n".join(lines)
