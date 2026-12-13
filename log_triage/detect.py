"""Detection rules: predicates over sliding time windows.

YOUR PART: copy your implementations from ex03_detect.py into the functions
marked TODO. Each detector takes normalised sign-in events (see
parsing.normalize_signin), sorted by time, and returns a set.
"""
from dataclasses import dataclass, field
import math
from collections import defaultdict, deque
from datetime import timedelta


def detect_bruteforce(events, threshold: int = 10, window_minutes: int = 10) -> set:
    """Users with >= threshold failures inside any window of window_minutes (inclusive)."""
    windows = defaultdict(deque)
    bf_usrs = set()
    for e in events:
        if e['success']: continue
        q = windows[e['user']]
        q.append(e['time'])
        while e['time'] - q[0] > timedelta(minutes=window_minutes):
            q.popleft()
        if len(q) >= threshold: bf_usrs.add(e['user'])

    return bf_usrs


def detect_spray(events, min_users: int = 10, window_minutes: int = 30) -> set:
    """Source IPs that failed against >= min_users DISTINCT users inside any window."""
    windows = defaultdict(deque)
    ds_ip = set()
    for e in events:
        if e['success']: continue
        q = windows[e['src_ip']]
        q.append((e['time'], e['user']))
        while e['time'] - q[0][0] > timedelta(minutes=window_minutes):
            q.popleft()
        usrs = {user for time, user in q}
        if len(usrs) >= min_users: ds_ip.add(e['src_ip'])

    return ds_ip


def detect_success_after_failures(events, min_failures: int = 5, window_minutes: int = 30) -> set:
    """Users with a successful sign-in preceded by >= min_failures failures within window_minutes."""
    windows = defaultdict(deque)
    dsaf_users = set()

    for e in events:
        q = windows[e['user']]
        while q and e['time'] - q[0] > timedelta(minutes=window_minutes):
            q.popleft()
        if not e['success']: q.append(e['time'])
        else:
            if len(q) >= min_failures:
                dsaf_users.add(e['user'])

    return dsaf_users


def haversine_km(lat1, lon1, lat2, lon2) -> float:
    """Great-circle distance in km, Earth radius 6371 km."""
    r = 6371.0
    p1 = math.radians(lat1)
    p2 = math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def detect_impossible_travel(events, max_kmh: float = 900.0, min_km: float = 500.0) -> set:
    """Users whose two consecutive SUCCESSFUL sign-ins are >= min_km apart at > max_kmh
    (or at the same instant)."""
    last = {}
    res = set()
    for e in events:
        if not e['success']: continue
        prev = last.get(e['user'])
        if prev is None:
            last[e['user']] = e
            continue
        distance = haversine_km(prev['lat'],prev['lon'],e['lat'],e['lon'])
        hours = (e['time'] - prev['time']).total_seconds() / 3600
        if distance >= min_km and (hours == 0 or distance / hours >= max_kmh):
            res.add(e['user'])
        last[e['user']] = e

    return res


# --------------------------------------------------------------------------- provided glue

@dataclass
class Rule:
    name: str
    attack_id: str          # MITRE ATT&CK technique
    severity: str           # high / medium / low
    key: str                # 'user' or 'src_ip': what the detector returns
    description: str


RULES = {
    "bruteforce": Rule("Brute force", "T1110.001", "medium", "user",
                       "Many failed sign-ins against one account in a short window."),
    "spray": Rule("Password spray", "T1110.003", "high", "src_ip",
                  "One source failing against many different accounts."),
    "success_after_failures": Rule("Success after failures", "T1110 -> T1078", "high", "user",
                                   "A successful sign-in shortly after repeated failures: likely compromise."),
    "impossible_travel": Rule("Impossible travel", "T1078", "high", "user",
                              "Two successful sign-ins too far apart to be the same person travelling."),
}


@dataclass
class Alert:
    rule: str
    entity: str
    evidence: list = field(default_factory=list)   # the sign-in events that involve this entity


def _focus(rule_id, ev, cfg):
    """Keep only the events that made the rule fire, so the report shows the
    incident rather than the entity's whole week."""
    from datetime import timedelta
    if rule_id == "bruteforce":
        w, need = timedelta(minutes=cfg["bf_window"]), cfg["bf_threshold"]
        fails = [e for e in ev if not e["success"]]
        keep = set()
        for i, e in enumerate(fails):
            win = [f for f in fails[i:] if f["time"] - e["time"] <= w]
            if len(win) >= need:
                keep.update(id(f) for f in win)
        return [e for e in fails if id(e) in keep]
    if rule_id == "success_after_failures":
        w, need = timedelta(minutes=cfg["saf_window"]), cfg["saf_failures"]
        out = []
        for e in ev:
            if e["success"]:
                before = [f for f in ev if not f["success"] and timedelta(0) <= e["time"] - f["time"] <= w]
                if len(before) >= need:
                    out += before + [e]
        return sorted({id(x): x for x in out}.values(), key=lambda x: x["time"])
    if rule_id == "impossible_travel":
        ok = [e for e in ev if e["success"]]
        out = []
        for a, b in zip(ok, ok[1:]):
            km = haversine_km(a["lat"], a["lon"], b["lat"], b["lon"])
            hours = (b["time"] - a["time"]).total_seconds() / 3600
            if km >= cfg["travel_km"] and (hours == 0 or km / hours > cfg["travel_kmh"]):
                out += [a, b]
        return out
    return ev  # spray: every event from that source is relevant


def run_all(events, cfg: dict) -> list:
    """Run every rule and attach evidence. cfg holds the thresholds (see cli.py)."""
    hits = {
        "bruteforce": detect_bruteforce(events, cfg["bf_threshold"], cfg["bf_window"]),
        "spray": detect_spray(events, cfg["spray_users"], cfg["spray_window"]),
        "success_after_failures": detect_success_after_failures(events, cfg["saf_failures"], cfg["saf_window"]),
        "impossible_travel": detect_impossible_travel(events, cfg["travel_kmh"], cfg["travel_km"]),
    }
    alerts = []
    for rule_id, entities in hits.items():
        key = RULES[rule_id].key
        for ent in sorted(entities):
            ev = [e for e in events if e[key] == ent]
            alerts.append(Alert(rule_id, ent, _focus(rule_id, ev, cfg)))
    order = {"high": 0, "medium": 1, "low": 2}
    alerts.sort(key=lambda a: (order[RULES[a.rule].severity], a.rule, a.entity))
    return alerts
