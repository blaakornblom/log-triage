"""Parsing and normalisation of raw logs.
"""
import csv
import re
from collections import Counter
from datetime import datetime, timezone


# --------------------------------------------------------------------------- sshd (ex02)

def parse_auth_line(line: str):
    """Parse one sshd login line from /var/log/auth.log.

    Recognised lines:
      'Dec  3 02:14:07 web01 sshd[2211]: Failed password for invalid user admin from 198.51.100.23 port 52144 ssh2'
      'Dec  1 08:13:42 web01 sshd[2000]: Accepted publickey for yi from 192.0.2.44 port 50000 ssh2: ED25519 ...'

    Returns a dict:
      {'month': 'Dec', 'day': 3, 'time': '02:14:07', 'host': 'web01', 'pid': 2211,
       'result': 'failed' | 'accepted', 'method': 'password' | 'publickey' | ...,
       'user': 'admin', 'invalid_user': True/False, 'ip': '198.51.100.23', 'port': 52144}
    Any other line returns None. Note: single-digit days are padded with TWO spaces.
    """
    line_content = line.split()
    if len(line_content)<6 or not line_content[4].startswith('sshd[') or line_content[5] not in ('Failed', 'Accepted'): return None
    src = line_content.index('from')
    return {
        'month': line_content[0],
        'day': int(line_content[1]),
        'time': line_content[2],
        'host': line_content[3],
        'pid': int(line_content[4][line_content[4].index('[')+1:line_content[4].index(']')]),
        'result': line_content[5].lower(),
        'method': line_content[6],
        'user': line_content[8] if line_content[8] != 'invalid' else line_content[10],
        'invalid_user': False if line_content[8] != 'invalid' else True,
        'ip': line_content[src+1],
        'port': int(line_content[src+3])
    }


def top_offenders(lines, n: int = 3):
    """Top n source IPs by number of failed sshd logins.

    Returns [(ip, count), ...] sorted by count descending, ties by IP string.
    """
    offenders = {}
    for line in lines:
        if parse_auth_line(line) is None: continue
        if parse_auth_line(line)['result'] == 'failed':
            source_ip = parse_auth_line(line)['ip']
            offenders[source_ip] = offenders.setdefault(source_ip, 0) +1

    return list(sorted(offenders.items(), key = lambda kv: (- kv[1], kv[0])))[:n]


# --------------------------------------------------------------------------- Entra-style sign-ins (ex02)

def normalize_signin(row: dict) -> dict:
    """Convert one row of signins.csv (strings from csv.DictReader) into:

      {'time': aware datetime in UTC, 'user': lower-case str, 'src_ip': str,
       'success': bool, 'error_code': int, 'country': str, 'lat': float, 'lon': float}

    'time' looks like '2026-12-01T08:01:04Z'. Strip whitespace and lower-case the user.
    """
    return {
        'time': datetime.strptime(row['time'], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc),
        'user': row['user'].strip().lower(),
        'src_ip': row['ip'],
        'success': row['result'] == 'success',
        'error_code': int(row['error_code']),
        'country': row['country'],
        'lat': float(row['lat']),
        'lon': float(row['lon'])
    }

def load_signins(path) -> list:
    """Read the CSV, normalise every row, return a list sorted by time."""
    with open(path, newline='', encoding='utf-8') as f:
        signin_list = [normalize_signin(row) for row in csv.DictReader(f)]
    return sorted(signin_list, key= lambda e: e['time'])


# --------------------------------------------------------------------------- Windows events (ex07)

def load_win_events(path) -> list:
    """Read win_events.csv and return timeline events
    (time, 'win:<event_id>', '<account>: <detail>'), sorted by time."""
    with open(path,newline='', encoding='utf-8') as f:
        events_list = [(datetime.strptime(row['time'], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc), 'win:' + row['event_id'], row['account']+ ': ' + row['detail']) for row in csv.DictReader(f)]
    return sorted(events_list, key = lambda v: v[0])


# --------------------------------------------------------------------------- provided glue

_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


def auth_to_timeline(lines, year: int) -> list:
    """Turn sshd lines into timeline events (time, 'ssh:<result>', text).

    Syslog lines carry no year and no time zone; the caller supplies the year
    and we assume UTC (true for Iceland, which does not use daylight saving).
    """
    out = []
    for line in lines:
        rec = parse_auth_line(line)
        if rec is None:
            continue
        h, m, s = (int(x) for x in rec["time"].split(":"))
        t = datetime(year, _MONTHS[rec["month"]], rec["day"], h, m, s, tzinfo=timezone.utc)
        who = ("invalid user " if rec["invalid_user"] else "") + rec["user"]
        out.append((t, f"ssh:{rec['result']}", f"{rec['host']} {rec['method']} {who} from {rec['ip']}"))
    out.sort(key=lambda e: e[0])
    return out


def signins_to_timeline(events) -> list:
    """Normalised sign-ins -> timeline events (time, 'entra:ok' | 'entra:fail', text)."""
    return [(e["time"], "entra:ok" if e["success"] else "entra:fail",
             f"{e['user']} from {e['src_ip']} ({e['country']})") for e in events]
