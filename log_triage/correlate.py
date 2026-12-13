"""Correlate source IPs across log sources.

An IP that shows up in more than one source (e.g. failed sign-ins in Entra
AND an RDP logon on a Windows server) is a strong lead: it ties separate
alerts into one incident.
"""
import re
from collections import defaultdict

from .parsing import parse_auth_line

# Matches anything that looks like an IPv4 address inside free text.
IPV4 = re.compile(r"\d+\.\d+\.\d+\.\d+")


def ips_by_source(signins, auth_lines, win_events) -> dict:
    """Collect the source IPs seen in each log source.

    signins:    list of normalised sign-ins (from parsing.load_signins)
    auth_lines: list of raw lines from auth.log
    win_events: list of (time, source, text) tuples (from parsing.load_win_events)

    Returns {"entra": set_of_ips, "ssh": set_of_ips, "windows": set_of_ips}
    """
    entra = {signin['src_ip'] for signin in signins}
    ssh = set()
    for auth_line in auth_lines:
        rec = parse_auth_line(auth_line)
        if rec is not None: ssh.add(rec['ip'])

    windows = set()
    for time, source, text in win_events:
        windows.update(IPV4.findall(text))

    return {'entra': entra, 'ssh': ssh, 'windows': windows}


def cross_source_ips(by_source: dict) -> dict:
    """IPs that appear in two or more sources.

    Returns {ip: sorted list of source names}, e.g. {"203.0.113.9": ["entra", "ssh"]}
    """
    seen_in = defaultdict(list)   # ip -> list of source names

    for source, ips in by_source.items():
        for ip in ips:
            seen_in[ip].append(source)

    return {key: sorted(value) for key,value in seen_in.items() if len(value)>=2}