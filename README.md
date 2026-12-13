# log-triage

A small command-line tool that does the first ten minutes of a SOC analyst's job:
it reads authentication logs from several sources, runs four detection rules,
merges everything into one timeline, and writes a triage report in Markdown.

Standard library only (Python 3.10+). No install needed.

```
python -m log_triage --signins sample_data/signins.csv \
                     --authlog sample_data/auth.log \
                     --winevents sample_data/win_events.csv \
                     --out report.md
```

```
4 alerts, 388 timeline events -> report.md
  [high  ] Impossible travel        anna@fyrirtaeki.is
  [high  ] Password spray           203.0.113.77
  [high  ] Success after failures   bjorn@fyrirtaeki.is
  [medium] Brute force              jon@fyrirtaeki.is
```

See [`docs/sample-report.md`](docs/sample-report.md) for the full output.

## What it does

| Stage | Input | Output |
|---|---|---|
| Parse | Linux `auth.log` (sshd), Entra ID-style sign-in CSV, Windows Security events CSV | one normalised schema: time (UTC), user, source IP, success, location |
| Detect | normalised sign-ins | alerts with the events that triggered them |
| Correlate | all sources | a single timeline merged in O(N log k), plus source IPs seen in more than one log |
| Report | alerts + timeline | Markdown: summary table, evidence, context window, ATT&CK mapping |

## Detection rules

| Rule | Groups by | Fires when (defaults) | ATT&CK |
|---|---|---|---|
| Brute force | user | >= 10 failures within 10 min | T1110.001 |
| Password spray | source IP | failures against >= 10 **distinct** users within 30 min | T1110.003 |
| Success after failures | user | a success preceded by >= 5 failures within 30 min | T1110 -> T1078 |
| Impossible travel | user | two consecutive successes >= 500 km apart at > 900 km/h | T1078 |

All thresholds are command-line options (`python -m log_triage --help`).

### Design notes

- **Sliding windows, not fixed bins.** Each detector keeps a deque per key and evicts
  events older than the window, so an attack that straddles a bin boundary is not split in two
  (a common weakness of `bin()`-based SIEM queries).
- **Why spray needs more memory than brute force.** A failure count is invertible: when an
  event leaves the window you subtract one. A *distinct-user* count is not (a set union has no
  inverse), so the spray detector has to keep the `(time, user)` pairs inside the window.
- **Impossible travel** uses the haversine distance and ignores jumps under 500 km, because
  IP geolocation is imprecise. A legitimate trip in the sample data (Reykjavik to Copenhagen
  in six hours) correctly does not fire.
- **Time zones.** Everything is converted to UTC. Syslog lines carry no year or zone; the
  year is a parameter and UTC is assumed (true for Iceland, which has no daylight saving).

## Results on the sample data

The sample data is synthetic: a week of sign-ins for a fictional 30-person company with four
attacks planted in it (`sample_data/labels.json`). IP addresses are from the RFC 5737
documentation ranges.

| Rule | Precision | Recall |
|---|---|---|
| Brute force | 1.00      | 1.00 |
| Password spray | 1.00 | 1.00 |
| Success after failures | 1.00 | 1.00   |
| Impossible travel | 1.00 | 1.00 |

Lowering the brute-force threshold from 10 to 3 drops precision to 0.5: the extra alert is `bjorn`, whose account was actually compromised (7 failures, then a success). It counts as a false positive against the brute-force label, but it is exactly the alert an analyst would want to see.

Reproduce with `python scripts/evaluate.py`

## Tests

```
python -m unittest discover -s tests -v
```

Unit tests cover window boundaries, the distinct-user logic, tie-breaking in the timeline
merge, and an end-to-end run that checks every planted attack is reported and the legitimate
trip is not.

## Limitations

- Synthetic data; real Entra ID exports have many more fields and error codes.
- Rules are stateless thresholds. No baselining per user, no allow-lists yet.
- The Windows parser expects a simplified CSV, not raw EVTX.

## Next steps

- Flag source IPs that appear in more than one log source.
  - completed

- Export the rules as KQL and as Sigma.
- Run the same rules as custom rules in a self-hosted Wazuh lab.

## Correlating sources

Each rule looks at one log source, so on its own every alert tells only part of the story. `log-triage` also flags source IPs that appear in more than one source. In the sample data, `203.0.113.50` tried 25 passwords against `jon`'s Entra ID account on 3 December and failed.

Four days later the same IP brute-forced RDP on the file server `SRV-FILE01`, logged in as `Administrator` on the sixth attempt, created a new admin account and cleared the audit log. Read separately, these look like a failed attack and an unrelated server incident. But if correlated, they are one actor moving from the cloud identity to an exposed server.

Reproduce with `python scripts/cross_source.py`.

## Author

Yi Hu
