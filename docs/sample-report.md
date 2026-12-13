# log-triage report

Sources: `signins.csv`, `auth.log`, `win_events.csv`
Timeline events: 402  |  Alerts: 4

## Summary

| Severity | Rule | Entity | ATT&CK |
|---|---|---|---|
| high | Impossible travel | `anna@fyrirtaeki.is` | T1078 |
| high | Password spray | `203.0.113.77` | T1110.003 |
| high | Success after failures | `bjorn@fyrirtaeki.is` | T1110 -> T1078 |
| medium | Brute force | `jon@fyrirtaeki.is` | T1110.001 |

## SSH: top failing sources

| Source IP | Failures |
|---|---|
| `198.51.100.23` | 40 |
| `203.0.113.9` | 6 |
| `192.0.2.44` | 1 |

## Cross-source IPs

Source IPs seen in more than one log source. Likely one actor across systems.

| Source IP | Seen in |
|---|---|
| `203.0.113.50` | entra, windows |

## Alerts

### 1. Impossible travel: `anna@fyrirtaeki.is`

- **What the rule looks for:** Two successful sign-ins too far apart to be the same person travelling.
- **ATT&CK:** T1078  |  **Severity:** high
- **Evidence:** 0 failed / 2 successful sign-ins, 2026-12-06 09:00:00 to 2026-12-06 10:30:00 UTC
- **Source IPs:** 198.51.100.10, 203.0.113.200  |  **Countries:** IS, SG
- **Distance:** 11,509 km in 1.5 h (7,673 km/h)

Context (+/- 15 min, other sources included):

```
2026-12-06 09:00:00  entra:ok    anna@fyrirtaeki.is from 198.51.100.10 (IS)
2026-12-06 10:30:00  entra:ok    anna@fyrirtaeki.is from 203.0.113.200 (SG)
```
- **Not known yet:** _fill in during triage (MFA? device? user confirmation?)_

### 2. Password spray: `203.0.113.77`

- **What the rule looks for:** One source failing against many different accounts.
- **ATT&CK:** T1110.003  |  **Severity:** high
- **Evidence:** 19 failed / 1 successful sign-ins, 2026-12-04 03:00:00 to 2026-12-04 03:10:32 UTC
- **Source IPs:** 203.0.113.77  |  **Countries:** NL
- **Targeted users (20):** anna@fyrirtaeki.is, ari@fyrirtaeki.is, birna@fyrirtaeki.is, bjorn@fyrirtaeki.is, dagur@fyrirtaeki.is, edda@fyrirtaeki.is, frida@fyrirtaeki.is, gudrun@fyrirtaeki.is, gunnar@fyrirtaeki.is, helga@fyrirtaeki.is ...
- **Successful from this source:** gudrun@fyrirtaeki.is  <- check first

Context (+/- 15 min, other sources included):

```
2026-12-04 03:00:00  entra:fail  anna@fyrirtaeki.is from 203.0.113.77 (NL)
2026-12-04 03:00:25  entra:fail  bjorn@fyrirtaeki.is from 203.0.113.77 (NL)
2026-12-04 03:01:05  entra:ok    gudrun@fyrirtaeki.is from 203.0.113.77 (NL)
2026-12-04 03:01:38  entra:fail  helga@fyrirtaeki.is from 203.0.113.77 (NL)
2026-12-04 03:02:06  entra:fail  kari@fyrirtaeki.is from 203.0.113.77 (NL)
2026-12-04 03:02:51  entra:fail  lilja@fyrirtaeki.is from 203.0.113.77 (NL)
2026-12-04 03:03:32  entra:fail  magnus@fyrirtaeki.is from 203.0.113.77 (NL)
2026-12-04 03:04:10  entra:fail  olafur@fyrirtaeki.is from 203.0.113.77 (NL)
2026-12-04 03:04:32  entra:fail  ragna@fyrirtaeki.is from 203.0.113.77 (NL)
2026-12-04 03:05:14  entra:fail  sigrun@fyrirtaeki.is from 203.0.113.77 (NL)
2026-12-04 03:05:37  entra:fail  thor@fyrirtaeki.is from 203.0.113.77 (NL)
2026-12-04 03:06:18  entra:fail  unnur@fyrirtaeki.is from 203.0.113.77 (NL)
2026-12-04 03:06:51  entra:fail  vala@fyrirtaeki.is from 203.0.113.77 (NL)
2026-12-04 03:07:26  entra:fail  ari@fyrirtaeki.is from 203.0.113.77 (NL)
2026-12-04 03:08:01  entra:fail  birna@fyrirtaeki.is from 203.0.113.77 (NL)
2026-12-04 03:08:30  entra:fail  dagur@fyrirtaeki.is from 203.0.113.77 (NL)
2026-12-04 03:09:08  entra:fail  edda@fyrirtaeki.is from 203.0.113.77 (NL)
2026-12-04 03:09:31  entra:fail  frida@fyrirtaeki.is from 203.0.113.77 (NL)
2026-12-04 03:10:02  entra:fail  gunnar@fyrirtaeki.is from 203.0.113.77 (NL)
2026-12-04 03:10:32  entra:fail  hildur@fyrirtaeki.is from 203.0.113.77 (NL)
```
- **Not known yet:** _fill in during triage (MFA? device? user confirmation?)_

### 3. Success after failures: `bjorn@fyrirtaeki.is`

- **What the rule looks for:** A successful sign-in shortly after repeated failures: likely compromise.
- **ATT&CK:** T1110 -> T1078  |  **Severity:** high
- **Evidence:** 7 failed / 1 successful sign-ins, 2026-12-05 22:40:00 to 2026-12-05 22:46:05 UTC
- **Source IPs:** 203.0.113.99  |  **Countries:** BR

Context (+/- 15 min, other sources included):

```
2026-12-05 22:40:00  entra:fail  bjorn@fyrirtaeki.is from 203.0.113.99 (BR)
2026-12-05 22:40:58  entra:fail  bjorn@fyrirtaeki.is from 203.0.113.99 (BR)
2026-12-05 22:42:17  entra:fail  bjorn@fyrirtaeki.is from 203.0.113.99 (BR)
2026-12-05 22:42:56  entra:fail  bjorn@fyrirtaeki.is from 203.0.113.99 (BR)
2026-12-05 22:43:57  entra:fail  bjorn@fyrirtaeki.is from 203.0.113.99 (BR)
2026-12-05 22:44:45  entra:fail  bjorn@fyrirtaeki.is from 203.0.113.99 (BR)
2026-12-05 22:45:31  entra:fail  bjorn@fyrirtaeki.is from 203.0.113.99 (BR)
2026-12-05 22:46:05  entra:ok    bjorn@fyrirtaeki.is from 203.0.113.99 (BR)
```
- **Not known yet:** _fill in during triage (MFA? device? user confirmation?)_

### 4. Brute force: `jon@fyrirtaeki.is`

- **What the rule looks for:** Many failed sign-ins against one account in a short window.
- **ATT&CK:** T1110.001  |  **Severity:** medium
- **Evidence:** 25 failed / 0 successful sign-ins, 2026-12-03 02:10:00 to 2026-12-03 02:16:26 UTC
- **Source IPs:** 203.0.113.50  |  **Countries:** RU

Context (+/- 15 min, other sources included):

```
2026-12-03 02:10:00  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:10:24  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:10:41  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:11:01  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:11:20  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:11:38  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:11:49  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:12:07  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:12:21  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:12:31  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:12:47  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:13:10  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:13:21  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:13:46  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:14:06  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:14:16  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:14:27  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:14:45  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:15:09  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:15:21  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:15:31  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:15:44  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:15:58  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:16:14  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
2026-12-03 02:16:26  entra:fail  jon@fyrirtaeki.is from 203.0.113.50 (RU)
```
- **Not known yet:** _fill in during triage (MFA? device? user confirmation?)_

## Windows: suspicious events

```
2026-12-07 02:14:00  win:4625  Administrator: Logon type 10 (RDP) from 203.0.113.50, bad password
2026-12-07 02:14:00  win:4625  Administrator: Logon type 10 (RDP) from 203.0.113.50, bad password
2026-12-07 02:14:08  win:4625  Administrator: Logon type 10 (RDP) from 203.0.113.50, bad password
2026-12-07 02:14:08  win:4625  Administrator: Logon type 10 (RDP) from 203.0.113.50, bad password
2026-12-07 02:14:16  win:4625  Administrator: Logon type 10 (RDP) from 203.0.113.50, bad password
2026-12-07 02:14:16  win:4625  Administrator: Logon type 10 (RDP) from 203.0.113.50, bad password
2026-12-07 02:14:24  win:4625  Administrator: Logon type 10 (RDP) from 203.0.113.50, bad password
2026-12-07 02:14:24  win:4625  Administrator: Logon type 10 (RDP) from 203.0.113.50, bad password
2026-12-07 02:14:32  win:4625  Administrator: Logon type 10 (RDP) from 203.0.113.50, bad password
2026-12-07 02:14:32  win:4625  Administrator: Logon type 10 (RDP) from 203.0.113.50, bad password
2026-12-07 02:17:40  win:4720  Administrator: User account created: backup_adm
2026-12-07 02:17:40  win:4720  Administrator: User account created: backup_adm
2026-12-07 02:18:00  win:4732  Administrator: backup_adm added to Administrators
2026-12-07 02:18:00  win:4732  Administrator: backup_adm added to Administrators
2026-12-07 02:23:40  win:1102  Administrator: The audit log was cleared
2026-12-07 02:23:40  win:1102  Administrator: The audit log was cleared
```
