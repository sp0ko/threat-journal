---
title: "35 days on the OVH honeypot: 161,000 sessions and the campaigns behind them"
date: 2026-12-03
tags: [honeypot, cowrie, ssh, botnet, threat-intel, ovh]
---

# 35 days on the OVH honeypot: 161,000 sessions and the campaigns behind them

This cumulative report covers the earliest Cowrie event still present in the
OVH archive through **2026-12-03 11:04 UTC**: **2026-10-29 09:06 to
2026-12-03 11:04 UTC**. The first and last days are partial. The first
retained event is not proof of the exact time the sensor was deployed.

This is one Cowrie SSH honeypot in front of BRUTU$. Cowrie's accepted logins
and simulated shell activity are **not successful logins to the real server**.
The numbers describe traffic reaching this one decoy, not internet-wide
prevalence.

## At a glance

- **161,332 Cowrie sessions from 5,518 source IPs**, with 153,318 login events
  and 306,602 command-input events.
- **103,714 sessions (64.3%) came from two /24 networks**. The larger one
  alone accounted for 44.3% of all sessions.
- Cowrie recorded **1,392 file uploads, 2,115 downloads and 25,224 SSH
  forwarding requests**.
- Offline matching found **2,095 commands containing the `mdrfckr` key
  indicator** from 1,159 IPs, and the known `.16` sample hash in 1,164 uploads
  from 16 IPs.
- BRUTU$ recorded **8,860 alert records** in the same window. Alert records
  are not a count of individual attacks.

## The volume, by month

| Period (UTC) | Cowrie sessions |
|---|---:|
| Oct 29–31, from Oct 29 09:06 | 6,957 |
| Nov 1–30 | 133,665 |
| Dec 1–3, before 11:04 | 20,710 |
| **Total** | **161,332** |

The busiest complete day was **December 2, with 11,851 sessions**. The quietest
complete day was **November 6, with 733**. Daily totals varied substantially;
those swings are mostly changes in traffic reaching this sensor, not a measure
of global attack activity.

The two busiest networks were:

| Source network | Source IPs | Sessions | Share |
|---|---:|---:|---:|
| `109.160.32.0/24` | 50 | 71,410 | 44.3% |
| `77.239.124.0/24` | 48 | 32,304 | 20.0% |

Both ranges have appeared in earlier captures. A shared network does **not**
prove a shared operator; addresses can be compromised, rented or reassigned.

## Logins, commands and files

Cowrie recorded **152,310 simulated successful logins** and **1,008 failed
logins**. The high apparent success rate is expected: Cowrie deliberately
accepts most credentials and places the connection in a fake environment.
It is not evidence that these sources authenticated to the real host.

The **306,602 command-input events** show activity after those simulated
logins. Cowrie also recorded 1,392 uploads and 2,115 downloads. These file
events happened in the honeypot; they do not establish that a sample executed
on the VPS.

Applying BRUTU$'s built-in signatures offline gives these event counts:

| Indicator | Matching events | Source IPs | What was counted |
|---|---:|---:|---|
| `mdrfckr` SSH-key indicator | 2,095 | 1,159 | Command-input events containing the marker |
| `345gs` credential signature | 1,433 | 556 | Login events matching the built-in password pattern |
| Known `.16` sample | 1,164 | 16 | Uploads matching its SHA256 |
| Known `.b0s` sample | 139 | 3 | Uploads matching its SHA256 |
| RedTail indicators | 14 | 1 | Matching command or known-file-hash events |

Of the 556 IPs matching the credential signature, **543 also issued a command
matching the `mdrfckr` indicator**. That overlap is evidence of related
behaviour in this capture, not proof that all sources share an operator.
Repeated matching events from one address are counted separately in the event
column.

## SSH forwarding requests

Cowrie recorded **25,224 `direct-tcpip` requests**. Port 80 accounted for
18,535 requests; ports 465, 2535 and 25 were also frequently requested.
These records show what the clients asked the honeypot to connect to, **not**
that a connection succeeded or that traffic was relayed.

## BRUTU$ alerts and deployment

The alert file contains **8,860 records** in this capture window:

| Alert type | Records |
|---|---:|
| `SSH` | 3,337 |
| `HONEYPOT` | 1,876 |
| `SIGNATURE` | 1,496 |
| `PASSWORD_SPRAY` | 1,059 |
| `CAMPAIGN_SUMMARY` | 1,087 |
| Combined `HONEYPOT, SSH` / `SSH, HONEYPOT` | 5 |

The combined rows are included in the total. These are detector records,
including campaign summaries and repeated alerts, not unique attacks or
compromises.

At collection, the service was active on commit **`fdf3906`**, the same commit
as the v1.18.0 release in this repository. The OVH checkout's local tag
metadata was behind, so `git describe` there still printed
`v1.17.0-2-gfdf3906`. The campaign-summary records show that the aggregation
feature was writing summaries during this period.

The separately retained real-SSH `auth.log` files cover **2026-11-01 02:07
through 2026-12-03 11:05 UTC**, not the full Cowrie window. In that retained
range they contain 42,556 `Invalid user` records and 33 `Accepted publickey`
records. The latter can include legitimate administrator logins; these
counts alone do not identify an incident. At the time of review, effective
SSH policy had password authentication disabled and root key-only login
allowed (`PermitRootLogin prohibit-password`). Missing older auth logs mean
this is not a complete authentication audit from the start of the honeypot.

## Takeaways

1. **A few networks dominate the total.** The top two /24s produced nearly
   two-thirds of sessions; grouping makes that concentration more visible
   than a flat source-IP list.
2. **The same campaign markers recur.** Credential and SSH-key indicators
   overlapped on many source IPs, while known dropper hashes continued to
   appear in uploads. Correlation is useful context, not attribution.
3. **Honeypot success is not host compromise.** Simulated logins, shell
   commands and file transfers must be kept separate from real SSH records.
4. **Retention determines what can be concluded.** Cowrie logs span the full
   capture window, while real SSH authentication logs do not.

## Method and limitations

I counted timestamped Cowrie JSON events and BRUTU$ JSONL alerts from the
server's retained logs in UTC. Cowrie session and source-IP totals use
`cowrie.session.connect`; addresses configured as local/whitelisted were
excluded. There were no malformed Cowrie or alert records in the selected
window, and 82 Cowrie events from excluded addresses were omitted. Distinct
source IPs are not distinct people or operators.

The raw capture contains attacker-controlled text and potentially sensitive
credentials. It remains private; this report publishes only aggregate counts,
network prefixes already observed in earlier field notes, and selected
defensive indicators. The logs show activity, not the identity or intent of
the people behind it.
