---
title: "Ten more days of Cowrie: 42,000 sessions and the campaigns behind them"
date: 2026-11-14
tags: [honeypot, cowrie, ssh, botnet, threat-intel]
---

# Ten more days of Cowrie: 42,000 sessions and the campaigns behind them

This is a follow-up to [the November 4 report](2026-11-04-cowrie-after-v117.md).
I collected the rotated Cowrie logs and BRUTU$ alerts after being away for a while.
The analysis covers **2026-11-04 09:00 to 2026-11-14 11:00 UTC**, with the
end excluded. This starts after the previous report ended at approximately 08:08
on November 4; the intervening 52 minutes are not included in either report.

The sensor is a single Cowrie SSH honeypot in front of BRUTU$. These observations
describe traffic reaching this one decoy, not internet-wide prevalence.
Cowrie's accepted logins and simulated shell activity are **not successful
logins to the real server**.

## At a glance

- **42,079 Cowrie sessions from 1,429 source IPs**, with 40,291 login events
  and 81,718 command-input events.
- **24,396 sessions, or 58.0%, came from one /24 network**, across 20 addresses.
  Two previously observed networks together accounted for 68.8% of sessions.
- The `mdrfckr` SSH-key indicator appeared in 409 commands from 237 addresses.
  The `.16` sample was uploaded 667 times from 16 addresses.
- Cowrie recorded **5,846 SSH forwarding requests from 226 sources**. The
  requests do not by themselves establish that destinations were reached.
- BRUTU$ wrote **1,756 alert records** during the window. These are threshold
  and signature alerts, not a count of individual attacks.

## Traffic over time

The first and last rows are partial UTC days. Every hour in the window contains
at least one session-connect event, although this alone cannot prove that
logging was uninterrupted.

| Date (UTC) | Cowrie sessions |
|---|---:|
| Nov 4, from 09:00 | 3,417 |
| Nov 5 | 2,485 |
| Nov 6 | 733 |
| Nov 7 | 5,710 |
| Nov 8 | 5,593 |
| Nov 9 | 5,010 |
| Nov 10 | 5,278 |
| Nov 11 | 3,646 |
| Nov 12 | 1,879 |
| Nov 13 | 5,399 |
| Nov 14, before 11:00 | 2,929 |

Volume changed sharply: November 6 had 733 sessions, followed by 5,710 on
November 7. That difference is largely reflected in the dominant network:
one session on November 6 versus 4,792 on November 7. It is not evidence that
the whole internet became more active.

## The same networks, uneven activity

| Source network | Source IPs | Sessions | Share of sessions |
|---|---:|---:|---:|
| `109.160.32.0/24` | 20 | 24,396 | 58.0% |
| `77.239.124.0/24` | 27 | 4,540 | 10.8% |

Both networks also stood out in the previous capture, but their activity
varied substantially by day. The second produced only a few sessions on
several days and roughly 1,000 or more on others. Grouping by network makes
that concentration visible; **a shared network does not prove a shared
operator**, and an address may be a compromised or rented host.

Across all sources, 36,267 client-version events claimed `SSH-2.0-Go`.
Client strings are self-reported and are not a reliable attribution on their
own. Commands containing `uname` appeared 31,795 times from 81 IPs, consistent
with repeated system fingerprinting in the simulated shell.

## Key replacement and file uploads

BRUTU$'s built-in signatures were also applied offline to the Cowrie events:

| Indicator and event | Events | Source IPs |
|---|---:|---:|
| `mdrfckr` key-replacement command | 409 | 237 |
| Known `345gs` credential signature | 193 | 87 |
| Known `.16` sample upload | 667 | 16 |

Of the 87 IPs with the credential signature, **83 also issued a command
matching the `mdrfckr` signature** during this window. This overlap supports
a connection between the observed behaviours; it does not establish that all
sources belong to one actor. The command modifies Cowrie's simulated
filesystem, not the real host's SSH keys.

Cowrie recorded 711 uploads and 416 file-download events in total. The
`.16` sample made up most uploads. Commands matching `sudo -S` were seen 667
times from 16 IPs, consistent with the previously observed post-login
password-guessing pattern; these are command matches, not proof of privilege
escalation.

The existing local VirusTotal cache provides context for two uploaded samples:

| SHA256 | Uploads | Cached detections | Cache checked (UTC) |
|---|---:|---:|---|
| [`a151d3f4…9f8b125`](https://www.virustotal.com/gui/file/a151d3f4f2422531f30a843ffb35479596c86722bb103bdf8591105687f9b125) (`.16`) | 667 | 36/75 | Nov 9 10:26 |
| [`94f2e4d8…5da4c00`](https://www.virustotal.com/gui/file/94f2e4d8d4436874785cd14e6e6d403507b8750852f7f2040352069a75da4c00) | 8 | 47/75 | Nov 13 18:36 |

These are cached third-party engine verdicts, not fresh lookups or proof that
the files ran on the host. A detection ratio is a snapshot, not an independent
malware analysis. No samples or raw log files are published here.

## Proxy requests and detector alerts

The 5,846 `direct-tcpip` requests targeted 66 distinct destination-and-port
pairs. Port 80 accounted for 4,848 requests; ports 2535, 25, 443 and 465
accounted for most of the rest. These are requests logged by Cowrie, not
proof that a connection succeeded or that traffic was relayed. No blocking
decision should be inferred from this count.

BRUTU$'s alert file contains 647 `HONEYPOT`, 448 `SSH`, 424 `SIGNATURE`,
236 `PASSWORD_SPRAY` and one combined `HONEYPOT, SSH` record. Of these,
448 reference only the real SSH log, and one references both sources.
No record referencing the real SSH log is marked as a successful login.
This is **not a complete audit of real SSH authentication**: absence of such
an alert does not prove that no successful login occurred.

The deployed checkout was **v1.17.0**, not v1.18.0, when the data was
collected. Therefore these figures do not demonstrate the new campaign-alert
aggregation or the v1.18.0 forwarding dashboard. The forwarding counts above
were calculated directly from Cowrie logs. The BRUTU$ service was active at
collection, with its current process started on November 13; that status
alone does not establish detector uptime throughout the window.

## Takeaways

1. **Network-level grouping changes the story.** A large total was heavily
   concentrated in two previously observed networks, with substantial
   day-to-day swings.
2. **Correlated indicators add context.** The credential and key-replacement
   signatures often overlapped on the same source IP, but correlation is not
   attribution.
3. **Uploads deserve separate tracking.** One known sample dominated file
   uploads, while another hash received a substantial cached detection score.
   Neither observation proves execution outside the decoy.
4. **Alert counts and raw honeypot sessions answer different questions.**
   A quiet alert file cannot establish that the real SSH service was never
   accessed; review authentication logs independently.
5. **Deployment state matters.** v1.18.0 is published, but the server was still
   running v1.17.0 at collection. Update and verify the service separately
   before judging the new aggregation feature.

## Method and limitations

I counted timestamped Cowrie JSON events and BRUTU$ JSONL alerts within the
same UTC window, excluding the previously identified personal test address and
the server address. The address previously used for testing may not cover
every possible personal session. Session counts use `cowrie.session.connect`;
source counts refer to distinct addresses with that event, rather than distinct
people or operators. There were no malformed lines or missing source IPs in the
selected Cowrie records. Counts can include sessions crossing the window
boundary. The logs show activity, not the intent or identity of an operator.

The raw capture contains attacker-controlled text and potentially sensitive
credentials. It remains private; only aggregate observations and selected
defensive indicators are included here.
