---
title: "After BRUTU$ v1.17.0: the honeypot caught the same campaigns in real time"
date: 2026-11-04
tags: [honeypot, cowrie, ssh, botnet, signatures, virus-total]
---

# After BRUTU$ v1.17.0: the honeypot caught the same campaigns in real time

This is a follow-up to [the four-day weekend report](2026-11-02-honeypot-weekend-four-days.md).
I pulled a fresh Cowrie and BRUTU$ export after enabling the new signature and network-cluster features.
The non-overlapping window is **2026-11-02 10:01 to 2026-11-04 08:08 UTC**. My own test sessions are excluded.

## At a glance

- **13,590 sessions from 296 source IPs**, and 14,426 shell commands.
- **Two /24 networks made 70.7% of sessions**. Both clusters used the Go SSH client and repeatedly ran the same system-information command.
- BRUTU$ wrote **65 immediate signature alerts** without waiting for normal failure thresholds.
- VirusTotal confirmed more uploaded binaries as malicious miners; one newly seen `.b0s` variant has no report yet.
- There was one alert from the real SSH service's logs, for failed attempts. It was tagged by a threat-intelligence list; no successful login was recorded.

| Date (UTC) | Sessions |
|---|---:|
| Nov 2 (10:01–23:59) | 5,229 |
| Nov 3 | 4,510 |
| Nov 4 (to 08:08) | 3,851 |

These are Cowrie sessions, not successful logins to a real machine. Cowrie deliberately simulates a shell.

## Two clusters still dominate

| Network | Active IPs | Sessions | Share | Common client and activity |
|---|---:|---:|---:|---|
| `109.160.32.0/24` | 5 | 5,990 | 44.1% | `SSH-2.0-Go`; `uname` fingerprinting |
| `77.239.124.0/24` | 9 | 3,614 | 26.6% | `SSH-2.0-Go`; `uname` fingerprinting |

Together they account for about **7 in 10 sessions**. The second network was still active after the first
weekend report; the first had expanded to five active addresses in this window. This is a useful example of
why grouping and ranking by campaign is more informative than a flat list of IPs.

One separate source generated 2,421 short sessions, always presenting a `libssh2` client and attempting the
same placeholder account, but never issuing a shell command. That looks like repeated credential testing or
service probing; a session count alone does not prove a compromise.

## The signatures fired

The new feature recorded these immediate alerts:

| Signature | Alerts |
|---|---:|
| `mdrfckr-ssh-key` | 34 |
| `345gs-botnet` | 18 |
| `dropper-.16` | 11 |
| `dropper-.b0s` | 2 |

The 18 source IPs matching the credential signature were all also seen attempting the `mdrfckr` key
replacement. That is a strong link between the two indicators in this capture, though it does not prove
every host has the same operator.

Across all alert types in the window, BRUTU$ recorded 267 alerts: 65 signature alerts, 114 password-spray
alerts, 87 other honeypot threshold alerts and one real-SSH alert. The signature alerts appeared directly
in the log without waiting for the usual volume threshold. No signature alert triggered IP blocking.

## Uploads and VirusTotal

Cowrie recorded 145 file uploads and 46 downloads. The `.16` dropper was uploaded 99 times by 9 addresses;
the known `.b0s` sample appeared 43 times. The known `mdrfckr` command output was downloaded 46 times.

VirusTotal's cached results for hashes seen in this period include:

| Sample | SHA256 | Detections | VirusTotal label |
|---|---|---:|---|
| `sshd`-named upload | [`67db999e…d10cb70`](https://www.virustotal.com/gui/file/67db999e9ab18659c1d595c9112ac9b22065cf05328c156585bda8589d10cb70) | 38/75 | `trojan.multiverze/usblh326` |
| `xinetd`-named upload | [`b9e643a8…d10b0`](https://www.virustotal.com/gui/file/b9e643a8e78d2ce745fbe73eb505c8a0cc49842803077809b2267817979d10b0) | 35/75 | `miner.elf64/lhayep` |
| `.16` | [`a151d3f4…9f8b125`](https://www.virustotal.com/gui/file/a151d3f4f2422531f30a843ffb35479596c86722bb103bdf8591105687f9b125) | 36/75 | `miner.malxmr/rootkit` |
| `.b0s` | [`fba55fd4…74a535d`](https://www.virustotal.com/gui/file/fba55fd42a6cb14c417c3922d09fbcd105bdce13aff48ef908e6a201174a535d) | 34/75 | `miner.processhider/rootkit` |
| `mdrfckr` command output | [`a8460f44…669f8f2`](https://www.virustotal.com/gui/file/a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2) | 33/75 | `trojan.shell/malkey` |
| New `.b0s` variant | [`4e2141c7…79522852`](https://www.virustotal.com/gui/file/4e2141c71475c08db2bff604eac9f283ba3c3babb5f83a670051f75379522852) | No report | Not yet classified |

The two newly seen binaries were only uploaded into Cowrie's simulated filesystem. The labels above are
VirusTotal engine verdicts, not proof that those files executed on the VPS. The `.b0s` variant with no report
is **unknown**, not known-clean. Hashes are linked for checking; the samples themselves are not published or
sent to VirusTotal by this report.

## Proxy attempts continue

There were **5,613 `direct-tcpip` requests**, mostly targeting public web-service endpoints on port 80. This
is consistent with attempts to use exposed SSH servers as proxies. The honeypot's event data shows requests,
not successful connections or completed abuse.

## Takeaways

1. **The main signal is repeatable:** the two Go-client networks still run the same fingerprinting command and dominate the volume.
2. **Static IoCs add context immediately:** signatures linked the credential pattern to key replacement and tagged the droppers as they appeared.
3. **A high session count is not automatically a breach.** One source made thousands of sessions but never got a simulated shell.
4. **VirusTotal fills in file context, not execution evidence.** The uploads were captured by Cowrie; the detections do not mean the host ran them.
5. **Proxy requests need their own category.** `direct-tcpip` traffic is distinct from password guessing and command execution.

Indicators here are observations from a honeypot, not verdicts about every host in a network. Hashes can be checked
on [VirusTotal](https://www.virustotal.com/); the sample itself is not included in this report.
