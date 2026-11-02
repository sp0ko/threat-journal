---
title: "Four days of a Cowrie honeypot: 15,000 sessions, one noisy cluster, a growing botnet"
date: 2026-11-02
tags: [honeypot, cowrie, ssh, botnet, mdrfckr, redtail, threat-intel]
---

# Four days of a Cowrie honeypot: 15,000 sessions, one noisy cluster, a growing botnet

Follow-up to [the first 9 hours](2026-10-30-brutus-and-cowrie-first-day.md). I left the
[Cowrie](https://github.com/cowrie/cowrie) honeypot on port 22 of a small VPS, with
[BRUTU$](https://github.com/sp0ko/BRUTUS) reading its log, for another weekend.
Window: 2026-10-29 09:22 to 2026-11-02 10:01 UTC. My own test sessions are excluded.

## TL;DR

- **15,260 sessions from 860 IPs**, 136,195 log events. 99.6% of logins "succeeded" (Cowrie accepts almost anything).
- **9 IPs in two /24 networks made ~69% of all sessions** (about 1,200 each) and did nothing but run `uname`.
- The **`mdrfckr` SSH-key campaign grew from 29 to about 428 IPs**.
- Two droppers (`.16`, `.b0s`) pushed over scp, plus a **RedTail miner** kit on the last morning.
- The real `sshd` (moved to another port) saw **no attacks after day one**. All alerts that touched it came from the first hours.
- BRUTU$ raised 272 alerts from 35 IPs, 252 of them tagged by Spamhaus DROP, FireHOL level 1 or Emerging Threats. Zero "breaches" (a honeypot login is not one).

## Volume

| Day (UTC) | Sessions | Unique IPs |
|---|---|---|
| 10-29 (partial) | 3,323 | 214 |
| 10-30 | 1,265 | 271 |
| 10-31 | 2,369 | 201 |
| 11-01 | 5,775 | 248 |
| 11-02 (to 10:01) | 2,528 | 79 |

Spikes are almost entirely the cluster below. Without it the baseline is roughly 1,000 sessions a day, with a
dip at night and a peak around 15:00 UTC.

722 of 860 IPs appeared three times or less: most of the internet just knocks once.
By sessions the top countries are the Netherlands and France (the cluster). By unique IPs: China (177), United
States (157), Netherlands, France, Hong Kong.

## The cluster: 9 IPs, one script

| Network | Hosts | Lists |
|---|---|---|
| `109.160.32.0/24` | .30 .31 .131 .148 .157 | Spamhaus DROP |
| `77.239.124.0/24` | .143 .144 .145 .153 | FireHOL level 1 |

- About 1,170 sessions per IP, 10,515 in total, all with the client banner `SSH-2.0-Go`.
- Weak passwords (`123456`, `123`, `1234`), usually as `root`.
- Only command executed: `uname -s -v -n -r -m` (10,466 times). Pure fingerprinting of "is this a real box, and which one".
- It is bursty: it was absent on 10-30 and came back at 4x volume on 11-01.

This is a good reason to alert on **sessions per IP per day**, not only failures per minute. These hosts never
fail a login, so a classic failed-password rule never sees them. BRUTU$ caught them through the honeypot source and the reputation lists.

## mdrfckr keeps growing

The one-liner that replaces `~/.ssh/authorized_keys` with an attacker key (comment `mdrfckr`) was run by 29 IPs in
the first night. Over the weekend: **428 IPs, 519 runs** (distinct IPs per day: 122, 144, 72, 116, 17).
Geography is wide: United States 80, China 63, Hong Kong 27, South Korea 24, Vietnam 23, Brazil 19. That spread
suggests a botnet of compromised hosts, not one operator. 439 IPs also ran the companion `chattr -ia .ssh`
command to remove immutable flags before writing. It all ran in Cowrie's fake filesystem.

ATT&CK: T1098.004 (SSH authorized keys), T1222.002, T1070.004.

## Droppers with sudo guessing

- **`.16`**: uploaded via scp 392 times by 14 IPs, then `chmod +x /root/.16`. When that "fails", the script falls back to
  `echo '<password>' | sudo -S ...` and tries a list of weak passwords (`1234`, `12345`, `111111`, `123123`, ...).
- **`.b0s`**: a new name this weekend, uploaded 96 times, from `195.178.110.227` with the same sudo pattern. That IP
  also hit the real `sshd` on day one with service-themed usernames (`ansible`, `sol`, `eth-docker`, `jito`, ...).

## RedTail miner kit

On 2026-11-02 at 02:29 UTC one IP (`77.90.185.20`) uploaded `clean.sh`, `setup.sh` and `redtail.{arm7,arm8,i686,riscv,x86_64}`,
ran the cleaner, then appended its own SSH key (comment `rsa-key-20230629`, fingerprint below) to `authorized_keys`.
Multi-architecture binaries and a cleaner script that removes competing miners are typical of RedTail. The kit
appeared again from `2.57.122.74`/`.76` and `195.178.110.227`. Another session tried to start a `sshd`-named binary with a list of peer IPs, which looks like
a peer-to-peer botnet node.

## Proxy probing

1,754 `direct-tcpip` requests (the attacker asks the SSH server to open a TCP connection for them). Top targets were one
French host on port 2535 (197 times) and several Yahoo addresses on port 80. This is SSH servers being tested as open proxies.

## Credentials

Top usernames: `root` 4,534, `admin` 501, `345gs5662d34` 494, `0` 472, `ubuntu` 451, `user`, `deploy`, `test`.
Top passwords: `123456` (813), `345gs5662d34`, `3245gs5662d34`, `0`, `123`, `1234`.
The odd strings `345gs5662d34` and `3245gs5662d34` are a recognisable botnet signature: they are worth a signature in any detector.

## Lessons

1. **Volume is dominated by a few operators.** Nine hosts outweighed 851 others combined. Rank by campaign, not by raw count.
2. **Successful logins are not the signal on a honeypot**: commands and uploads are.
3. **Campaigns are identifiable by tiny artefacts**: one key fingerprint tied 428 IPs together.
4. **Moving the real `sshd` works.** After day one it was quiet while the honeypot took thousands of sessions a day.
5. **Free blocklists catch the loud infrastructure** (252 of 272 alerts tagged) but miss the long tail of one-time hosts.

## What BRUTU$ did and did not do

It raised alerts for the cluster, spray activity and the real-sshd probes, and tagged most of them with lists.
After the capture window I enabled the VirusTotal lookup (v1.16.0) on the server, so the main hashes below now
have verdicts. Only a hash is sent, never the file.

| File | Detections | VirusTotal family |
|---|---|---|
| `redtail.i686` | 38/75 | trojan.malxmr |
| `.16` dropper | 36/75 | miner.malxmr / rootkit |
| `redtail.arm7` | 36/75 | trojan.abminer |
| `redtail.riscv` | 35/75 | trojan.abminer |
| `.b0s` dropper | 34/75 | miner.processhider / rootkit |
| `redtail.arm8` | 34/75 | trojan.abminer |
| `mdrfckr` command output | 33/75 | trojan.shell / malkey |
| `redtail.x86_64` | 33/75 | trojan.malxmr |
| `setup.sh` | 28/75 | trojan.sagent |
| `clean.sh` | 22/75 | trojan.qwexlafiba |

So `.16`, `.b0s` and the RedTail kit are all Monero miners, with a process-hiding rootkit in the first two. A few
rare one-off uploads were not looked up yet (the background scan only covers the last day), and one downloaded file came back with 0 detections.

## Two things the data showed afterwards

**One botnet, two fingerprints.** The odd credentials `345gs5662d34` / `3245gs5662d34` were used by 415 IPs and
the `mdrfckr` key by 428. The two sets overlap heavily (409 IPs are in both), so they are very likely the same botnet: it logs in with
that password, then replaces `authorized_keys`.

**Clusters by network.** Grouping sessions by /24 shows the noise is operator-shaped. `109.160.32.0/24` (5 hosts)
made 37.5% of all sessions and `77.239.124.0/24` another 31.5%. The droppers come from different blocks
(`195.178.110.0/24`, `2.57.122.0/24`, `92.118.39.0/24`), all using the Go client.

Both ideas are now in BRUTU$ v1.17.0: static **signatures** (a login, command, file hash or client banner that
matches a known campaign is tagged at once) and **network clusters** in the dashboard and report.

## Indicators

Hints for defenders, not verdicts (VirusTotal detections are listed above).

| Type | Value |
|---|---|
| SSH key fingerprint (`mdrfckr`) | `SHA256:MkYY9qiVsFGBC5WkjoClCkwEFW5iSjcGQF7m4n4H7Cw` |
| SSH key fingerprint (RedTail session) | `SHA256:78gkKoLYeUW62etRipAiAw2jImcwCMnvC5BO9+3mOtY` |
| `mdrfckr` command output | `a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2` |
| `.16` | `a151d3f4f2422531f30a843ffb35479596c86722bb103bdf8591105687f9b125` |
| `.b0s` | `fba55fd42a6cb14c417c3922d09fbcd105bdce13aff48ef908e6a201174a535d` |
| `clean.sh` | `3f3a11bafabb1a35db913cfe51995f2e357d049e268860175876ae5a93d23892` |
| `setup.sh` | `1e70b63472772e3f5092ffe9c3573470e73590e6ab6d93fdcede1d368a5fd72d` |
| `redtail.arm7` | `d70f917e35813a7ae323e6b2b539d6dbbfc3a3a6599f1fed93430b14ca08b141` |
| `redtail.arm8` | `d1cac82f44b54b0fd244a9e4122811e9ae108a197c7a65a20fd2e7552683e68e` |
| `redtail.i686` | `8e1a67a5c03b3cd818f046c7a1605afccc0ee5ce437a0d099881f1872b54bc70` |
| `redtail.riscv` | `3f3bf218089d1488617d37f8a5116bb2791eb39ce06a1b5bc9a4cdfe5e94dd39` |
| `redtail.x86_64` | `f0aa83bbbd2c75e2f71ec16029ee5fcfad59f3a8efa30a500b815f0f6c18d987` |
| Cluster networks | `109.160.32.0/24` (5 hosts), `77.239.124.0/24` (4 hosts) |
| Dropper hosts | `195.178.110.227`, `195.178.110.30`, `77.90.185.20`, `2.57.122.74`, `2.57.122.76` |
