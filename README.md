# netverdict

[![PyPI](https://img.shields.io/pypi/v/netverdict)](https://pypi.org/project/netverdict/)
[![Python](https://img.shields.io/pypi/pyversions/netverdict)](https://pypi.org/project/netverdict/)
[![CI](https://github.com/serytia/netverdict/actions/workflows/ci.yml/badge.svg)](https://github.com/serytia/netverdict/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-GPLv2-blue)](LICENSE)

**The packet capture says whether the problem is the network, the application
or the host — with the evidence, and a suggested fix.**

🇫🇷 [Version française : README.fr.md](https://github.com/serytia/netverdict/blob/main/README.fr.md)

No more "it's the network / it's the app / it's the server" blame game.
`netverdict` reads a pcap (plus, when available, a snapshot of the host state
taken at the same moment), extracts the TCP signals that don't lie, and returns
an **argued verdict**:

```
$ netverdict analyze capture.pcapng

18 packets read — 18 TCP, 0 UDP, 0 ICMP, 0 other IP, 0 non-IP, 0 fragments, 0 unreadable — 1 conversations TCP
┌─────────  APP — 10.0.0.42:51006 -> 10.0.0.5:5432 [high confidence] ─────────┐
│ Slow application response, reception proven by a fast ACK                   │
│   * 3 exchanges: server ACK in 5 ms but response in 800 ms (p50), 0 loss    │
│                                                                             │
│ Suggested fix:                                                              │
│   The network delivered the request (immediate ACK) and then waited for     │
│   the application. Look on the APPLICATION SIDE of 10.0.0.5:5432:           │
│   1. Internal processing time (application logs at the same timestamp)      │
│   2. Downstream dependencies: database, third-party API, DNS resolution     │
│      done BY the server — the stall is often one hop further back           │
│   3. Exhausted thread/connection pool (requests queuing up).                │
└─────────────────────────────────────────────────────────────────────────────┘
```

The reasoning is what an expert applies when reading a pcap in Wireshark —
encoded in a deterministic rule engine:

| Observed signature | Verdict |
|---|---|
| Repeated SYN with no answer | NETWORK (silent DROP or unreachable host) |
| ICMP admin-prohibited | NETWORK (explicit REJECT, the device is identified) |
| Immediate RST to SYN | APP (nothing listening on that port) |
| Massive retransmissions | NETWORK (loss on the path) |
| Zero window | HOST (the application stopped reading its socket) |
| Fast ACK but slow response | APP (the delay is inside the server, evidence attached) |
| ICMP fragmentation-needed | NETWORK (MTU/tunnel) |
| RST mid-session | AMBIGUOUS (firewall timeout, IPS, or crash — who sent it?) |

## Install

```
pip install netverdict                # analysis: no system dependency
pip install "netverdict[explain]"     # + narrative summary via the Claude API (optional)
pip install "netverdict[evtx]"        # + direct reading of binary .evtx files
```

From source (to contribute):

```
git clone https://github.com/serytia/netverdict
cd netverdict
pip install -e ".[dev]"
pytest
```

100% Python (dpkt). No Wireshark/tshark needed, neither on the analysis
machine nor on the servers.

## Output language

Console output defaults to **English** since 0.7.0. The tool was born French and
still speaks it fully — one flag, or one environment variable so you never have
to repeat it:

```
netverdict analyze capture.pcap --lang fr
export NETVERDICT_LANG=fr                 # Windows: $env:NETVERDICT_LANG="fr"
```

`--lang` translates verdict titles, evidence, suggested fixes, the timeline,
most error messages, and the language requested from the model by `--explain`.
Set `NETVERDICT_LANG` to choose the language of the option descriptions in
`--help`. The capture scripts stay in French. For analysis, `--lang` beats
`$NETVERDICT_LANG`, which beats the default.

What `--lang` deliberately never changes: the verdict tokens (`RESEAU`, `APP`,
`OS`, `HOTE`, `AMBIGU`, `RAS`), `confidence` values and JSON keys. Those are
identifiers, not prose: they appear in user `--rules` files and in scripts
that filter the `--json` output. Translating them would break a
`verdict == "RESEAU"` check the day someone exports `NETVERDICT_LANG=en` —
with no signal at all. The *displayed* console label follows the language
(`NETWORK`, `HOST`...); the data doesn't move.

Custom rules (`--rules my-rules.yaml`) accept sibling fields
`title_en` / `evidence_en` / `remediation_en`. A rule without a translation
falls back to its French text whatever the requested language, without error.

## Usage

```
# Analyze an existing capture
netverdict analyze capture.pcapng
netverdict analyze capture.pcapng --json          # machine output
netverdict analyze capture.pcapng --explain       # + narrative summary (Claude API)

# Cross-reference with what changed in the infrastructure (timeline)
netverdict analyze capture.pcapng --events events.xml --syslog fw01.log --changes changes.jsonl
#   --events : Windows events (.evtx with the [evtx] extra, or an XML export:
#              wevtutil qe System /f:xml > events.xml)
#   --syslog : flat syslog files (mixed RFC3164/RFC5424 accepted)
#   --changes : dated infrastructure changes, in a JSON array or JSON Lines. Repeat for more files.
```

The tool that manages the infrastructure produces the file. netverdict reads
it offline, with no connection to that tool and no credentials. Each record
needs a `message` and a `ts` (ISO 8601 or Unix seconds). A time without an
offset uses the analysis host's local timezone and is marked approximate.
To read seven-digit timestamps from Microsoft Graph and Intune, netverdict
accepts 1 to 9 fractional digits in the ISO time of day. It truncates to
microseconds before applying the window, so `34.1234567` seconds becomes
`34.123456`. A change can therefore appear to fall exactly at the end of
the capture. UTC offsets with fractional seconds accept up to six digits.
The message must contain text within the first 300 characters kept for the
report. Use standard JSON numbers. A literal `NaN` or `Infinity` (including
`-Infinity`) invalidates
that JSON Lines record or the whole JSON array.
Here is a two-line `changes.jsonl` export.

```jsonl
{"ts":"2026-12-06T09:30:00+01:00","message":"Firewall policy applied","source":"intune","host":"pc-17","category":"change","ident":"FW-12"}
{"ts":"2026-12-06T08:31:00Z","message":"Spooler restarted","host":"pc-17","category":"service","severity":1}
```

The timeline window starts 15 minutes before the first packet of the capture
and ends at the last one, whatever their protocol. A last packet that does not
read as TCP and comes more than an hour after all the others does not count:
its date is usually wrong. With no TCP packets, all imported times are kept.
For each imported event and suspect, `source` names the producer and
`source_file` identifies the input file in the read counts, for example
`changes:changes.jsonl`. When names collide, the next file gets `#2`, then `#3`.

A resolution can receive suspects only if each of its TCP messages (DNS
query, retry or response) is the first DNS message in its direction on that
connection. Of the data segments captured in that direction, the first in
capture order must also have the lowest sequence number.

Truncating the ISO timestamp and rounding both the capture and change times
to floating-point seconds can hide a difference. At present-day dates, that
difference is less than 1.25 microseconds. A change that then falls on the
boundary is included.

If the infrastructure change closest to the capture is more than 24 hours
away from it, the report says so in one line and the JSON carries a
`clock_warning` key. The capture and change times do not overlap, for
example with a trace timed from a VM's boot, so none of these changes can be
linked.

```
# Timezone of RFC3164 lines (the format carries NONE). Required whenever the
# syslog does not come from a machine set like the analysis host: otherwise
# events shift out of the window, silently.
netverdict analyze capture.pcapng --syslog central.log --syslog-tz UTC
netverdict analyze capture.pcapng --syslog fw01.log    --syslog-tz Europe/Paris
netverdict analyze capture.pcapng --syslog fw01.log    --syslog-tz +02:00
#   UTC / IANA name / fixed offset. The IANA name handles DST.
#   No effect on RFC5424 lines, which carry their own timezone.

# WHERE are packets getting lost? Two captures of the same traffic, two points.
netverdict compare upstream.pcap downstream.pcap
#   upstream = near the client, downstream = near the server, captured
#   SIMULTANEOUSLY. A segment seen upstream and missing downstream was lost
#   BETWEEN the two points; if all are accounted for, the middle path is
#   cleared and the search moves past it. It is the only way to settle the
#   question without guessing. The two machines' clocks do not need to be
#   synchronized: the offset is estimated, and the tool stays silent about
#   latency rather than inventing one when it cannot estimate it.
#   EXPERIMENTAL: see "Known limits" before trusting a NETWORK verdict from it.

# WHO owned the socket? The answer EVEN IF the process is already dead.
netverdict analyze capture.pcap --audit /var/log/audit/audit.log   # Linux
netverdict analyze capture.pcapng --events sysmon.xml              # Windows (Sysmon)
netverdict analyze capture.pcapng --events security.xml            # Windows (native WFP)
#   WFP = native Windows auditing, with NO agent to install:
#     auditpol /set /subcategory:"Filtering Platform Connection" /success:enable
#     wevtutil qe Security /f:xml > security.xml
#     auditpol /set /subcategory:"Filtering Platform Connection" /success:disable
#   (very verbose: enable only for the duration of the diagnosis. 5157 also
#    names the process whose connection got BLOCKED — Sysmon stays silent.)
#   The host snapshot is taken at ONE instant: it misses a process that
#   exited before the capture ended. A journal dates every connection at
#   establishment time — attribution becomes retroactive.
#   Linux  : rule to load (once) —
#            auditctl -a always,exit -F arch=b64 -S connect -k netverdict_connect
#            (persistent: a file in /etc/audit/rules.d/)
#   Windows: Sysmon with NetworkConnect enabled —
#            sysmon -c netverdict/capture/sysmon-netverdict.xml
#   If the source is present but the rule is missing, the tool SAYS SO
#   instead of returning a silent report.
# The report adds the changes from the 15 minutes before the capture
# (service installed, firewall rule reloaded, switch to battery power...)
# and flags those that closely precede the incident.
#
# Relevant changes appear under "Check these first" in the verdict panel for
# each affected TCP flow, DNS resolution or UDP conversation.
# A `*` marks a change type that can produce that exact verdict (firewall
# rule -> NETWORK, service crash -> APP, battery -> OS).
# It is a RANKING of suspects, never a causality conclusion:
# unrelated changes stay listed, further down.

# Assisted capture: traffic + host state in one go (admin/root console)
netverdict capture --duration 60                  # Windows: pktmon (native) / Linux: tcpdump

# List the verdict rules
netverdict rules
```

Exit code: `0` = nothing abnormal, `1` = at least one verdict, `2` = error.

Assisted capture is **truncated by default** (128 bytes/packet on Windows,
96 on Linux): enough for the analysis, and light.

**This is NOT a guarantee of credential absence**, contrary to what this
README claimed before 2026-07-25. Truncation cuts at N bytes *from the start
of the frame* — a packet shorter than N is therefore captured IN FULL,
payload included. Measured:

| Payload | `-s 96` | 128 B |
|---|---|---|
| `PASS hunter2` (cleartext POP3/FTP) | **complete** | **complete** |
| `USER admin` + `PASS ...` | **complete** | **complete** |
| `{"token":"eyJhbGciOi..."}` | **complete** | **complete** |
| `Authorization: Basic ...` header (51 B) | 42/51 B | **complete** |

In other words: truncation removes large transfers, not short secrets — and
cleartext authentication protocols are precisely short. Treat a bundle as
sensitive data: review it before sharing it, and reserve the full-packet
options of the capture scripts (`capture.ps1 -FullPackets` on Windows,
`capture.sh -s 262144` on Linux, up to 262,144 bytes per frame) for when
they are necessary and deliberate.

`--explain` never sends the pcap. It does send the JSON report, and that
report contains more than verdicts: IP addresses, ports, resolved DNS names,
and — when host sources are used — process names, usernames, and **the
message body of every timeline entry** you passed with `--events` /
`--syslog` / `--audit` / `--changes`. See [SECURITY.md](https://github.com/serytia/netverdict/blob/main/SECURITY.md).
The model it calls, Claude Opus 5.6, requires Anthropic's 30-day data
retention. An organization with zero data retention gets an API error instead
of the summary, unless Anthropic has cleared it for that model; the report
itself is unaffected.
With `--json`, the narrative summary goes to standard error: standard output
carries nothing but the JSON.

## How it works

Two strictly separated stages, like decoders/rules in Wazuh:

1. **Measurement** (`pcap.py`, `flows.py`, `signals.py`): reading the capture,
   rebuilding TCP conversations, computing the signals — retransmissions
   (excluding capture duplicates and keepalives), RTT, zero window,
   application request->response delay, server ACK delay, attached ICMP.
   Facts only, no judgment.
2. **Verdict** (`rules/`): declarative YAML rules — conditions on the signals,
   verdict, confidence, interpolated evidence, written remediation. Every
   threshold is commented with its justification.

Add your own rules: `netverdict analyze ... --rules my_rules.yaml`
(same format as `netverdict/rules/builtin.yaml`). A flow's verdict is that of
the highest-priority rule that applies (50 by default); at equal priority,
built-in rules come first. "Healthy transport" has priority 10: to rank
ahead of it, a custom rule needs 11 or more.

## Platforms

| | Analysis (`analyze`) | Assisted capture | Process <-> flow join |
|---|---|---|---|
| Linux | yes | `capture.sh` (tcpdump + ss) | `--audit` (auditd) |
| Windows | yes | `capture.ps1` (pktmon, native) | `--events`: Sysmon EID 3, **or WFP 5156/5157 with no agent** |
| macOS | yes | no — capture with `tcpdump`, then analyze | no |

`compare` (two captures, two points) works on all three.

CI: Linux/Windows/macOS x Python 3.11-3.13, plus one job under a shifted
timezone, one with the extras installed, one against the built package.

## Validation status

- **Validated**: over 1,100 automated tests, green on Linux, Windows and macOS
  (Python 3.11 to 3.13) and under a shifted timezone; depending on the
  platform and the installed extras, a few are skipped.
- **Validated against a kernel**: 8 failure scenarios reproduced by a real
  Linux kernel (netem, iptables, real sockets — `lab/`), plus the auditd join
  against a real auditd journal. The resulting pcaps serve as fixtures.
- **DNS validated against real servers**: 9 more scenarios answered by
  dnsmasq 2.91 and BIND 9.20 in network namespaces (`lab/dns_scenario.sh`).
  A `netem delay 1500ms` is measured at 1501 ms, including on a capture taken
  at `-s 96` where the answers are unreadable. That confrontation found one
  real defect — a TCP/53 retry merely *attempted* counted as a *successful*
  one, which silenced the verdict in exactly the case it exists to catch —
  and three defects in the test bench itself.
- **UDP validated against a kernel**: 5 scenarios (`lab/udp_scenario.sh`)
  where the ICMP errors are emitted by the Linux stack itself. One of them is
  a NEGATIVE WITNESS: a one-way syslog flow, on which netverdict must stay
  silent. It caught a real defect — the first version of the rule accused any
  unknown port, and five syslog datagrams were enough to raise a panel and
  flip the exit code.
- **Validated on a real incident**: full Windows capture chain (pktmon ->
  analysis) against a slow service, a closed port and a filtered port — all
  three verdicts exact.
- **Not done yet**: production incidents suffered (not provoked). Verdicts are
  an instrumented starting point, not an oracle — AMBIGUOUS is an owned
  verdict, and the report says what it could not read.

What these validations cost, and why they are listed here: each one found
defects that tests on fabricated data could not see — retransmission
detection broken by TSO/GSO, `pktmon` announcing one frame type and writing
another, `auditd` whose default format is not the one in its documentation,
and Windows failures triggered by Linux data. Hand-written fixtures describe
the tool you imagine; real execution describes the one that exists.

## Known limits (v1)

- TCP, DNS and UDP (IPv4/IPv6). No QUIC, no fragment reassembly. The
  packet-count line always adds up, so you can see what was left out.
- **UDP verdicts rest on ICMP, never on silence.** A closed port or an
  explicit REJECT is an act and yields a firm verdict; the absence of a reply
  is nothing, because syslog, NetFlow, StatsD and SNMP traps emit blind by
  design. Only ports known to answer (NTP, SNMP, RADIUS, TFTP, IKE…) allow
  anything to be said about a silence, and even then the verdict is
  AMBIGUOUS — a service can receive and deliberately ignore (unknown RADIUS
  secret, wrong SNMP community), which is indistinguishable from a DROP seen
  from the client.
- **DoH and DoT are invisible.** Encrypted resolution rides TCP/443 or
  TCP/853 and looks like any other connection. If a host resolves over DoH,
  netverdict sees the TCP flow to the resolver and nothing about the names.
- DNS answers are the first casualty of a tight snaplen: `tcpdump -s 96`
  leaves 54 bytes of DNS message on Ethernet/IPv4, 34 on Ethernet/IPv6, and
  under `tcpdump -i any` (SLL2 header) 48 over IPv4 and 28 over IPv6:
  enough for the header and a short question, rarely enough for the answer
  records. The resolved addresses are lost, so flows cannot be named. A
  long name is cut as well, beyond 40 characters on Ethernet/IPv4, 20 on
  Ethernet/IPv6, 34 over IPv4 and 14 over IPv6 under `-i any`: query and
  answer are then matched by their transaction ID, and the verdict shows
  the beginning of the name followed by `...`; when the cut only takes the
  type, it shows as `?`. The transaction ID and the response code (RCODE)
  live in the first 12 bytes of the message; the other half of an extended
  code (BADVERS, BADCOOKIE) is in the OPT record, which is not read in a cut
  answer: BADVERS then reads as NOERROR. What the cut mostly skews is
  how queries are grouped into resolutions and how answers are matched to
  them: without the whole name or without the type, two different queries
  can read as a single retried one, a retry as two queries, and an answer
  find no query. The list below is not closed: the cut can skew the DNS
  verdict both ways, a lost failure (exit code 0) as well as a false alert
  (exit code 1). Replayed shapes where the verdict is wrong:
  - two queries the cut makes identical (two names that start the same
    within the captured bytes, or two types of one name when the type is
    cut), from the same client (and, when the name is cut, from the same
    port or with the same transaction ID), the second one sent 0.5 s or
    more after the first, still unanswered: they can read as a single
    retried resolution. A failure of the first one (no answer, slowness)
    then disappears, replaced by an answer after retry or by a slowness
    that never happened; and when the first one is answered after the
    second one left, healthy traffic can come out "answered after retry",
    NETWORK, exit code 1;
  - the same query sent again with a NEW transaction ID, less than 0.5 s
    after the previous one, when the name or the type is cut: nothing then
    tells it apart from the A and AAAA queries a libc sends together, and
    it reads as a second resolution. If one of them stays unanswered, the
    alert remains but says "no answer" where the full capture says
    "answered after retry"; if both get their answer, the retry may go
    unseen, and the exit code turn from 1 to 0;
  - a retry that changes both its port and its transaction ID, when the
    name is cut: it reads as a silent server followed by a fast answer,
    where the full capture sees a slow answer after retry;
  - the A and AAAA queries for one name sent with the SAME transaction ID,
    when the name or the type is cut: they can read as a single retried query,
    or as two unanswered queries when a query and its answer are not cut at
    the same place (a VLAN tag on one side only, for instance): NETWORK,
    exit code 1, on healthy traffic; on a failure, "no answer" instead of
    the SERVFAIL or the missing TCP retry the full capture reads;
  - a query sent from the same port with the same transaction ID as an
    earlier query already answered, when a query and its answer are not
    cut at the same place and the cut, of the queries or of the answers,
    does not tell the two apart (the same query sent again as is, or
    another name that differs only beyond the bytes captured on one side:
    the two names can then show as different): the answer to the second
    one may stay orphaned, and the query come out "no answer", including
    in place of a SERVFAIL. When the client sends its queries again
    because an answer was missing, the alert for that missing answer is
    already there, and the exit code does not change; otherwise, NETWORK,
    exit code 1, on healthy traffic;
  - an answer that closes another query than its own: its query is not in
    the capture (a packet dropped by the kernel), or it is the copy of an
    answer already received, arriving after a new query (port mirror,
    capture on two interfaces). That other query must come from the same
    port with the same transaction ID, and the cut must not tell it apart
    from its own (another type of the same name, or another name with the
    same beginning, when the name or the type is cut). A failure of that
    query (SERVFAIL, no answer) is then lost: exit code 0 where the full
    capture gives 1. The other way round, when its own query is missing
    from the capture, a failure carried by the answer (SERVFAIL, NXDOMAIN,
    TC without TCP retry) is put on the other query, which is healthy: exit
    code 1 where the full capture gives 0;
  - a TCP retry after a truncated answer (TC) that goes over a TCP/53
    connection opened more than one second earlier, when the capture keeps
    less than 12 bytes of the DNS message carried by TCP: the retry can go
    unseen, and the verdict can report "no TCP retry", NETWORK, exit code
    1, usually with the warning about cut TCP/53 connections (see the next
    shape); a packet of the retry whose TCP header the cut takes (over IPv6
    with an extension header for instance) does not trigger it on its own;
  - a TCP/53 connection carrying several exchanges in a row, with a cut
    segment: an unfilled gap stops the reader in that direction. If an
    answer is missed, its query can come out as "no answer", NETWORK, exit
    code 1, or "the capture ends too early", AMBIGUOUS. All TCP messages in
    one direction carry the time of its first packet with retained data,
    and the wait starts at the first attempt of the resolution, which can
    be much earlier than the query in question. If the gap hides a query,
    its answer can become an orphan and a failure (SERVFAIL, NXDOMAIN) can
    disappear from the report: the exit code can then change from 1 to 0.
    At the default snaplen of `capture.sh` (`-s 96`, on `-i any`), a query
    carried by TCP, alone in its segment, is cut as soon as its name is
    longer than 4 characters over IPv4 (16 without TCP timestamps; 4 more
    with SLL, the link header of older tcpdump, instead of SLL2), and
    whatever the name over IPv6 without timestamps on SLL2; two queries
    sharing a segment often are too. If a gap stops the reader within the
    first query, that query can still be read if its length prefix and
    twelve header bytes were kept, and the following queries are missed;
    over IPv6 with timestamps, DNS carried by TCP is as a rule not read at
    all. A warning then counts, as a rule, the TCP/53 connections where the
    cut hides at least one DNS message the full capture would read (at
    least its header); it does not change the exit code. A malformed packet
    or a truncated file can trigger it too. A cut that only falls in the
    last message of a direction, its header read, is usually not counted:
    that message is read, and nothing comes after it. Nor, as a rule, is
    the rest of a direction after a segment longer than 8,192 bytes (large
    zone transfer, segments merged by GRO or TSO): the reader keeps only
    the first 8,192 bytes of a segment, and the full capture reads no
    further unless a retransmission covers the rest; a query whose answer
    comes after it can then come out "no answer", NETWORK, exit code 1,
    even with full frames. The same goes after a packet the capture lost.
    The warning rebuilds from the cut capture what the full capture would
    read, and cannot always: after such a loss, it may count the
    connection, because the warning can mistake that loss for a hole only
    the cut made (a packet stripped of its TCP header, a segment whose IP
    header announces a zero length when the capture does not keep its
    original length); and when the cut hides a packet the full capture
    reads, it may stay silent. A segment can carry a zero IP length, for
    example on an LSO or TSO send captured before segmentation: on Windows
    Server 2025, pktmon, used by `capture.ps1`, recorded a zero IP length
    for all 19 sends of the HTTP body in the test. For this warning, the
    TCP payload can be estimated from the original frame length recorded
    by pktmon or tcpdump; bytes after TCP, such as an FCS, can inflate the
    estimate. Without a usable original length, the cut can go unnoticed
    in that direction: in the 128-byte test without a usable original
    length, with an A answer and an AAAA answer for the same name, each
    longer than one MSS, the second is not read, its query comes out "no
    answer", NETWORK, exit code 1, and neither direction triggers the
    warning.

  When the capture does not even keep the first 12 bytes (IPv6 at
  `-s 68`), DNS is not read at all: no DNS rule applies (SERVFAIL,
  REFUSED, NXDOMAIN, slowness, single unanswered query, truncated answer
  without TCP retry, answered retry), and the exit code can be 0; a
  warning says that too-short UDP/53 datagrams were ignored. When only
  the answers lose them (uneven cut), the queries can come out "no
  answer", exit code 1, on healthy traffic.

  `capture.sh` captures on `-i any`. At `-s 256`, on SLL2 with no IPv4
  options or IPv6 extensions, a simple UDP query with a 170-character
  name still fits. With 12 bytes of TCP options, the data budget per
  segment is 164 bytes over IPv6 and 184 over IPv4. Two DNS messages in
  the same segment count together. Longer headers reduce these budgets.
  Use `capture.sh -s 262144` to keep up to 262,144 bytes per frame.
- Reading DNS carried by TCP also errs on full captures, in known shapes.
  A TCP retry after a truncated answer that goes over a TCP/53 connection
  already open can come out "Truncated DNS answer and no TCP/53 retry
  observed", NETWORK, exit code 1, on healthy traffic. After a
  retransmission longer than a copy already captured at the same sequence
  number, after an accepted TCP Fast Open, or on a capture that starts on
  a keepalive probe or in the middle of an answer, the rest of a direction
  may not be read: a failure that follows can be lost, or a query come out
  "no answer". If the base IPv6 header points to an atomic fragment,
  followed by Destination Options and then TCP, dpkt 1.9.8 cannot decode
  the packet. In the Ethernet and SLL2 captures tested, packets from that
  connection count as unreadable and no TCP flow is reported.
- On a pktmon capture of a Windows sender (`capture.ps1`), a send longer
  than one MSS can have a zero IP length. If the capture keeps only part
  of the TCP payload, the report can undercount the bytes sent. In the
  measured HTTP transfer, captured at up to 128 bytes per frame, the
  report shows 1,487 client-to-server bytes for 400,081 sent. Each of the
  52 distinct packets appeared twice in this capture, and some duplicates
  remained after filtering.
- `compare` is experimental: it matches segments by exact sequence number
  and length. Between two real hosts, segmentation offload (TSO, GSO, GRO)
  can cut the same bytes differently at each capture point, and `compare`
  then reports a loss that did not happen. Disable offload on the capture
  interfaces, or treat a NETWORK verdict from `compare` as a lead to confirm.
  The same goes for two captures that do not cover the same time span: what a
  connection exchanged before the second one started, or after it stopped, can
  be counted as lost.
- Capture duplicates (the same frame seen twice by `tcpdump -i any` on a
  host with a bridge or a VLAN sub-interface) are dropped when two packets
  are identical in everything that was read and less than 100 µs apart. Two
  limits follow. Over IPv6, which has no IP identification field, duplicate
  ACKs sent within 100 µs differ from such a duplicate only by their SACK
  blocks: without SACK, or when the snaplen cuts them (`-i any -s 96` with
  TCP timestamps), they are dropped too and the loss they report can go
  unseen; `capture.sh -s 256` keeps those blocks. Over UDP, two distinct
  datagrams of the same length, sent within 100 µs without an IP
  identification and identical in the captured bytes, are counted once when
  their checksum does not tell them apart (capture taken on the sending
  host, checksum computed by the NIC).
- For each TCP connection, RTT is measured separately between the capture point
  and each endpoint using handshakes and pure ACKs of data. Delayed ACKs can
  still raise p95 on that leg.
  No rule therefore returns a NETWORK verdict on p95 alone. A high p95 is not
  ignored either: a healthy median with a significant tail produces an
  explicit AMBIGUOUS verdict ("latency spikes the capture cannot attribute")
  that names both possible causes — path jitter or delayed ACK — and gives
  what is needed to separate them. Neither a false network verdict, nor a
  false "transport healthy".
- Path jitter can only be judged within one connection: it takes several
  measurements on the same leg. Short connections (one or two measurements
  each) captured under jitter each come out as "transport healthy": the lab
  `jitter` scenario (8 short HTTP requests under `netem delay 60ms 50ms`) is
  in that case and is no longer flagged on latency. Versions up to 0.9.0
  flagged it by comparing the two directions of the path, which also blamed
  any slow but stable link. The only signal that capture keeps is a resend
  on one of its eight flows, which the client reports as received twice
  (DSACK): that flow comes out AMBIGUOUS, and the capture exits with code 1.
  It is the reason the tolerance in the next item has a floor.
- A resend that the peer reports as received twice (DSACK, RFC 2883) is still
  counted as a retransmission, but it is also counted separately
  (`retrans_inutiles`) and the report says so. Two effects. The three loss
  verdicts (`retrans-heavy`, `perte-rafale-unique`, `perte-sans-reprise`) and
  the fallback alert show how many of their resends are in that case: close
  to the total, it is the signature of acknowledgements that are late or lost
  on the return path, or of a path that reorders or duplicates, rather than
  of a link losing packets in the direction of the resend. And a flow whose
  ONLY data resend is in that case stays a healthy transport, with evidence
  that says so: on a short exchange, that single resend exceeded the 1 %
  threshold and pushed a healthy flow into an alert (2026-12-03 bench: 15
  healthy captures out of 486, that is 5 takes of 62-segment exchanges, each
  kept in three forms). It is a tolerance, not a proof. A DSACK establishes
  that the peer received those bytes twice, not that the original had
  arrived in time: a late acknowledgement, an acknowledgement lost on the
  return path, a packet duplicated by the network, and a loss repaired by a
  resend that the network duplicates, all produce the same DSACK, and a
  capture cannot tell them apart. So the tolerance has three bounds.
  - A single resend: from two resends on, the flow is judged as before.
  - No other sign in the flow. First, no other re-sent packet: a repeated
    SYN or SYN/ACK, a bare FIN sent again, a keep-alive or window probe, a
    repeated last byte, bytes that come by again within 3 ms (fast copy or
    capture reordering, which nothing tells apart) and a segment overlapping
    another one are not counted as retransmissions. They are counted
    separately (`renvois_hors_compte`), and a single one removes the
    tolerance: without that bound, a dead path or a vanished peer came out
    healthy as soon as it also carried one resend reported as received
    twice. Second, neither side asked again with three identical
    acknowledgements in a row: such a burst says a segment did not arrive in
    its place, loss or reordering.
  - At least 20 data segments. Below that, this resend may be the only
    witness of a path that delays: the `jitter` scenario above is made of
    4-segment flows. 20 is a chosen floor, not a measured one: nothing was
    measured between those 4 segments and the 62 of the bench exchanges.

  Three reading limits. At `-s 96`, the DSACK block of an IPv6 packet that
  also carries timestamps is cut off and is not seen (`capture.sh -s 256`
  keeps it). Only the last 256 resends of each direction are matched against
  a DSACK. And `renvois_hors_compte` only bounds this tolerance: a flow with
  NO counted retransmission whose SYN was lost, whose FIN is never
  acknowledged or whose peer stopped answering probes still comes out as
  "healthy transport". That blind spot predates this version and is not
  fixed in it.
- A send from the client that the server acknowledges and never answers is NOT
  an alert. The flow comes out as "Healthy transport; the client's last send
  got no reply", exit code 0, with how long the wait lasted and what bounded
  it (end of the capture, close by the client or by the server). The console
  report shows it with its evidence instead of folding it into the
  healthy-conversations line. In a capture, a silent application, a long-poll
  in progress and a message that expects no reply look the same: on two
  captures of servers in normal service, 24 flows out of 217 ended on an
  acknowledged send that had been waiting at least 500 ms for a reply when
  the capture stopped. The line appears from 500 ms, the threshold beyond
  which a reply that did arrive is already called slow. Its limits:
  - The wait is measured up to the last packet of the capture. If nothing
    follows the acknowledgement there (capture filtered on that single flow,
    or an interface where that flow is alone), it comes down to that
    acknowledgement's delay: the line does not appear, unless that
    acknowledgement itself took 500 ms or more, and the flow comes out as
    "healthy transport" as before. On the 2026-12-03 bench, the line
    appears in 6 of the 11 captures of a silent application; the other 5 are
    in that case.
  - A flow whose opening is not in the capture does not get this line (22 of
    the 24 flows above).
  - Taken on the client side, the capture does not say whether a reply left
    the server and was lost on the way.
  - Any data from the server ends the wait: of two pipelined requests where
    only the first gets its reply, the second is not reported.
  - A close by the client bounds the wait: a request immediately followed by
    its FIN (half-close) is not reported, even if the server still had to
    answer. A send made after the server closed (FIN or RST) opens no wait.
  - The wait starts at the send, not at its acknowledgement: if the
    acknowledgement itself was late, the displayed duration includes it, and
    the evidence gives that delay.
  - Two captures merged into one file: the gap between them is counted as a
    wait.
  - A one-byte keep-alive probe, sent by a client that has not sent any data
    yet, is taken for a send: the line may then appear with "1 bytes in
    all". That reading flaw predates this version.
- A latency plateau carried only by segments sent alone (one segment,
  nothing else outstanding, acknowledged late) is not flagged: from a single
  capture point, a path that got slower and a receiver delaying its ACKs
  produce exactly the same packets. One late acknowledgement covering
  several segments settles it, and the flow is then reported as NETWORK. A
  capture taken at the other end settles it too.
- Client/server direction estimated heuristically if the capture starts
  mid-session (flagged in the report).
- The host snapshot comes from a single machine (the one where the capture
  was launched). It is taken at ONE instant: it misses a process already dead
  by the end of the capture. The Sysmon join (Event ID 3) is retroactive and
  recovers it.
- Process <-> flow join: match on the EXACT four-tuple (both directions
  tested), TCP only, with 60 s of clock tolerance between capture and
  journal. A client port reused during the capture yields several candidates:
  the closest to the flow start is kept, and the report flags the ambiguity
  rather than hiding it.
- RFC3164 syslog (no timezone): by default timestamps are interpreted in the
  analysis machine's timezone, and the affected timestamps are marked `~` in
  the report. A UTC source read from a machine on local time then shifts OUT
  of the window, and the report shows "no infrastructure changes detected" —
  to be read as "nothing was retained", not "nothing changed". **Fix with
  `--syslog-tz`** (see Usage): timestamps become exact, the `~` disappears
  and the delay before the incident is given to the second.
- `--syslog-tz` with a FIXED offset (`+02:00`) is wrong on either side of a
  DST switch: a file that crosses the fall-back transition will be misdated
  on one half. Prefer an IANA name (`Europe/Paris`), which handles DST. On an
  ambiguous hour (the one that exists twice at fall-back), the first
  occurrence is kept.
- **Late-applied policies.** Suspects are searched up to 300 s before a
  transaction starts. An Intune policy changed earlier is not linked, even if
  the device only applied it later.
- **"Precedes the incident" marker.** In the timeline, it is still based on
  the first failing TCP flow, not on a DNS resolution or a UDP conversation.
- **Clock warning.** It compares changes with the first and last frames
  seen. An aberrant frame dated far in the future can silence it.

## Roadmap

- v1.1 (done): multi-source timeline — Windows events (EVTX/XML) + syslog to
  answer "what changed in the infrastructure just before?".
- v1.2 (done): `--syslog-tz`, change->verdict correlation, retroactive
  process<->flow join via Sysmon Event ID 3. To enable the source (admin
  console):

  ```powershell
  sysmon -i -accepteula <path>\netverdict\capture\sysmon-netverdict.xml
  ```

  This configuration enables ONLY Event ID 3 (NetworkConnect), disabled by
  default in the Sysmon shipped with Windows 11 24H2. The 21 other event
  types are left `onmatch="include"` with no rule, which keeps them off —
  you don't turn on a full journal for one join.
- English output (`--lang en`) — done, see above.
- DNS resolutions (done): see below.
- Log bursts and scan windows (done): see below.
- v2: capture driven from both sides (client AND server) and comparison.

## DNS: the time TCP cannot show you

A slow resolution happens **before the SYN**. It is therefore outside
everything the TCP stage can measure — which is why, until v0.7, a capture
where the user waited 2.4 seconds produced this:

```
13 packets read — 10 TCP, 0 UDP, 0 ICMP, 0 other IP, 0 non-IP, 0 fragments, 0 unreadable
[CLEAN] 1 conversation(s) with healthy transport          # exit code 0
```

The TCP verdict was right. The silence was not: three packets had vanished
from the count, and any monitoring wired to that exit code read "nothing
wrong". Now:

```
13 packets read — 10 TCP, 3 UDP, 0 ICMP, 0 other IP, 0 non-IP, 0 fragments, 0 unreadable

DNS resolutions — what happened BEFORE the connections
┌──────────  NETWORK — DNS api.corp.local (A) [high confidence] ──────────┐
│ Slow DNS resolution: the delay happens before the connection            │
│   * api.corp.local (A) resolved in 2400 ms by 10.0.0.53 after 2 queries │
│   * addresses returned: 10.0.0.5                                        │
│   * connection(s) that followed: 10.0.0.5:443                           │
└─────────────────────────────────────────────────────────────────────────┘
[CLEAN] 1 conversation(s) with healthy transport          # exit code 1
```

What it decides, from the same deterministic rule engine (`scope: dns`):

| Observed | Verdict |
|---|---|
| Repeated queries, no answer | NETWORK (resolver unreachable or filtered) |
| Answer only after retransmission | NETWORK (loss on the DNS path) |
| Answer in more than a second | NETWORK (the delay is before the connection) |
| SERVFAIL | APP (resolver fails: upstream, DNSSEC, broken zone) |
| REFUSED | NETWORK (ACL on the resolver) |
| NXDOMAIN | APP (typo, search suffix, missing record) |
| TC=1 with no TCP/53 retry | NETWORK (firewall allows UDP/53, forgot TCP/53) |
| One query, no answer, capture ends | AMBIGUOUS (undecidable, and it says so) |

DNS carried over **TCP/53** is decoded too (2-byte length prefix, segments
reassembled): a truncated answer followed by a successful TCP retry is no
longer mistaken for a failure. mDNS (5353) is decoded and counted, but the
accusing rules stand down there — a multicast question with no answer is how
the protocol works.

## UDP: what a datagram lets you say

| Observed | Verdict |
|---|---|
| ICMP port-unreachable | APP (nothing is listening — the UDP twin of RST-to-SYN) |
| ICMP administratively-prohibited | NETWORK (a device names itself and filters) |
| ICMP fragmentation-needed | NETWORK (datagram too large for the path) |
| A known request/reply service stays silent | AMBIGUOUS (DROP, or the service ignoring you) |
| Two-way exchange, no ICMP | CLEAN |
| Anything else with no reply | *nothing* — see the limits above |

Before v0.8 a stopped UDP service (RADIUS, SNMP, a syslog collector) produced
no verdict at all and exit code 0, even though the ICMP was sitting decoded in
the capture: it was attached to nothing.

Flows are also named: a TCP conversation preceded by the resolution that
produced its address carries that name, and — only when the resolution
immediately precedes it — the time it cost.

Rules live in `netverdict/rules/dns.yaml`. Your own `--rules` file can hold
both kinds: a rule is routed by its `scope` field (`flow` by default), so a
DNS rule never gets evaluated against a TCP flow by accident.

## Log bursts and scan windows

A server goes down minutes after a vulnerability scan. Everyone blames the scan.
The logs show an application in an SQL error loop writing ~900 lines a minute:
that is what took it down. netverdict reads both facts and, crucially, places
them relative to each other:

```
netverdict analyze loss.pcap --syslog central.log --syslog-tz UTC
```

* **Log bursts** (`--syslog`): a `(host, program)` pair writing at least 200
  lines a minute, and at least 20x its own baseline. Reported with its volume,
  its span, its peak and the line that repeats.
* **Scan windows** (read from the capture alone, no options needed): one client
  probing 30 or more distinct ports of the same server within 120 seconds, mostly
  SYNs with no data. Reported with its **start and end** — the end is what
  clears a scan, and it is in the JSON too (`scans[].end`).
* When both are present, one line settles it: *"the scan ended 180 s before the
  burst started"* or *"the burst started while the scan was running"*. Without
  `--syslog-tz` the syslog hour is a guess, so that line rounds to the minute
  (*"about 3 min ... (source time approximate)"*) instead of claiming seconds,
  and the overlap line carries the same marker (*"... while the scan was
  running (source time approximate)"*): an overlap read on a guessed hour is a
  likely coincidence, not a measurement.

Neither is a verdict. Both are suspects attached to the flows, DNS resolutions
and UDP conversations they could plausibly explain, and a scan that ended
before the trouble started is exactly what the
report is for. To replay the demo with a burst in the corpus:
`python lab/gen_syslog_corpus.py --burst app-billing:900:-180` (off by default).

## License

GPL-2.0
