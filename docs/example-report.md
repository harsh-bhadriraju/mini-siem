# Incident 1: Login after repeated failures: 203.0.113.45

| Field | Value |
|---|---|
| Severity | critical (score 100 of 100) |
| Status | open |
| Verdict | not decided |
| First activity | 2026-12-14 02:01:00 UTC |
| Last activity | 2026-12-14 02:31:00 UTC |
| Addresses | 203.0.113.45 |
| Accounts | deploy@web01, support2@web01 |
| Attack stages | Reconnaissance, Initial Access, Persistence, Privilege Escalation, Credential Access |

## What was detected

| Time (UTC) | Severity | Finding | ATT&CK | Detail |
|---|---|---|---|---|
| 2026-12-14 02:01:00 | medium | Port scan | T1595.001 | 203.0.113.45: 40 different ports |
| 2026-12-14 02:06:00 | medium | Web attack pattern | T1190 | 203.0.113.45: 3 event(s), first: 404 GET /item?id=1%20UNION%20SELECT%201,2 HTTP/1.1 |
| 2026-12-14 02:10:00 | medium | Brute force login attempts | T1110.001 | 203.0.113.45: 64 events |
| 2026-12-14 02:18:00 | high | Login after repeated failures | T1078 | 203.0.113.45: deploy logged in to web01 after 64 failures |
| 2026-12-14 02:31:00 | high | Login after repeated failures | T1078 | 203.0.113.45: support2 logged in to web01 after 64 failures |
| 2026-12-14 02:18:00 | medium | Login from a new external address | T1078 | deploy: first login from 203.0.113.45 (known addresses: 1) |
| 2026-12-14 02:20:00 | medium | Root shell through sudo | T1548.003 | deploy: 1 event(s), first: root: /bin/bash |
| 2026-12-14 02:22:00 | medium | New account created | T1136 | support2: 1 event(s), first: new user: name=support2, UID=1009, GID=1009, home=/home/support2, shell=/bin/bash |

## Recommended actions

- Check what the address did next, and confirm that only needed ports are open.
- Check the response codes. A 200 answer needs a closer look at the application and server.
- Block the address, and check whether any login from it succeeded.
- Contact the account owner. If they did not log in, end the session, reset the password and review every action.
- Ask the user whether they were travelling or using a new network.
- Confirm that this user needed a full root shell.
- Confirm the account with an administrator. Disable it if nobody requested it.

## Analyst notes

No notes.

## Evidence

111 log lines triggered the detections. Runs of similar lines are shortened.

    2026-12-14T02:01:00+00:00 web01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.45 DST=10.0.0.2 LEN=44 TTL=241 PROTO=TCP SPT=54321 DPT=5404 SYN
    2026-12-14T02:01:00+00:00 web01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.45 DST=10.0.0.2 LEN=44 TTL=241 PROTO=TCP SPT=54321 DPT=5618 SYN
    ... 38 similar line(s)
    203.0.113.45 - - [14/Dec/2026:02:06:00 +0000] "GET /item?id=1%20UNION%20SELECT%201,2 HTTP/1.1" 404 1369 "-" "curl/8.5.0"
    203.0.113.45 - - [14/Dec/2026:02:06:20 +0000] "GET /..%2f..%2f..%2fetc/passwd HTTP/1.1" 404 1110 "-" "curl/8.5.0"
    ... 1 similar line(s)
    2026-12-14T02:10:00+00:00 web01 sshd[2210]: Failed password for root from 203.0.113.45 port 54200 ssh2
    2026-12-14T02:10:07+00:00 web01 sshd[2210]: Failed password for admin from 203.0.113.45 port 54207 ssh2
    ... 62 similar line(s)
    2026-12-14T02:18:00+00:00 web01 sshd[2210]: Accepted password for deploy from 203.0.113.45 port 54680 ssh2
    2026-12-14T02:20:00+00:00 web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash
    2026-12-14T02:22:00+00:00 web01 useradd[2301]: new user: name=support2, UID=1009, GID=1009, home=/home/support2, shell=/bin/bash
    2026-12-14T02:31:00+00:00 web01 sshd[2210]: Accepted password for support2 from 203.0.113.45 port 55460 ssh2

