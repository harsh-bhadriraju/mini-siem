# Mini-SIEM

![CI](https://github.com/harsh-bhadriraju/mini-siem/actions/workflows/ci.yml/badge.svg)

**Category:** SOC / Threat Detection

Collects logs from Linux, firewalls, web servers and Windows, detects attacks, joins related alerts
into incidents and guides an analyst from the first alert to a closed case with a report.

![Overview](screenshots/overview.png)

## Problem

One attack leaves traces in many logs. A blocked port scan, a failed login and a new account look
harmless one by one. A SOC analyst needs to see them as one story, and to know what to handle first.

## Objectives

- Turn four different log formats into one searchable format
- Detect attacks with rules that a person can read and change
- Join related alerts, so that the analyst handles 5 incidents instead of 16 alerts
- Support the investigation: evidence, context, notes, verdict and report

## Key features

| Step | What happens |
|---|---|
| Collect | auth.log, UFW firewall, web access log, Windows security events as JSON lines. The type is detected automatically |
| Normalize | Every line becomes an event with time, host, account, address, action and outcome. Lines that are not understood are reported |
| Detect | 10 rules in `config/rules.toml`: thresholds, sequences, patterns and first-seen values |
| Tune | Exceptions for known harmless activity need a written reason, and hidden alerts are counted |
| Correlate | Alerts with the same address or account become one incident with a score and the attack stages |
| Investigate | Timeline of evidence and context, search, notes, status, verdict and Markdown report |

## Technologies

Python 3.11+, FastAPI, SQLite, and a dashboard in plain JavaScript. Checked with pytest, mypy
(strict), Ruff, pip-audit, Docker and GitHub Actions.

Pandas and Streamlit were left out on purpose. SQL does the counting, and an investigation needs
links, forms and paging that are simpler in a normal web page.

## Architecture

```mermaid
flowchart LR
  A[Log files] --> B[parsers.py]
  B --> C[(SQLite: store.py)]
  R[rules.toml] --> D
  C --> D[rules.py: detect]
  D --> E[correlate.py: join alerts]
  E --> C
  C --> F[api.py: FastAPI]
  F --> G[Dashboard]
  C --> H[report.py]
```

### Data flow

```mermaid
sequenceDiagram
  participant U as Analyst
  participant A as API
  participant S as Store
  participant D as Detection
  U->>A: Upload auth.log
  A->>A: Parse and check every line
  A->>S: Save new events, skip known ones
  S->>D: Run all rules over all events
  D->>S: Alerts joined into incidents
  U->>A: Open incident
  A->>U: Evidence, context and advice
  U->>S: Notes, verdict
```

## Installation

```
git clone https://github.com/harsh-bhadriraju/mini-siem.git
cd mini-siem
python -m venv .venv
source .venv/bin/activate
pip install .
```

On Windows, activate with `.venv\Scripts\activate`.

## Usage

Create the sample logs, analyze them and open the dashboard at http://localhost:8000:

```
minisiem demo
minisiem serve
```

Other commands:

```
minisiem ingest /var/log/auth.log
minisiem ingest access.log --type web --host shop01
minisiem detect            # run again after changing a rule
minisiem report 1 > incident-1.md
```

With Docker (choose your own password):

```
docker build -t mini-siem .
docker run -p 127.0.0.1:8000:8000 -v siem-data:/data -e MINISIEM_PASSWORD=<12 or more characters> mini-siem
```

## Sample output

```
auth.log: 104 events read, 104 new, 0 lines not understood
firewall.log: 300 events read, 300 new, 0 lines not understood
access.log: 1,043 events read, 1,043 new, 0 lines not understood
windows.jsonl: 26 events read, 26 new, 0 lines not understood

1,473 events, 16 alerts, 5 incidents, 1 alert(s) hidden by exceptions

ID  SEVERITY  SCORE  STATUS         ALERTS  FIRST SEEN (UTC)     TITLE
1   critical  100    open           8       2026-12-14 02:01:00  Login after repeated failures: 203.0.113.45
5   high      70     open           2       2026-12-14 20:40:00  Security log cleared: meera on dc01
3   high      70     open           3       2026-12-14 08:31:15  Login after repeated failures: 10.0.0.22
2   medium    40     open           2       2026-12-14 04:30:00  Brute force login attempts: 198.51.100.7
4   low       20     open           1       2026-12-14 12:05:00  Web content discovery: 198.51.100.99
```

A full report is in [docs/example-report.md](docs/example-report.md).

## Investigating the sample attack

![Incident](screenshots/incident.png)

1. The overview lists incident 1 first: critical, 8 alerts from one address.
2. The timeline shows 40 blocked ports at 02:01, web attacks at 02:06 and 64 failed logins from 02:10.
3. At 02:18 the login for `deploy` **succeeds**. This is the turning point.
4. At 02:20 a root shell opens, and at 02:22 the account `support2` appears. These lines contain no
   address. They belong to the incident because they happened on the same host soon after the break-in.
5. At 02:31 the same address logs in as `support2`, so the attacker has a second way back in.
6. Context shows that `deploy` normally logs in from 10.0.0.30.
7. Actions: block the address, end both sessions, disable `support2`, reset `deploy`, check web01.

Incident 3 looks similar but is harmless: Ravi mistyped his password from his usual internal
computer. The rule cannot know that. An analyst can, and closes it as a false alarm.

The sample day also contains a password spraying attempt, a hidden page search, a cleared Windows
log, and an approved scanner that is covered by an exception.

## Detection rules

| Rule | Detects | Condition | ATT&CK |
|---|---|---|---|
| SSH-001 | Brute force | 5 failed logins from one address in 5 minutes | T1110.001 |
| SSH-002 | Password spraying | 8 accounts tried from one address in 15 minutes | T1110.003 |
| SSH-003 | Login after repeated failures | Success after 5 failures within 1 hour | T1078 |
| LOG-001 | Login from a new external address | After 3 logins, a success from an unknown outside address | T1078 |
| NET-001 | Port scan | 15 blocked ports from one address in 1 minute | T1595.001 |
| WEB-001 | Web attack pattern | SQL injection, path traversal and similar, also when encoded | T1190 |
| WEB-002 | Web content discovery | 25 failed requests from one address in 1 minute | T1595.003 |
| SYS-001 | Root shell through sudo | sudo starts a shell as root | T1548.003 |
| SYS-002 | New account created | Any new account | T1136 |
| WIN-001 | Security log cleared | Windows event 1102 | T1070.001 |

Severity becomes **critical** when a suspected break-in comes with at least 3 attack stages.

## Security considerations

- Log lines are partly written by attackers. Parsers are anchored, so a user name cannot forge an address.
- The dashboard adds log text as text only, and a strict content security policy blocks injected scripts.
- SQL values are always parameters.
- The server listens on localhost. It refuses to listen on a network without a password.
- Writing needs a special header, and unknown host names are refused. This stops CSRF and DNS rebinding.
- With Basic login the password is only encoded. Put a TLS proxy in front for use on a network.

## Testing

```
pip install -e '.[dev]'
pytest
```

83 tests cover the parsers, every rule type, correlation, triage, reports and the API. One test
loads the sample day and checks that exactly the five planted scenarios are found, with the expected
rules. CI also builds the Docker image and checks that it refuses to start without a password.

In a local test, 100,000 made-up login events were analyzed in about 7 seconds. The rules were
written together with the sample data, so finding all five scenarios does **not** show how well they
work on real logs.

## Known limitations

- Files are loaded by hand. There is no live log collection.
- Every import checks all events again, so it suits up to a few hundred thousand events.
- Times without a time zone are read as UTC.
- Slow attacks, or attacks from many addresses, stay below the limits.
- Many people behind one address can trigger SSH-003 without an attack.
- One password for everybody, no separate accounts or roles.
- Tested only on made-up data.

## Roadmap

- [ ] Follow log files live
- [ ] Analyze only new events
- [ ] Measure false alarms on a public dataset
- [ ] Import rules in Sigma format

## Ethical and legal notice

For education and defense. Load only logs that you are allowed to analyze. Real logs contain personal
data, so do not publish them.

## License

[MIT](LICENSE)
