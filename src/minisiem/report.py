"""Write an incident report in Markdown."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any


def when(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def plain(text: object) -> str:
    """Log text is untrusted: keep it on one line and stop it from acting as Markdown or HTML."""
    line = "".join(ch if ch.isprintable() else " " for ch in str(text))
    return re.sub(r"([\\`*_\[\]<>|!#])", r"\\\1", line)


def code(text: object) -> str:
    """Raw log text for a code block. Indentation cannot be closed early, unlike backticks."""
    return "    " + "".join(ch if ch.isprintable() else " " for ch in str(text))


def shorten(events: list[dict[str, Any]], keep: int = 2) -> list[str]:
    """Show the first lines of every run of similar events, so rare and important lines are not buried."""
    lines, last, hidden, shown = [], None, 0, 0
    for event in [*events, None]:
        kind = event and (event["source"], event["action"], event["outcome"], event["src_ip"])
        if kind != last:
            if hidden:
                lines.append(f"    ... {hidden} similar line(s)")
            last, hidden, shown = kind, 0, 0
        if event is None:
            break
        if shown < keep:
            lines.append(code(event["raw"]))
            shown += 1
        else:
            hidden += 1
    return lines


def markdown(incident: dict[str, Any]) -> str:
    evidence = [event for event in incident["timeline"] if event["evidence"]]
    verdict = incident["verdict"].replace("_", " ") or "not decided"
    advice = dict.fromkeys(alert["advice"] for alert in incident["alerts"])
    out = [
        f"# Incident {incident['id']}: {plain(incident['title'])}", "",
        "| Field | Value |", "|---|---|",
        f"| Severity | {incident['severity']} (score {incident['score']} of 100) |",
        f"| Status | {incident['status']} |", f"| Verdict | {verdict} |",
        f"| First activity | {when(incident['first'])} UTC |", f"| Last activity | {when(incident['last'])} UTC |",
        f"| Addresses | {plain(', '.join(incident['addresses']) or 'none')} |",
        f"| Accounts | {plain(', '.join(incident['accounts']) or 'none')} |",
        f"| Attack stages | {', '.join(incident['tactics'])} |", "",
        "## What was detected", "", "| Time (UTC) | Severity | Finding | ATT&CK | Detail |", "|---|---|---|---|---|",
    ]
    out += [
        f"| {when(a['last'] if a['compromise'] else a['first'])} | {a['severity']} | {a['name']} | {a['technique']} |"
        f" {plain(a['summary'])} |"
        for a in incident["alerts"]
    ]
    out += ["", "## Recommended actions", "", *[f"- {text}" for text in advice]]
    out += ["", "## Analyst notes", ""]
    out += [f"- {when(n['time'])} UTC, {plain(n['author'])}: {plain(n['text'])}" for n in incident["notes"]] or ["No notes."]
    out += ["", "## Evidence", "", f"{len(evidence)} log lines triggered the detections. Runs of similar lines are shortened.", ""]
    out += shorten(evidence)
    return "\n".join(out) + "\n"
