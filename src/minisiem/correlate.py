"""Join related alerts into incidents, so an analyst sees one story."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from .models import Alert
from .rules import SEVERITIES

LINK_SECONDS = 6 * 3600  # alerts about the same address or account belong together
FOLLOW_UP_SECONDS = 3600  # local activity soon after a suspected break-in
BASE_SCORE = {"low": 20, "medium": 40, "high": 65, "critical": 80}
TACTICS = [
    "Reconnaissance", "Initial Access", "Persistence", "Privilege Escalation",
    "Defense Evasion", "Credential Access", "Discovery",
]


@dataclass
class IncidentDraft:
    alerts: list[Alert]
    title: str
    severity: str
    score: int
    tactics: list[str]


def group_alerts(alerts: list[Alert]) -> list[list[Alert]]:
    parent = list(range(len(alerts)))

    def root(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    # 1. The same address, or the same account on the same host
    entities: defaultdict[tuple[str, ...], list[int]] = defaultdict(list)
    for i, alert in enumerate(alerts):
        if alert.src_ip:
            entities["ip", alert.src_ip].append(i)
        if alert.user and alert.host and alert.user.lower() not in ("root", "administrator"):
            entities["user", alert.user, alert.host].append(i)
    for members in entities.values():
        members.sort(key=lambda i: alerts[i].first)
        end = alerts[members[0]].last
        for before, after in zip(members, members[1:], strict=False):
            if alerts[after].first - end <= LINK_SECONDS:
                parent[root(after)] = root(before)
            end = max(end, alerts[after].last)

    # 2. sudo and account events contain no address. Link them to a suspected
    #    break-in on the same host shortly before.
    for i, alert in enumerate(alerts):
        if alert.src_ip:
            continue
        for j, earlier in enumerate(alerts):
            if earlier.compromise and earlier.host == alert.host and 0 <= alert.first - earlier.last <= FOLLOW_UP_SECONDS:
                parent[root(i)] = root(j)

    groups: defaultdict[int, list[Alert]] = defaultdict(list)
    for i, alert in enumerate(alerts):
        groups[root(i)].append(alert)
    return list(groups.values())


def describe(alerts: list[Alert]) -> IncidentDraft:
    alerts = sorted(alerts, key=lambda alert: alert.first)
    rank = {name: i for i, name in enumerate(SEVERITIES)}
    top = max(alerts, key=lambda alert: (rank[alert.severity], alert.compromise))
    tactics = sorted({alert.tactic for alert in alerts}, key=lambda t: TACTICS.index(t) if t in TACTICS else 99)
    severity = top.severity
    # A suspected break-in with activity from several attack stages is the worst case.
    if any(alert.compromise for alert in alerts) and len(tactics) >= 3:
        severity = "critical"
    score = min(100, BASE_SCORE[severity] + 5 * (len(tactics) - 1))
    about = top.src_ip or (f"{top.user} on {top.host}" if top.user else top.host or "unknown")
    return IncidentDraft(alerts, f"{top.name}: {about}", severity, score, tactics)


def correlate(alerts: list[Alert]) -> list[IncidentDraft]:
    return sorted((describe(group) for group in group_alerts(alerts)), key=lambda draft: draft.alerts[0].first)
