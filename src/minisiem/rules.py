"""Load detection rules and run them over events."""
from __future__ import annotations

import ipaddress
import re
import tomllib
from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote_plus

from .models import Alert, Event

SEVERITIES = ("low", "medium", "high", "critical")
KINDS = ("threshold", "sequence", "match", "new_value")
NAMES = {"dst_port": "ports", "src_ip": "addresses", "user": "accounts"}
FIELDS = ("source", "host", "action", "outcome", "user", "src_ip", "dst_port")


class RuleError(ValueError):
    """The rule file has a mistake in it."""


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    kind: str
    where: dict[str, Any]
    group_by: str
    severity: str
    tactic: str
    technique: str
    advice: str
    count: int = 1
    window: float = 0
    distinct: str | None = None
    then: dict[str, Any] | None = None
    pattern: str | None = None
    compromise: bool = False

    def __post_init__(self) -> None:
        problems = [
            (self.kind not in KINDS, "unknown kind"),
            (self.severity not in SEVERITIES, "unknown severity"),
            (self.group_by not in FIELDS, "unknown group_by field"),
            (self.distinct is not None and self.distinct not in FIELDS, "unknown distinct field"),
            (bool(set(self.where) - set(FIELDS)) or not self.where, "where needs known fields"),
            (type(self.count) is not int or self.count < 1, "count must be a whole number of at least 1"),
            (self.kind != "new_value" and self.window <= 0, "window must be above 0"),
            (self.kind == "sequence" and not self.then, "a sequence needs then"),
            (self.kind == "new_value" and not self.distinct, "new_value needs distinct"),
        ]
        for wrong, message in problems:
            if wrong:
                raise RuleError(f"rule {self.id}: {message}")
        if self.pattern is not None:
            try:
                re.compile(self.pattern)
            except re.error as exc:
                raise RuleError(f"rule {self.id}: bad pattern: {exc}") from exc


@dataclass(frozen=True)
class RuleSet:
    rules: list[Rule]
    exceptions: list[dict[str, str]] = field(default_factory=list)
    internal: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(default_factory=list)


@dataclass
class Detection:
    alerts: list[Alert]
    suppressed: int  # alerts hidden by an exception


def load_rules(path: str | Path) -> RuleSet:
    try:
        data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
        rules = [Rule(**entry) for entry in data.get("rule", [])]
        internal = [ipaddress.ip_network(text) for text in data.get("internal_networks", [])]
        exceptions = [
            {"rule": e["rule"], "field": e["field"], "value": str(e["value"]), "reason": e["reason"]}
            for e in data.get("exception", [])
        ]
    except RuleError:
        raise
    except (KeyError, TypeError, ValueError) as exc:
        raise RuleError(f"{path}: {exc}") from exc
    names = {rule.id for rule in rules}
    if not rules or len(names) != len(rules):
        raise RuleError(f"{path}: rules are missing or two rules share an id")
    for item in exceptions:
        if item["rule"] not in names or item["field"] not in FIELDS or not item["reason"].strip():
            raise RuleError(f"{path}: an exception needs a known rule, a known field and a reason")
    return RuleSet(rules, exceptions, internal)


def matches(event: Event, conditions: dict[str, Any]) -> bool:
    return all(getattr(event, name) == value for name, value in conditions.items())


def readable(text: str) -> str:
    """Undo URL encoding twice, because attackers use it to hide patterns."""
    return unquote_plus(unquote_plus(text))


def shared(events: Iterable[Event], name: str) -> Any:
    """The value that all events have in common, or None."""
    values = {getattr(event, name) for event in events}
    return values.pop() if len(values) == 1 else None


def make_alert(rule: Rule, events: list[Event], summary: str, main: Event | None = None) -> Alert:
    """`main` is the event that decides which user and host the alert is about."""
    about = [main] if main else events
    return Alert(
        rule.id, rule.name, rule.severity, rule.tactic, rule.technique, rule.advice, summary,
        events[0].time, events[-1].time, [event.id for event in events],
        shared(events, "src_ip"), shared(about, "user"), shared(about, "host"), rule.compromise,
    )


def threshold(rule: Rule, key: str, events: list[Event]) -> list[Alert]:
    """Open an alert when the window is full. Keep adding events until the activity stops."""
    alerts: list[Alert] = []
    window: deque[Event] = deque()
    tally: defaultdict[Any, int] = defaultdict(int)  # value -> weight inside the window
    burst: list[Event] = []

    def close() -> None:
        if burst:
            if rule.distinct:
                values = {getattr(event, rule.distinct) for event in burst}
                amount = f"{len(values)} different {NAMES.get(rule.distinct, rule.distinct + 's')}"
            else:
                amount = f"{sum(event.count for event in burst)} events"
            alerts.append(make_alert(rule, list(burst), f"{key}: {amount}"))
            burst.clear()

    for event in events:
        value = getattr(event, rule.distinct) if rule.distinct else None
        if rule.distinct and value is None:
            continue
        if burst and event.time - burst[-1].time > rule.window:
            close()
        window.append(event)
        tally[value] += event.count
        while event.time - window[0].time > rule.window:
            old = window.popleft()
            old_value = getattr(old, rule.distinct) if rule.distinct else None
            tally[old_value] -= old.count
            if not tally[old_value]:
                del tally[old_value]
        if burst:
            burst.append(event)
        elif (len(tally) if rule.distinct else tally[None]) >= rule.count:
            burst.extend(window)
    close()
    return alerts


def sequence(rule: Rule, key: str, events: list[Event]) -> list[Alert]:
    alerts = []
    before: deque[Event] = deque()
    total = 0
    reported: set[tuple[str | None, str]] = set()
    for event in events:
        while before and event.time - before[0].time > rule.window:
            total -= before.popleft().count
        if matches(event, rule.where):
            before.append(event)
            total += event.count
        elif matches(event, rule.then or {}) and total >= rule.count and (event.user, event.host) not in reported:
            reported.add((event.user, event.host))
            summary = f"{key}: {event.user} logged in to {event.host} after {total} failures"
            alerts.append(make_alert(rule, [*before, event], summary, event))
    return alerts


def match(rule: Rule, key: str, events: list[Event]) -> list[Alert]:
    """Join hits that are close together, so one attack gives one alert."""
    pattern = re.compile(rule.pattern, re.IGNORECASE) if rule.pattern else None
    groups: list[list[Event]] = []
    for event in events:
        if pattern and not pattern.search(readable(event.detail)):
            continue
        if groups and event.time - groups[-1][-1].time <= rule.window:
            groups[-1].append(event)
        else:
            groups.append([event])
    return [make_alert(rule, group, f"{key}: {len(group)} event(s), first: {group[0].detail or group[0].action}"[:200])
            for group in groups]


def new_value(rule: Rule, key: str, events: list[Event], rules: RuleSet) -> list[Alert]:
    alerts: list[Alert] = []
    seen: set[Any] = set()
    history = 0
    for event in events:
        value = getattr(event, rule.distinct or "")
        if value is None:
            continue
        if history >= rule.count and value not in seen and not is_internal(value, rules):
            alerts.append(make_alert(rule, [event], f"{key}: first login from {value} (known addresses: {len(seen)})"))
        seen.add(value)
        history += 1
    return alerts


def is_internal(value: str, rules: RuleSet) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(address in network for network in rules.internal)


def detect(events: list[Event], rules: RuleSet) -> Detection:
    """Run every rule. The result depends only on the events, not on their order."""
    ordered = sorted(events, key=lambda event: (event.time, event.id))
    alerts: list[Alert] = []
    suppressed = 0
    for rule in rules.rules:
        groups: defaultdict[Any, list[Event]] = defaultdict(list)
        for event in ordered:
            if matches(event, rule.where) or (rule.then and matches(event, rule.then)):
                value = getattr(event, rule.group_by)
                if value is not None:
                    groups[value].append(event)
        for value, group in groups.items():
            key = str(value)
            if rule.kind == "threshold":
                found = threshold(rule, key, group)
            elif rule.kind == "sequence":
                found = sequence(rule, key, group)
            elif rule.kind == "match":
                found = match(rule, key, group)
            else:
                found = new_value(rule, key, group, rules)
            for alert in found:
                if any(e["rule"] == rule.id and str(getattr(alert, e["field"], None)) == e["value"] for e in rules.exceptions):
                    suppressed += 1
                else:
                    alerts.append(alert)
    alerts.sort(key=lambda alert: (alert.first, alert.rule_id))
    return Detection(alerts, suppressed)
