"""Data that moves through the pipeline."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Event:
    """One log entry in the common format. Every parser produces this."""

    time: float  # seconds since 1970, UTC
    source: str  # auth, web, firewall or windows
    host: str
    action: str  # login, sudo, account_created, connection, web_request, log_cleared, other
    raw: str
    outcome: str = ""  # success, failure or blocked
    user: str | None = None
    src_ip: str | None = None
    dst_port: int | None = None
    detail: str = ""  # command, web path or similar
    count: int = 1  # above 1 when syslog shortened repeated lines
    id: int = 0


@dataclass
class Alert:
    rule_id: str
    name: str
    severity: str
    tactic: str
    technique: str
    advice: str
    summary: str
    first: float
    last: float
    event_ids: list[int]
    src_ip: str | None = None
    user: str | None = None
    host: str | None = None
    compromise: bool = False  # the rule suggests that an attacker got in


@dataclass
class ParseResult:
    events: list[Event] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)  # lines that no parser understood
