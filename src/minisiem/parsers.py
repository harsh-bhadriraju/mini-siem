"""Turn raw log lines into events.

Log text is controlled by attackers in part (user names, web paths), so the
patterns are anchored and addresses are validated before they are trusted.
"""
from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Callable, Iterable
from datetime import datetime, timezone

from .models import Event, ParseResult

MAX_LINE = 8192
MAX_REPEATS = 10_000

SYSLOG = re.compile(
    r"^(?:(?P<short>[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d)|(?P<iso>\d{4}-\d\d-\d\dT\S+)) "
    r"(?P<host>\S+) (?P<program>[^\s:\[]+)(?:\[\d+\])?: (?P<message>.*)$"
)
REPEATED = re.compile(r"^message repeated (\d+) times: \[ ?(.*)\]$")
# The greedy (.*) plus the end anchor pick the last "from ... port", which sshd
# wrote. An earlier one can only come from a user name chosen by an attacker.
SSH_LOGIN = re.compile(
    r"^(?P<result>Failed|Accepted) (?P<method>\S+) for (?:invalid user )?(?P<user>.*) from (?P<ip>\S+) port \d+(?: ssh2.*)?$"
)
SUDO = re.compile(r"^\s*(?P<user>\S+) : (?:.* ; )?USER=(?P<target>\S+) ; COMMAND=(?P<command>.*)$")
NEW_USER = re.compile(r"^new user: name=(?P<user>[^,\s]+)")
WEB = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) \S+'
)
WINDOWS_ACTIONS = {
    4624: ("login", "success"),
    4625: ("login", "failure"),
    4720: ("account_created", "success"),
    1102: ("log_cleared", "success"),
}


class ParseError(ValueError):
    """The line is not in the expected format."""


def clean_ip(text: str | None) -> str | None:
    """Return a normal IP address, or None when the text is not one."""
    try:
        address = ipaddress.ip_address((text or "").strip())
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped or address)


def iso_time(text: str) -> float:
    moment = datetime.fromisoformat(text)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.timestamp()


def short_time(text: str, now: datetime) -> float:
    """Classic syslog has no year, so use the latest year that is not in the future."""
    for year in (now.year, now.year - 1):
        try:
            moment = datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            continue  # 29 February in a normal year
        if (moment - now).total_seconds() < 86400:
            return moment.timestamp()
    raise ParseError("invalid date")


def _syslog(line: str) -> tuple[float, str, str, str]:
    match = SYSLOG.match(line)
    if not match:
        raise ParseError("not a syslog line")
    if match["iso"]:
        time = iso_time(match["iso"])
    else:
        time = short_time(match["short"], datetime.now(timezone.utc))
    return time, match["host"], match["program"], match["message"]


def parse_auth(line: str, _host: str) -> Event:
    time, host, program, message = _syslog(line)
    event = Event(time, "auth", host, "other", line, detail=message[:500])
    if repeated := REPEATED.match(message):
        event.count = max(1, min(int(repeated[1]), MAX_REPEATS))
        message = repeated[2]
    if program in ("sshd", "sshd-session") and (match := SSH_LOGIN.match(message)):
        event.action = "login"
        event.outcome = "failure" if match["result"] == "Failed" else "success"
        event.user, event.src_ip, event.detail = match["user"][:100], clean_ip(match["ip"]), match["method"]
    elif program == "sudo" and (match := SUDO.match(message)):
        event.action, event.outcome = "sudo", "success"
        event.user, event.detail = match["user"], f"{match['target']}: {match['command']}"[:500]
        if "command not allowed" in message or "incorrect password" in message:
            event.outcome = "failure"
    elif program == "useradd" and (match := NEW_USER.match(message)):
        event.action, event.outcome, event.user = "account_created", "success", match["user"]
    return event


def parse_firewall(line: str, _host: str) -> Event:
    time, host, program, message = _syslog(line)
    if program != "kernel" or "[UFW " not in message:
        raise ParseError("not a UFW firewall line")
    fields = dict(part.split("=", 1) for part in message.split() if "=" in part)
    port = fields.get("DPT", "")
    return Event(
        time, "firewall", host, "connection", line,
        outcome="blocked" if "[UFW BLOCK]" in message else "success",
        src_ip=clean_ip(fields.get("SRC")),
        dst_port=int(port) if port.isdecimal() and int(port) <= 65535 else None,
        detail=fields.get("PROTO", ""),
    )


def parse_web(line: str, host: str) -> Event:
    match = WEB.match(line)
    if not match:
        raise ParseError("not a web access line")
    status = int(match["status"])
    return Event(
        datetime.strptime(match["time"], "%d/%b/%Y:%H:%M:%S %z").timestamp(),
        "web", host, "web_request", line,
        outcome="success" if status < 400 else "failure",
        user=None if match["user"] == "-" else match["user"][:100],
        src_ip=clean_ip(match["ip"]),
        detail=f"{status} {match['request']}"[:2000],
    )


def parse_windows(line: str, _host: str) -> Event:
    """One JSON object per line, with field names from the Windows Security log."""
    data = json.loads(line)
    if not isinstance(data, dict) or "EventID" not in data or "TimeCreated" not in data:
        raise ParseError("not a Windows event")
    number = int(data["EventID"])
    action, outcome = WINDOWS_ACTIONS.get(number, ("other", ""))
    user = data.get("SubjectUserName") if number == 1102 else data.get("TargetUserName")
    return Event(
        iso_time(str(data["TimeCreated"])), "windows", str(data.get("Computer", "unknown"))[:100], action, line,
        outcome=outcome, user=str(user)[:100] if user else None, src_ip=clean_ip(str(data.get("IpAddress", ""))),
        detail=f"Event {number}",
    )


PARSERS: dict[str, Callable[[str, str], Event]] = {
    "auth": parse_auth, "firewall": parse_firewall, "web": parse_web, "windows": parse_windows,
}


def parse_line(line: str, kind: str, host: str) -> Event:
    try:
        return PARSERS[kind](line, host)
    except (ValueError, TypeError, OverflowError, RecursionError) as exc:  # JSON and date errors included
        raise ParseError(str(exc)) from exc


def guess_kind(lines: list[str]) -> str:
    """Pick the parser that understands most of the first lines."""
    def understood(kind: str) -> int:
        total = 0
        for line in lines[:50]:
            try:
                parse_line(line, kind, "")
                total += 1
            except ParseError:
                pass
        return total

    # Firewall comes before auth, because firewall lines are also valid syslog.
    best = max(("firewall", "auth", "web", "windows"), key=understood)
    if not understood(best):
        raise ParseError("unknown log format. Supported: " + ", ".join(PARSERS))
    return best


def parse_log(lines: Iterable[str], kind: str = "auto", host: str = "web01") -> ParseResult:
    cleaned = [line.rstrip("\r\n")[:MAX_LINE] for line in lines]
    cleaned = [line for line in cleaned if line.strip()]
    if not cleaned:
        return ParseResult()
    if kind == "auto":
        kind = guess_kind(cleaned)
    elif kind not in PARSERS:
        raise ParseError(f"unknown log type {kind!r}")
    result = ParseResult()
    for line in cleaned:
        try:
            result.events.append(parse_line(line, kind, host))
        except ParseError:
            result.skipped.append(line)
    return result
