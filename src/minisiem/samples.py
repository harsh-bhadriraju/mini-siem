"""Create made-up logs for one day at a small company.

Everything is invented. Outside addresses come from ranges reserved for
documentation (RFC 5737), so they do not belong to anyone.
"""
from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

DAY = datetime(2026, 12, 14, tzinfo=timezone.utc)
STAFF = {"asha": "10.0.0.21", "ravi": "10.0.0.22", "meera": "10.0.0.23", "deploy": "10.0.0.30"}
INTRUDER, SPRAYER, CRAWLER, NEW_PLACE, SCANNER = "203.0.113.45", "198.51.100.7", "198.51.100.99", "192.0.2.77", "10.0.0.50"

# What a correct analysis must find. The tests compare the detections with this list.
SCENARIOS = [
    {"name": "Break-in on web01", "rules": ["NET-001", "WEB-001", "SSH-001", "SSH-003", "LOG-001", "SYS-001", "SYS-002"],
     "address": INTRUDER, "verdict": "true_positive"},
    {"name": "Password spraying against dc01", "rules": ["SSH-001", "SSH-002"], "address": SPRAYER, "verdict": "true_positive"},
    {"name": "Web content discovery", "rules": ["WEB-002"], "address": CRAWLER, "verdict": "true_positive"},
    {"name": "Log cleared after a login from a new place", "rules": ["LOG-001", "WIN-001"], "address": NEW_PLACE,
     "verdict": "true_positive"},
    {"name": "Ravi mistypes his password", "rules": ["SSH-001", "SSH-003"], "address": STAFF["ravi"], "verdict": "false_positive"},
]


class Writer:
    def __init__(self) -> None:
        self.logs: dict[str, list[tuple[datetime, str]]] = {n: [] for n in ("auth.log", "firewall.log", "access.log", "windows.jsonl")}

    @staticmethod
    def at(clock: str, seconds: float = 0) -> datetime:
        hour, minute = map(int, clock.split(":"))
        return DAY + timedelta(hours=hour, minutes=minute, seconds=seconds)

    def syslog(self, name: str, when: datetime, program: str, message: str) -> None:
        self.logs[name].append((when, f"{when.isoformat(timespec='seconds')} web01 {program}: {message}"))

    def ssh(self, when: datetime, user: str, ip: str, ok: bool, known: bool = True) -> None:
        port = 40000 + int(when.timestamp()) % 20000
        who = user if known else f"invalid user {user}"
        method = "Accepted password" if ok else "Failed password"
        self.syslog("auth.log", when, "sshd[2210]", f"{method} for {who} from {ip} port {port} ssh2")

    def blocked(self, when: datetime, ip: str, port: int) -> None:
        self.syslog("firewall.log", when, "kernel",
                    f"[UFW BLOCK] IN=eth0 OUT= SRC={ip} DST=10.0.0.2 LEN=44 TTL=241 PROTO=TCP SPT=54321 DPT={port} SYN")

    def web(self, when: datetime, ip: str, request: str, status: int, agent: str = "Mozilla/5.0") -> None:
        stamp = when.strftime("%d/%b/%Y:%H:%M:%S +0000")
        self.logs["access.log"].append((when, f'{ip} - - [{stamp}] "{request} HTTP/1.1" {status} {len(request) * 37} "-" "{agent}"'))

    def windows(self, when: datetime, event: int, user: str, ip: str = "-") -> None:
        name = "SubjectUserName" if event == 1102 else "TargetUserName"
        data = {"TimeCreated": when.isoformat().replace("+00:00", "Z"), "EventID": event, "Computer": "dc01", name: user, "IpAddress": ip}
        self.logs["windows.jsonl"].append((when, json.dumps(data)))


def normal_day(w: Writer, rng: random.Random) -> None:
    pages = ["/", "/products", "/about", "/contact", "/css/site.css", "/news?id=4"]
    for _ in range(900):
        when = w.at("06:00", rng.triangular(0, 16 * 3600, 6 * 3600))
        visitor = f"198.18.{rng.randrange(40)}.{rng.randrange(1, 250)}"
        w.web(when, visitor, f"GET {rng.choice(pages)}", 404 if rng.random() < 0.02 else 200)
    for _ in range(260):
        stranger = f"198.19.{rng.randrange(250)}.{rng.randrange(1, 250)}"
        w.blocked(w.at("00:00", rng.uniform(0, 86000)), stranger, rng.choice([22, 23, 445, 3389, 8080]))
    for user, ip in STAFF.items():
        for hour in (8, 10, 13, 16):
            when = w.at(f"{hour:02d}:00", rng.uniform(0, 2400))
            if user != "deploy" and rng.random() < 0.3:
                w.ssh(when - timedelta(seconds=9), user, ip, False)
            w.ssh(when, user, ip, True)
            if user != "deploy":
                w.windows(when + timedelta(seconds=40), 4624, user, ip)
    # deploy also runs a job during the night, so its usual address is known early
    for hour in (0, 1):
        for minute in (5, 35):
            w.ssh(w.at(f"{hour:02d}:{minute:02d}"), "deploy", STAFF["deploy"], True)
    w.syslog("auth.log", w.at("11:15"), "sudo", "    asha : TTY=pts/1 ; PWD=/home/asha ; USER=root ; COMMAND=/usr/bin/apt update")


def attacks(w: Writer, rng: random.Random) -> None:
    # 1. Break-in: scan, web attacks, password guessing, login, root shell, new account
    for i, port in enumerate(rng.sample(range(20, 9000), 40)):
        w.blocked(w.at("02:01", i * 0.9), INTRUDER, port)
    for i, path in enumerate(["/item?id=1%20UNION%20SELECT%201,2", "/..%2f..%2f..%2fetc/passwd", "/%252e%252e/%252e%252e/etc/passwd"]):
        w.web(w.at("02:06", i * 20), INTRUDER, f"GET {path}", 404, "curl/8.5.0")
    for i in range(64):
        w.ssh(w.at("02:10", i * 7), rng.choice(["root", "admin", "deploy", "deploy"]), INTRUDER, False)
    w.ssh(w.at("02:18"), "deploy", INTRUDER, True)
    w.syslog("auth.log", w.at("02:20"), "sudo", "  deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash")
    w.syslog("auth.log", w.at("02:22"), "useradd[2301]",
             "new user: name=support2, UID=1009, GID=1009, home=/home/support2, shell=/bin/bash")
    w.ssh(w.at("02:31"), "support2", INTRUDER, True)
    # 2. Password spraying: one guess per account, all of them wrong
    names = ["admin", "backup", "finance", "hr", "asha", "ravi", "meera", "sales", "info", "guest", "test", "reports"]
    for i, name in enumerate(names):
        w.windows(w.at("04:30", i * 25), 4625, name, SPRAYER)
    # 3. Looking for hidden pages
    for i in range(60):
        folder = rng.choice(["admin", "backup", "old", "test", ".git"])
        w.web(w.at("12:05", i * 0.6), CRAWLER, f"GET /{folder}/{i}", 404, "Mozilla/5.0 (compatible)")
    # 4. A login from an unknown address, followed by a cleared log
    w.windows(w.at("20:40"), 4624, "meera", NEW_PLACE)
    w.windows(w.at("20:52"), 1102, "meera")
    # 5. Harmless: Ravi forgot that he changed his password
    for i in range(6):
        w.ssh(w.at("09:02", i * 11), "ravi", STAFF["ravi"], False)
    w.ssh(w.at("09:04"), "ravi", STAFF["ravi"], True)
    # 6. Harmless: the approved scanner, covered by an exception in rules.toml
    for i in range(80):
        w.web(w.at("22:00", i * 0.5), SCANNER, f"GET /check/{i}", 404, "internal-scanner")


def write_samples(folder: Path, seed: int = 7) -> list[Path]:
    writer, rng = Writer(), random.Random(seed)  # noqa: S311 (sample data, not security)
    normal_day(writer, rng)
    attacks(writer, rng)
    folder.mkdir(parents=True, exist_ok=True)
    paths = []
    for name, lines in writer.logs.items():
        path = folder / name
        path.write_text("".join(line + "\n" for _, line in sorted(lines, key=lambda item: item[0])), encoding="utf-8")
        paths.append(path)
    return paths
