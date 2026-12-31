"""Command line interface."""
from __future__ import annotations

import argparse
import ipaddress
import os
import sqlite3
import sys
from pathlib import Path

from .parsers import PARSERS, ParseError, parse_log
from .report import markdown, when
from .rules import RuleError, RuleSet, load_rules
from .samples import write_samples
from .store import Store


def ingest(store: Store, path: Path, kind: str, host: str) -> None:
    with path.open(encoding="utf-8", errors="replace") as handle:
        result = parse_log(handle, kind, host)
    added = store.add_events(result.events)
    print(f"{path.name}: {len(result.events):,} events read, {added:,} new, {len(result.skipped)} lines not understood")
    for line in result.skipped[:3]:
        print("  skipped: " + "".join(ch if ch.isprintable() else "?" for ch in line[:120]))


def show_detection(store: Store, rules: RuleSet) -> None:
    found = store.run_detection(rules)
    print(f"\n{found['events']:,} events, {found['alerts']} alerts, {found['incidents']} incidents, "
          f"{found['suppressed']} alert(s) hidden by exceptions\n")
    show_incidents(store)


def show_incidents(store: Store) -> None:
    print(f"{'ID':<4}{'SEVERITY':<10}{'SCORE':<7}{'STATUS':<15}{'ALERTS':<8}{'FIRST SEEN (UTC)':<21}TITLE")
    for i in store.incidents():
        print(f"{i['id']:<4}{i['severity']:<10}{i['score']:<7}{i['status']:<15}{i['alerts']:<8}{when(i['first']):<21}{i['title']}")


def serve(store: Store, rules: RuleSet, host: str, port: int) -> int:
    import uvicorn

    from .api import create_app

    password = os.environ.get("MINISIEM_PASSWORD") or None
    try:
        local = ipaddress.ip_address(host).is_loopback
    except ValueError:
        local = host == "localhost"
    if not local and (password is None or len(password) < 12):
        print("Error: set MINISIEM_PASSWORD (12 or more characters) before listening on the network", file=sys.stderr)
        return 1
    print(f"Dashboard: http://{'localhost' if local else host}:{port}")
    uvicorn.run(create_app(store, rules, password), host=host, port=port, log_level="warning")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="minisiem", description="Collect logs, detect attacks and investigate incidents")
    parser.add_argument("--db", type=Path, default=Path("minisiem.db"), help="database file (default minisiem.db)")
    parser.add_argument("--rules", type=Path, default=Path("config/rules.toml"), help="rule file (default config/rules.toml)")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo", help="create the sample logs, load them and detect attacks")
    add = commands.add_parser("ingest", help="load log files and detect attacks")
    add.add_argument("files", nargs="+", type=Path)
    add.add_argument("--type", choices=["auto", *PARSERS], default="auto")
    add.add_argument("--host", default="web01", help="host name for web access logs, which contain none (default web01)")
    commands.add_parser("detect", help="run the rules again, for example after changing them")
    commands.add_parser("incidents", help="list incidents")
    report = commands.add_parser("report", help="print an incident report in Markdown")
    report.add_argument("id", type=int)
    web = commands.add_parser("serve", help="start the dashboard")
    web.add_argument("--host", default="127.0.0.1")
    web.add_argument("--port", type=int, default=8000)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        rules = load_rules(args.rules)
        store = Store(args.db)
        if args.command == "demo":
            for path in write_samples(Path("sample_data")):
                ingest(store, path, "auto", "web01")
            show_detection(store, rules)
        elif args.command == "ingest":
            for path in args.files:
                ingest(store, path, args.type, args.host)
            show_detection(store, rules)
        elif args.command == "detect":
            show_detection(store, rules)
        elif args.command == "incidents":
            show_incidents(store)
        elif args.command == "report":
            incident = store.incident(args.id) if 0 < args.id < 2**63 else None
            if incident is None:
                print(f"Error: there is no incident {args.id}", file=sys.stderr)
                return 1
            print(markdown(incident))
        else:
            return serve(store, rules, args.host, args.port)
    except (OSError, ParseError, RuleError, sqlite3.Error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
