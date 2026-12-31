"""SQLite storage. Every value reaches SQL as a parameter, never as text."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .correlate import IncidentDraft, correlate
from .models import Alert, Event
from .rules import RuleSet, detect

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, time REAL NOT NULL, source TEXT NOT NULL, host TEXT NOT NULL, action TEXT NOT NULL,
    outcome TEXT NOT NULL, user TEXT, src_ip TEXT, dst_port INTEGER, detail TEXT NOT NULL, count INTEGER NOT NULL,
    raw TEXT NOT NULL, fingerprint TEXT NOT NULL UNIQUE);
CREATE INDEX IF NOT EXISTS events_time ON events(time);
CREATE INDEX IF NOT EXISTS events_ip ON events(src_ip, time);
CREATE INDEX IF NOT EXISTS events_user ON events(user, host, time);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY, title TEXT NOT NULL, severity TEXT NOT NULL, score INTEGER NOT NULL, tactics TEXT NOT NULL,
    first REAL NOT NULL, last REAL NOT NULL, status TEXT NOT NULL DEFAULT 'open', verdict TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL REFERENCES incidents(id), data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS alert_events (alert_id INTEGER NOT NULL, event_id INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS alert_events_alert ON alert_events(alert_id);
CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL, time REAL NOT NULL, author TEXT NOT NULL, text TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""
STATUSES = ("open", "investigating", "closed")
VERDICTS = ("", "true_positive", "false_positive")
COLUMNS = "id, time, source, host, action, outcome, user, src_ip, dst_port, detail, count, raw"


class StoreError(ValueError):
    """The request does not make sense, for example an unknown status."""


class Store:
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        with self.connect() as db:
            db.execute("PRAGMA journal_mode = WAL")
            db.executescript(SCHEMA)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """One connection per task. Changes are saved together or not at all."""
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            yield db
        finally:
            db.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
            except BaseException:
                db.execute("ROLLBACK")
                raise
            db.execute("COMMIT")

    # ---- events

    def add_events(self, events: list[Event]) -> int:
        """Save new events. Loading the same file twice adds nothing."""
        seen: Counter[str] = Counter()
        added = 0
        with self.transaction() as db:
            for e in events:
                # Identical lines in one file are real repeats, so number them.
                base = f"{e.source}\0{e.host}\0{e.raw}"
                seen[base] += 1
                fingerprint = hashlib.sha256(f"{base}\0{seen[base]}".encode("utf-8", "replace")).hexdigest()
                cursor = db.execute(
                    "INSERT OR IGNORE INTO events (time, source, host, action, outcome, user, src_ip, dst_port, detail,"
                    " count, raw, fingerprint) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (e.time, e.source, e.host, e.action, e.outcome, e.user, e.src_ip, e.dst_port, e.detail, e.count, e.raw,
                     fingerprint),
                )
                added += cursor.rowcount
        return added

    def search(
        self, text: str = "", start: float | None = None, end: float | None = None, limit: int = 100, offset: int = 0,
        **filters: Any,
    ) -> tuple[int, list[dict[str, Any]]]:
        """Return the number of matches and one page, newest first."""
        parts, values = ["1=1"], []
        for name in ("source", "host", "action", "outcome", "user", "src_ip", "dst_port"):
            if filters.get(name) not in (None, ""):
                parts.append(f"{name} = ?")  # name comes from the fixed list above
                values.append(filters[name])
        if text:
            escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            parts.append("raw LIKE ? ESCAPE '\\'")
            values.append(f"%{escaped}%")
        if start is not None:
            parts.append("time >= ?")
            values.append(start)
        if end is not None:
            parts.append("time <= ?")
            values.append(end)
        where = " AND ".join(parts)
        with self.connect() as db:
            total = db.execute(f"SELECT COUNT(*) FROM events WHERE {where}", values).fetchone()[0]  # noqa: S608
            rows = db.execute(
                f"SELECT {COLUMNS} FROM events WHERE {where} ORDER BY time DESC, id DESC LIMIT ? OFFSET ?",  # noqa: S608
                [*values, limit, offset],
            ).fetchall()
        return total, [dict(row) for row in rows]

    # ---- detection

    def run_detection(self, rules: RuleSet) -> dict[str, int]:
        """Check all events again. Statuses and notes of known incidents are kept."""
        with self.transaction() as db:
            events = [Event(**dict(row)) for row in db.execute(f"SELECT {COLUMNS} FROM events")]  # noqa: S608
            detection = detect(events, rules)
            drafts = correlate(detection.alerts)
            known: dict[int, set[int]] = {row["id"]: set() for row in db.execute("SELECT id FROM incidents")}
            for row in db.execute("SELECT incident_id, event_id FROM alerts JOIN alert_events ON alert_id = alerts.id"):
                known[row["incident_id"]].add(row["event_id"])
            db.execute("DELETE FROM alert_events")
            db.execute("DELETE FROM alerts")
            unused = set(known)
            for draft in drafts:
                unused -= self._save_incident(db, draft, known, unused)
            for old in unused:  # its evidence no longer triggers a rule
                db.execute("DELETE FROM notes WHERE incident_id = ?", (old,))
                db.execute("DELETE FROM incidents WHERE id = ?", (old,))
            db.execute("INSERT OR REPLACE INTO meta VALUES ('suppressed', ?)", (str(detection.suppressed),))
        return {"events": len(events), "alerts": len(detection.alerts), "incidents": len(drafts),
                "suppressed": detection.suppressed}

    def _save_incident(
        self, db: sqlite3.Connection, draft: IncidentDraft, known: dict[int, set[int]], unused: set[int]
    ) -> set[int]:
        evidence = {event_id for alert in draft.alerts for event_id in alert.event_ids}
        same = sorted(i for i in unused if known[i] & evidence)
        fields = (draft.title, draft.severity, draft.score, json.dumps(draft.tactics),
                  min(a.first for a in draft.alerts), max(a.last for a in draft.alerts))
        if same:
            incident_id = same[0]
            db.execute("UPDATE incidents SET title=?, severity=?, score=?, tactics=?, first=?, last=? WHERE id=?",
                       (*fields, incident_id))
            for merged in same[1:]:
                db.execute("UPDATE notes SET incident_id = ? WHERE incident_id = ?", (incident_id, merged))
                db.execute("DELETE FROM incidents WHERE id = ?", (merged,))
            status = db.execute("SELECT status FROM incidents WHERE id = ?", (incident_id,)).fetchone()[0]
            if status == "closed" and evidence - known[incident_id]:
                db.execute("UPDATE incidents SET status='open', verdict='' WHERE id=?", (incident_id,))
                self._note(db, incident_id, "system", "Reopened because new evidence arrived")
        else:
            incident_id = int(db.execute(
                "INSERT INTO incidents (title, severity, score, tactics, first, last) VALUES (?,?,?,?,?,?)", fields
            ).lastrowid or 0)
        for alert in draft.alerts:
            data = {name: value for name, value in vars(alert).items() if name != "event_ids"}
            alert_id = db.execute("INSERT INTO alerts (incident_id, data) VALUES (?,?)",
                                  (incident_id, json.dumps(data))).lastrowid
            db.executemany("INSERT INTO alert_events VALUES (?,?)", [(alert_id, event_id) for event_id in alert.event_ids])
        return set(same)

    # ---- investigation

    def incidents(self) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                "SELECT i.*, COUNT(a.id) AS alerts FROM incidents i LEFT JOIN alerts a ON a.incident_id = i.id"
                " GROUP BY i.id ORDER BY i.status = 'closed', i.score DESC, i.last DESC"
            ).fetchall()
        return [self._incident(row) for row in rows]

    def incident(self, incident_id: int, context_seconds: float = 1800, limit: int = 500) -> dict[str, Any] | None:
        """Everything an analyst needs: alerts, evidence, related events and notes."""
        with self.connect() as db:
            row = db.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if row is None:
                return None
            alerts, evidence = [], set()
            for item in db.execute("SELECT id, data FROM alerts WHERE incident_id = ? ORDER BY id", (incident_id,)).fetchall():
                ids = [r[0] for r in db.execute("SELECT event_id FROM alert_events WHERE alert_id = ?", (item["id"],))]
                evidence.update(ids)
                alerts.append(json.loads(item["data"]) | {"events": len(ids)})
            addresses = sorted({a["src_ip"] for a in alerts if a["src_ip"]})
            accounts = sorted({(a["user"], a["host"]) for a in alerts if a["user"] and a["host"]})
            who = [("src_ip = ?", (ip,)) for ip in addresses] + [("user = ? AND host = ?", pair) for pair in accounts]
            timeline: dict[int, dict[str, Any]] = {}
            for condition, values in who:
                for event in db.execute(
                    f"SELECT {COLUMNS} FROM events WHERE {condition} AND time BETWEEN ? AND ? ORDER BY time LIMIT ?",  # noqa: S608
                    (*values, row["first"] - context_seconds, row["last"] + context_seconds, limit),
                ):
                    timeline[event["id"]] = dict(event)
            missing = sorted(evidence - set(timeline))[:limit]
            for event_id in missing:
                timeline[event_id] = dict(db.execute(f"SELECT {COLUMNS} FROM events WHERE id = ?", (event_id,)).fetchone())  # noqa: S608
            notes = [dict(n) for n in db.execute(
                "SELECT time, author, text FROM notes WHERE incident_id = ? ORDER BY id", (incident_id,))]
        events = sorted(timeline.values(), key=lambda e: (e["time"], e["id"]))
        for event in events:
            event["evidence"] = event["id"] in evidence
        return self._incident(row) | {
            "alerts": alerts, "timeline": events[:limit], "timeline_total": len(events), "notes": notes,
            "addresses": addresses, "accounts": [f"{user}@{host}" for user, host in accounts],
        }

    def triage(self, incident_id: int, status: str, verdict: str, author: str) -> None:
        if status not in STATUSES or verdict not in VERDICTS:
            raise StoreError("unknown status or verdict")
        if (status == "closed") != bool(verdict):
            raise StoreError("a verdict is needed to close an incident, and only then")
        with self.transaction() as db:
            changed = db.execute("UPDATE incidents SET status = ?, verdict = ? WHERE id = ?", (status, verdict, incident_id))
            if not changed.rowcount:
                raise StoreError("incident not found")
            label = f" as {verdict.replace('_', ' ')}" if verdict else ""
            self._note(db, incident_id, author, f"Status changed to {status}{label}")

    def add_note(self, incident_id: int, text: str, author: str) -> None:
        with self.transaction() as db:
            if not db.execute("SELECT 1 FROM incidents WHERE id = ?", (incident_id,)).fetchone():
                raise StoreError("incident not found")
            self._note(db, incident_id, author, text)

    @staticmethod
    def _note(db: sqlite3.Connection, incident_id: int, author: str, text: str) -> None:
        db.execute("INSERT INTO notes (incident_id, time, author, text) VALUES (?,?,?,?)",
                   (incident_id, time.time(), author, text))

    @staticmethod
    def _incident(row: sqlite3.Row) -> dict[str, Any]:
        return dict(row) | {"tactics": json.loads(row["tactics"])}

    def stats(self, bars: int = 48) -> dict[str, Any]:
        with self.connect() as db:
            total, first, last = db.execute("SELECT COUNT(*), MIN(time), MAX(time) FROM events").fetchone()
            result: dict[str, Any] = {
                "events": total, "first": first, "last": last, "buckets": [], "step": 0,
                "by_source": {r[0]: r[1] for r in db.execute("SELECT source, COUNT(*) FROM events GROUP BY 1 ORDER BY 2 DESC")},
                "failed_logins": db.execute(
                    "SELECT COALESCE(SUM(count), 0) FROM events WHERE action='login' AND outcome='failure'").fetchone()[0],
                "top_failed": [dict(r) for r in db.execute(
                    "SELECT src_ip, SUM(count) AS failures, COUNT(DISTINCT user) AS users FROM events"
                    " WHERE action='login' AND outcome='failure' AND src_ip IS NOT NULL"
                    " GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 5")],
                "incidents": {r[0]: r[1] for r in db.execute("SELECT status, COUNT(*) FROM incidents GROUP BY 1")},
                "suppressed": int((db.execute("SELECT value FROM meta WHERE key='suppressed'").fetchone() or ["0"])[0]),
            }
            if total:
                sizes = (60, 300, 900, 1800, 3600, 7200, 14400, 21600, 43200, 86400)
                step = next((s for s in sizes if (last - first) / s <= bars), None) or (int((last - first) / bars / 86400) + 1) * 86400
                counts = {r[0]: (r[1], r[2]) for r in db.execute(
                    "SELECT CAST(time / ? AS INTEGER), COUNT(*), SUM(outcome IN ('failure','blocked')) FROM events GROUP BY 1",
                    (step,))}
                result["step"] = step
                result["buckets"] = [
                    {"time": b * step, "total": counts.get(b, (0, 0))[0], "failed": counts.get(b, (0, 0))[1]}
                    for b in range(int(first // step), int(last // step) + 1)]
        return result


__all__ = ["Alert", "Store", "StoreError"]
