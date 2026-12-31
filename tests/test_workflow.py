"""The whole path: log files, detection, correlation, triage and report."""
import json

import pytest

from minisiem.cli import main
from minisiem.models import Event
from minisiem.report import markdown
from minisiem.samples import SCENARIOS
from minisiem.store import StoreError

from .conftest import RULES


def login(time, outcome="failure", ip="203.0.113.9", user="bob"):
    return Event(time, "auth", "web01", "login", f"{time} {outcome} {user} {ip}", outcome, user, ip)


def test_every_planted_scenario_is_one_incident_and_nothing_else(loaded):
    details = [loaded.incident(i["id"]) for i in loaded.incidents()]
    assert len(details) == len(SCENARIOS)
    for scenario in SCENARIOS:
        found = [d for d in details if scenario["address"] in d["addresses"]]
        assert len(found) == 1, scenario["name"]
        assert {a["rule_id"] for a in found[0]["alerts"]} == set(scenario["rules"]), scenario["name"]


def test_break_in_is_the_top_incident_and_keeps_the_local_steps(loaded):
    top = loaded.incident(loaded.incidents()[0]["id"])
    assert top["severity"] == "critical"
    assert top["accounts"] == ["deploy@web01", "support2@web01"]
    actions = {e["action"] for e in top["timeline"] if e["evidence"]}
    assert actions == {"connection", "web_request", "login", "sudo", "account_created"}


def test_loading_twice_changes_nothing(loaded, rules):
    before = loaded.incidents()
    _, rows = loaded.search(limit=500)
    events = [Event(**row) for row in rows]
    assert loaded.add_events(events) == 0
    loaded.run_detection(rules)
    assert loaded.incidents() == before


def test_triage_is_kept_and_new_evidence_reopens(store, rules):
    store.add_events([login(i) for i in range(5)])
    store.run_detection(rules)
    number = store.incidents()[0]["id"]
    store.add_note(number, "Blocked at the firewall", "harsh")
    store.triage(number, "closed", "true_positive", "harsh")
    store.run_detection(rules)
    assert store.incidents()[0]["status"] == "closed"
    store.add_events([login(20, "success")])
    store.run_detection(rules)
    incident = store.incident(number)
    assert (incident["status"], incident["verdict"], len(store.incidents())) == ("open", "", 1)
    assert [n["author"] for n in incident["notes"]] == ["harsh", "harsh", "system"]


def test_merged_incidents_keep_all_notes(store, rules):
    store.add_events([login(i, ip="203.0.113.1") for i in range(5)] + [login(i, ip="203.0.113.2", user="eve") for i in range(5)])
    store.run_detection(rules)
    for incident in store.incidents():
        store.add_note(incident["id"], f"note {incident['id']}", "harsh")
    store.add_events([login(10, "success", "203.0.113.1"), login(11, "success", "203.0.113.2")])  # bob from both addresses
    store.run_detection(rules)
    assert len(store.incidents()) == 1
    assert len(store.incident(store.incidents()[0]["id"])["notes"]) == 2


def test_closing_needs_a_verdict(loaded):
    for status, verdict in (("closed", ""), ("open", "true_positive"), ("x", "")):
        with pytest.raises(StoreError):
            loaded.triage(1, status, verdict, "a")


def test_failed_save_changes_nothing(loaded, rules, monkeypatch):
    before = [loaded.incident(i["id"]) for i in loaded.incidents()]
    monkeypatch.setattr(loaded, "_save_incident", lambda *a: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        loaded.run_detection(rules)
    assert [loaded.incident(i["id"]) for i in loaded.incidents()] == before


def test_search_treats_wildcards_and_sql_as_text(loaded):
    assert loaded.search("%")[0] < loaded.search()[0]
    assert loaded.search("' OR 1=1 --")[0] == 0
    assert loaded.search(user="' OR '1'='1")[0] == 0
    assert loaded.search(user="support2")[0] == 2


def test_report_contains_the_story_and_neutralizes_log_text(store, rules):
    evil = "2026 `x` <script>alert(1)</script> [a](http://b) \n# Fake heading"
    store.add_events([Event(i, "auth", "web01", "login", f"{i} {evil}", "failure", evil, "203.0.113.9") for i in range(5)])
    store.run_detection(rules)
    text = markdown(store.incident(1))
    assert "# Fake heading" not in [line.strip() for line in text.splitlines() if not line.startswith("    ")]
    assert all("<script>" not in line for line in text.splitlines() if not line.startswith("    "))


def test_report_shows_rare_lines(loaded):
    text = markdown(loaded.incident(loaded.incidents()[0]["id"]))
    assert "Accepted password for deploy" in text and "similar line(s)" in text and "useradd" in text


def test_command_line(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    args = ["--rules", str(RULES)]
    assert main([*args, "demo"]) == 0
    assert "critical" in capsys.readouterr().out
    assert main([*args, "report", "1"]) == 0
    assert main([*args, "report", "999"]) == 1
    assert main([*args, "ingest", "missing.log"]) == 1
    (tmp_path / "bad.log").write_text("nothing useful")
    assert main([*args, "ingest", "bad.log"]) == 1
    assert "Traceback" not in capsys.readouterr().err
    assert json.loads((tmp_path / "sample_data" / "windows.jsonl").read_text().splitlines()[0])


def test_network_access_needs_a_password(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("MINISIEM_PASSWORD", raising=False)
    assert main(["--db", str(tmp_path / "x.db"), "--rules", str(RULES), "serve", "--host", "0.0.0.0"]) == 1
    assert "MINISIEM_PASSWORD" in capsys.readouterr().err
