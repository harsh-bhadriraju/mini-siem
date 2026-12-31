import pytest

from minisiem.models import Event
from minisiem.rules import Rule, RuleError, RuleSet, detect, load_rules


def login(time, outcome="failure", ip="203.0.113.9", user="bob", count=1):
    return Event(time, "auth", "web01", "login", "raw", outcome, user, ip, count=count, id=int(time * 10) + 1)


def run(rules, rule_id, events):
    chosen = RuleSet([r for r in rules.rules if r.id == rule_id], [e for e in rules.exceptions if e["rule"] == rule_id], rules.internal)
    return detect(events, chosen)


def test_brute_force_limit_is_exact(rules):
    assert not run(rules, "SSH-001", [login(i) for i in range(4)]).alerts
    assert len(run(rules, "SSH-001", [login(i) for i in range(5)]).alerts) == 1


def test_brute_force_needs_one_window(rules):
    assert not run(rules, "SSH-001", [login(i * 100) for i in range(20)]).alerts


def test_one_attack_gives_one_alert_and_a_later_one_another(rules):
    alerts = run(rules, "SSH-001", [login(i) for i in range(50)] + [login(5000 + i) for i in range(5)]).alerts
    assert [len(a.event_ids) for a in alerts] == [50, 5]


def test_shortened_repeats_count(rules):
    assert run(rules, "SSH-001", [login(1, count=20)]).alerts


def test_spraying_counts_accounts_not_attempts(rules):
    assert not run(rules, "SSH-002", [login(i, user="bob") for i in range(50)]).alerts
    assert run(rules, "SSH-002", [login(i, user=f"u{i}") for i in range(8)]).alerts


def test_success_after_failures(rules):
    failures = [login(i) for i in range(5)]
    assert run(rules, "SSH-003", [*failures, login(60, "success")]).alerts[0].compromise
    assert not run(rules, "SSH-003", [*failures, login(60, "success", ip="10.0.0.1")]).alerts
    assert not run(rules, "SSH-003", [*failures, login(9000, "success")]).alerts


def test_success_in_the_middle_of_an_attack(rules):
    events = [login(i) for i in range(5)] + [login(10, "success")] + [login(20 + i) for i in range(30)]
    assert len(run(rules, "SSH-003", events).alerts) == 1


def test_new_address_needs_history_and_ignores_internal(rules):
    history = [login(i, "success", "10.0.0.1") for i in range(3)]
    assert run(rules, "LOG-001", [*history, login(50, "success")]).alerts
    assert not run(rules, "LOG-001", [*history, login(50, "success", "10.9.9.9")]).alerts
    assert not run(rules, "LOG-001", [*history[:2], login(50, "success")]).alerts


@pytest.mark.parametrize(("path", "hit"), [
    ("/..%2f..%2fetc", True), ("/%252e%252e/%252e%252e/x", True), ("/?q=1+UNION+ALL+SELECT+1", True),
    ("/?q=student+union+selection", False), ("/a/../b", False)])
def test_web_patterns(rules, path, hit):
    event = Event(1, "web", "web01", "web_request", "raw", "failure", None, "203.0.113.9", detail=f"404 GET {path} HTTP/1.1", id=1)
    assert bool(run(rules, "WEB-001", [event]).alerts) == hit


@pytest.mark.parametrize(("command", "hit"), [
    ("root: /bin/bash", True), ("root: /usr/bin/su -", True), ("root: /usr/bin/apt update", False), ("root: /opt/refresh", False),
    ("postgres: /bin/bash", False)])
def test_root_shell(rules, command, hit):
    event = Event(1, "auth", "web01", "sudo", "raw", "success", "bob", detail=command, id=1)
    assert bool(run(rules, "SYS-001", [event]).alerts) == hit


def test_exceptions_hide_and_count(rules):
    events = [Event(i / 10, "web", "web01", "web_request", "raw", "failure", None, "10.0.0.50", id=i + 1) for i in range(30)]
    result = run(rules, "WEB-002", events)
    assert (result.alerts, result.suppressed) == ([], 1)


def test_order_of_events_does_not_matter(rules):
    events = [login(i, user=f"u{i}") for i in range(20)] + [login(30, "success")]
    assert detect(events, rules) == detect(events[::-1], rules)


def test_rule_mistakes_are_reported(tmp_path):
    good = {"id": "X", "name": "x", "kind": "match", "where": {"action": "login"}, "group_by": "user", "severity": "low",
            "tactic": "t", "technique": "T1", "advice": "a", "window": 1}
    Rule(**good)
    for change in ({"kind": "x"}, {"severity": "x"}, {"group_by": "x"}, {"where": {}}, {"where": {"x": 1}}, {"count": 0}, {"count": True},
                   {"window": 0}, {"kind": "sequence"}, {"kind": "new_value"}, {"pattern": "("}, {"distinct": "x"}):
        with pytest.raises(RuleError):
            Rule(**good | change)
    for text in ("", "[[rule]]\nid='x'", "not toml"):
        (tmp_path / "r.toml").write_text(text)
        with pytest.raises(RuleError):
            load_rules(tmp_path / "r.toml")
