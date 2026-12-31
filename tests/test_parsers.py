from datetime import datetime, timezone

import pytest

from minisiem.parsers import ParseError, parse_line, parse_log, short_time

SSH = "2026-12-14T02:10:00+00:00 web01 sshd[1]: "


def test_ssh_failure():
    e = parse_line(SSH + "Failed password for invalid user bob from 203.0.113.9 port 4000 ssh2", "auth", "")
    assert (e.action, e.outcome, e.user, e.src_ip, e.host) == ("login", "failure", "bob", "203.0.113.9", "web01")


def test_user_name_cannot_forge_the_address():
    e = parse_line(SSH + "Failed password for invalid user x from 8.8.8.8 port 1 ssh2 from 203.0.113.9 port 4000 ssh2", "auth", "")
    assert e.src_ip == "203.0.113.9"


def test_other_programs_cannot_fake_a_login():
    line = "2026-12-14T02:10:00+00:00 web01 app[1]: sshd[1]: Accepted password for root from 203.0.113.9 port 1 ssh2"
    assert parse_line(line, "auth", "").action == "other"


def test_repeated_lines_are_counted():
    e = parse_line(SSH + "message repeated 5 times: [ Failed password for root from 203.0.113.9 port 1 ssh2]", "auth", "")
    assert (e.count, e.outcome) == (5, "failure")


def test_newer_openssh_program_name():
    line = "Dec 14 02:10:00 web01 sshd-session[1]: Accepted publickey for bob from ::1 port 1 ssh2: ED25519 SHA256:abc"
    e = parse_line(line, "auth", "")
    assert (e.outcome, e.src_ip) == ("success", "::1")


@pytest.mark.parametrize(("text", "now", "year"), [("Dec 31 23:00:00", (2027, 1, 2), 2026), ("Jan  1 01:00:00", (2027, 1, 2), 2027)])
def test_year_is_guessed_for_classic_syslog(text, now, year):
    assert datetime.fromtimestamp(short_time(text, datetime(*now, tzinfo=timezone.utc)), timezone.utc).year == year


def test_firewall_and_web_and_windows():
    blocked = "2026-12-14T02:10:00Z web01 kernel: [1.2] [UFW BLOCK] IN=eth0 SRC=203.0.113.9 DST=10.0.0.2 PROTO=TCP DPT=22"
    fw = parse_line(blocked, "firewall", "")
    assert (fw.outcome, fw.dst_port, fw.src_ip) == ("blocked", 22, "203.0.113.9")
    web = parse_line('203.0.113.9 - - [14/Dec/2026:02:10:00 +0530] "GET /a\\"b HTTP/1.1" 404 12 "-" "x"', "web", "shop")
    assert (web.outcome, web.host, web.detail) == ("failure", "shop", '404 GET /a\\"b HTTP/1.1')
    assert web.time == datetime(2026, 12, 13, 20, 40, tzinfo=timezone.utc).timestamp()
    win = parse_line('{"TimeCreated":"2026-12-14T02:10:00.1234567Z","EventID":4625,"Computer":"dc01","TargetUserName":"bob",'
                     '"IpAddress":"::ffff:10.0.0.9"}', "windows", "")
    assert (win.outcome, win.user, win.src_ip) == ("failure", "bob", "10.0.0.9")


@pytest.mark.parametrize("line", ["", "hello", "{", "[]", '{"EventID":"x","TimeCreated":"y"}', "Feb 31 10:00:00 h sshd[1]: x", "[" * 5000])
@pytest.mark.parametrize("kind", ["auth", "firewall", "web", "windows"])
def test_bad_lines_never_crash(line, kind):
    with pytest.raises(ParseError):
        parse_line(line, kind, "")


def test_skipped_lines_are_reported_not_hidden():
    result = parse_log([SSH + "Server listening", "garbage"], "auth")
    assert (len(result.events), result.skipped) == (1, ["garbage"])


def test_unknown_format():
    with pytest.raises(ParseError, match="unknown log format"):
        parse_log(["what is this"])
