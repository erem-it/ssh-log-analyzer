from datetime import datetime
from pathlib import Path

from ssh_log_analyzer.cli import main
from ssh_log_analyzer.parser import ACCEPTED, FAILED_PASSWORD, parse_line, read_events
from ssh_log_analyzer.report import analyze, mask_ip, suggest_bans, to_markdown

DATA = Path(__file__).parent / "data"


def test_parse_failed_password_rfc3339():
    ev = parse_line("2026-12-13T00:01:57.27+03:00 h sshd[1]: Failed password for root from 203.0.113.10 port 1 ssh2")
    assert ev.kind == FAILED_PASSWORD and ev.ip == "203.0.113.10" and ev.user == "root"
    assert ev.time.hour == 0


def test_parse_repeated_message_counts():
    ev = parse_line("2026-12-13T00:02:01+03:00 h sshd[1]: message repeated 4 times: "
                    "[ Failed password for root from 203.0.113.10 port 1 ssh2]")
    assert ev.count == 4


def test_parse_classic_syslog_needs_year():
    ev = parse_line("Dec 13 00:01:57 h sshd[1]: Accepted publickey for bob from 192.0.2.1 port 2 ssh2", year=2025)
    assert ev.kind == ACCEPTED and ev.time == datetime(2025, 12, 13, 0, 1, 57) and ev.method == "publickey"


def test_non_sshd_lines_ignored():
    assert parse_line("2026-12-14T09:30:00+03:00 h CRON[1]: session opened") is None
    assert parse_line("garbage") is None


def test_analyze_sample_files():
    st = analyze(read_events(sorted(DATA.glob("sample_*")), year=2026))
    # 1 + 4 (repeated) for 203.0.113.10, 1 for 198.51.100.23, 2+2 IPv6 (plain + .gz copy)
    assert st.failed == 10
    assert st.by_ip["203.0.113.10"] == 5
    assert st.invalid_user == 1 and st.max_attempts == 1 and st.negotiation == 1
    assert len(st.accepted) == 1
    assert suggest_bans(st, 5) == ["203.0.113.10"]


def test_mask_ip():
    assert mask_ip("203.0.113.57") == "203.0.113.x"
    assert mask_ip("2001:db8::1") == "2001:0db8:0000::x"
    assert mask_ip("not-an-ip") == "not-an-ip"


def test_markdown_masks_ips():
    st = analyze(read_events([DATA / "sample_auth.log"]))
    md = to_markdown(st, mask=True)
    assert "203.0.113.10" not in md and "203.0.113.x" in md


def test_cli_bans_and_alias(tmp_path, capsys):
    out = tmp_path / "r.md"
    assert main([str(DATA / "sample_auth.log"), "-o", str(out), "--alias", "192.0.2.77=office"]) == 0
    assert "office" in out.read_text(encoding="utf-8")
    main([str(DATA / "sample_auth.log"), "-f", "bans", "--ban-threshold", "5"])
    assert capsys.readouterr().out.strip() == "203.0.113.10"
