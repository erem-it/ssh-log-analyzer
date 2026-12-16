"""Command line entry point: python -m ssh_log_analyzer /var/log/auth.log*"""
from __future__ import annotations

import argparse
import glob
import sys
from pathlib import Path

from .parser import read_events
from .report import analyze, suggest_bans, to_csv, to_json, to_markdown


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="ssh-log-analyzer",
        description="Summarise SSH brute-force activity from auth.log files (plain or .gz).")
    ap.add_argument("logs", nargs="*", default=["/var/log/auth.log*"],
                    help="log files or glob patterns (default: /var/log/auth.log*)")
    ap.add_argument("-f", "--format", choices=["md", "json", "csv", "bans"], default="md")
    ap.add_argument("-n", "--top", type=int, default=10, help="rows in top lists (default 10)")
    ap.add_argument("-o", "--output", help="write to file instead of stdout")
    ap.add_argument("--mask", action="store_true", help="hide the last octet of IPs (for publishing)")
    ap.add_argument("--ban-threshold", type=int, default=20,
                    help="attempts after which an IP is suggested for banning (default 20)")
    ap.add_argument("--alias", action="append", default=[], metavar="IP=NAME",
                    help="show a known IP under a name, e.g. --alias 198.51.100.7=office (repeatable)")
    ap.add_argument("--year", type=int, help="year for classic syslog lines without a year")
    a = ap.parse_args(argv)

    paths = sorted({Path(p) for pat in a.logs for p in (glob.glob(pat) or [pat])})
    missing = [p for p in paths if not p.exists()]
    if missing:
        ap.error(f"file not found: {missing[0]}")

    st = analyze(read_events(paths, a.year))
    if a.format == "md":
        text = to_markdown(st, a.top, a.mask, a.ban_threshold)
    elif a.format == "json":
        text = to_json(st, a.top, a.mask)
    elif a.format == "csv":
        text = to_csv(st, a.mask)
    else:
        text = "\n".join(suggest_bans(st, a.ban_threshold)) + "\n"

    from .report import mask_ip
    for item in a.alias:
        ip, _, name = item.partition("=")
        text = text.replace(ip, name).replace(mask_ip(ip), name)

    if a.output:
        Path(a.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
