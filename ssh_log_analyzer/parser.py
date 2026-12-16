"""Parsing of OpenSSH lines from auth.log / journalctl output.

Supported timestamp formats:
  * RFC 3339 (Ubuntu 24.04 rsyslog default): 2026-12-13T00:01:57.276396+03:00 host sshd[1]: ...
  * classic syslog:                           Dec 13 00:01:57 host sshd[1]: ...
"""
from __future__ import annotations

import gzip
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterable, Iterator, Optional

# --- event kinds -----------------------------------------------------------
FAILED_PASSWORD = "failed_password"      # wrong password (existing or invalid user)
INVALID_USER = "invalid_user"            # login attempt for a user that does not exist
ACCEPTED = "accepted"                    # successful login
MAX_ATTEMPTS = "max_attempts"            # "maximum authentication attempts exceeded"
NEGOTIATION = "negotiation_failed"       # old scanners: "Unable to negotiate"

_IP = r"(?P<ip>[0-9a-fA-F:.]+)"

_RFC3339 = re.compile(r"^(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:[+-]\d\d:\d\d|Z)?)\s+(?P<host>\S+)\s+(?P<rest>.*)$")
_SYSLOG = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d\d:\d\d:\d\d)\s+(?P<host>\S+)\s+(?P<rest>.*)$")
_SSHD = re.compile(r"^sshd(?:-session)?\[\d+\]:\s+(?P<msg>.*)$")
_REPEATED = re.compile(r"^message repeated (?P<n>\d+) times: \[\s*(?P<msg>.*)\]$")

_PATTERNS = [
    (FAILED_PASSWORD, re.compile(rf"^Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(?P<user>\S*) from {_IP} port \d+")),
    (INVALID_USER, re.compile(rf"^Invalid user (?P<user>\S*) from {_IP}(?: port \d+)?")),
    (ACCEPTED, re.compile(rf"^Accepted (?P<method>\S+) for (?P<user>\S+) from {_IP} port \d+")),
    (MAX_ATTEMPTS, re.compile(rf"^error: maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S*) from {_IP}")),
    (NEGOTIATION, re.compile(rf"^Unable to negotiate with {_IP} port \d+")),
]


@dataclass(frozen=True)
class Event:
    time: Optional[datetime]
    kind: str
    ip: str
    user: str = ""
    method: str = ""
    count: int = 1  # >1 when syslog collapsed lines into "message repeated N times"


def _parse_time(raw: str, year: int) -> Optional[datetime]:
    try:
        if "T" in raw:
            # keep the server wall-clock time; mixing aware and naive datetimes is not allowed
            # Python < 3.11 fromisoformat accepts only 3 or 6 fraction digits -> pad to 6
            raw = re.sub(r"\.(\d{1,6})\d*", lambda m: "." + m.group(1).ljust(6, "0"), raw.replace("Z", "+00:00"))
            return datetime.fromisoformat(raw).replace(tzinfo=None)
        return datetime.strptime(f"{year} {raw}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def parse_line(line: str, year: Optional[int] = None) -> Optional[Event]:
    """Return an Event for an interesting sshd line, otherwise None."""
    line = line.rstrip("\n")
    m = _RFC3339.match(line) or _SYSLOG.match(line)
    if not m:
        return None
    s = _SSHD.match(m.group("rest"))
    if not s:
        return None
    msg, count = s.group("msg"), 1
    r = _REPEATED.match(msg)
    if r:
        msg, count = r.group("msg"), int(r.group("n"))
    for kind, rx in _PATTERNS:
        e = rx.match(msg)
        if e:
            d = e.groupdict()
            return Event(
                time=_parse_time(m.group("ts"), year or datetime.now().year),
                kind=kind,
                ip=d["ip"],
                user=d.get("user") or "",
                method=d.get("method") or "",
                count=count,
            )
    return None


def open_log(path: Path) -> Iterable[str]:
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def read_events(paths: Iterable[Path], year: Optional[int] = None) -> Iterator[Event]:
    for p in paths:
        with open_log(Path(p)) as fh:
            for line in fh:
                ev = parse_line(line, year)
                if ev:
                    yield ev
