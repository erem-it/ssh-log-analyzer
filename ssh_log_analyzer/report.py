"""Aggregation of SSH events and report rendering (Markdown / JSON / CSV)."""
from __future__ import annotations

import csv
import io
import ipaddress
import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable, Optional

from .parser import ACCEPTED, FAILED_PASSWORD, INVALID_USER, MAX_ATTEMPTS, NEGOTIATION, Event


def mask_ip(ip: str) -> str:
    """203.0.113.57 -> 203.0.113.x ; IPv6 keeps the first 3 groups."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if addr.version == 4:
        return ".".join(ip.split(".")[:3] + ["x"])
    return ":".join(addr.exploded.split(":")[:3]) + "::x"


@dataclass
class Stats:
    failed: int = 0
    invalid_user: int = 0
    max_attempts: int = 0
    negotiation: int = 0
    accepted: list = field(default_factory=list)          # (time, user, ip, method)
    by_ip: Counter = field(default_factory=Counter)       # failed attempts per IP
    by_user: Counter = field(default_factory=Counter)     # usernames tried
    by_day: Counter = field(default_factory=Counter)
    by_hour: Counter = field(default_factory=Counter)
    ip_first: dict = field(default_factory=dict)
    ip_last: dict = field(default_factory=dict)
    ip_users: dict = field(default_factory=lambda: defaultdict(set))
    first: Optional[datetime] = None
    last: Optional[datetime] = None

    @property
    def unique_ips(self) -> int:
        return len(self.by_ip)


def analyze(events: Iterable[Event]) -> Stats:
    st = Stats()
    for ev in events:
        t = ev.time
        if t:
            st.first = t if st.first is None or t < st.first else st.first
            st.last = t if st.last is None or t > st.last else st.last
        if ev.kind == FAILED_PASSWORD:
            st.failed += ev.count
            st.by_ip[ev.ip] += ev.count
            st.by_user[ev.user or "(empty)"] += ev.count
            st.ip_users[ev.ip].add(ev.user)
            if t:
                st.by_day[t.date().isoformat()] += ev.count
                st.by_hour[t.hour] += ev.count
                # files may come in any order (auth.log, auth.log.1, .2.gz ...) -> min/max
                if ev.ip not in st.ip_first or t < st.ip_first[ev.ip]:
                    st.ip_first[ev.ip] = t
                if ev.ip not in st.ip_last or t > st.ip_last[ev.ip]:
                    st.ip_last[ev.ip] = t
        elif ev.kind == INVALID_USER:
            st.invalid_user += ev.count
        elif ev.kind == MAX_ATTEMPTS:
            st.max_attempts += ev.count
        elif ev.kind == NEGOTIATION:
            st.negotiation += ev.count
        elif ev.kind == ACCEPTED:
            st.accepted.append((t, ev.user, ev.ip, ev.method))
    return st


def suggest_bans(st: Stats, threshold: int) -> list[str]:
    return [ip for ip, n in st.by_ip.most_common() if n >= threshold]


def _ip(ip: str, mask: bool) -> str:
    return mask_ip(ip) if mask else ip


def to_markdown(st: Stats, top: int = 10, mask: bool = False, ban_threshold: int = 20) -> str:
    out = []
    w = out.append
    period = f"{st.first:%Y-%m-%d %H:%M} — {st.last:%Y-%m-%d %H:%M}" if st.first else "n/a"
    days = max(1, (st.last - st.first).days + 1) if st.first else 1
    w("# SSH brute-force report\n")
    w(f"Period: **{period}** ({days} days)\n")
    w("| Metric | Value |\n|---|---:|")
    w(f"| Failed password attempts | {st.failed:,} |")
    w(f"| Average per day | {st.failed // days:,} |")
    w(f"| Unique attacking IPs | {st.unique_ips:,} |")
    w(f"| Attempts for non-existent users | {st.invalid_user:,} |")
    w(f"| 'Max auth attempts exceeded' | {st.max_attempts:,} |")
    w(f"| Old scanners (key exchange failed) | {st.negotiation:,} |")
    w(f"| Successful logins | {len(st.accepted):,} |\n")

    w(f"## Top {top} attacking IPs\n")
    w("| # | IP | Attempts | Users tried | First seen | Last seen |\n|---:|---|---:|---:|---|---|")
    for i, (ip, n) in enumerate(st.by_ip.most_common(top), 1):
        f, l = st.ip_first.get(ip), st.ip_last.get(ip)
        w(f"| {i} | `{_ip(ip, mask)}` | {n:,} | {len(st.ip_users[ip])} | {f:%m-%d %H:%M} | {l:%m-%d %H:%M} |" if f else
          f"| {i} | `{_ip(ip, mask)}` | {n:,} | {len(st.ip_users[ip])} | | |")

    w(f"\n## Top {top} usernames\n")
    w("| # | Username | Attempts |\n|---:|---|---:|")
    for i, (u, n) in enumerate(st.by_user.most_common(top), 1):
        w(f"| {i} | `{u}` | {n:,} |")

    if st.by_day:
        w("\n## Attempts per day\n")
        peak = max(st.by_day.values())
        w("```")
        for d in sorted(st.by_day):
            n = st.by_day[d]
            w(f"{d}  {n:>7,}  {'#' * max(1, round(40 * n / peak))}")
        w("```")

    if st.by_hour:
        w("\n## Attempts by hour of day\n")
        peak = max(st.by_hour.values())
        w("```")
        for h in range(24):
            n = st.by_hour.get(h, 0)
            w(f"{h:02d}:00  {n:>7,}  {'#' * round(40 * n / peak)}")
        w("```")

    w("\n## Successful logins\n")
    if st.accepted:
        by = Counter((u, m, _ip(ip, mask)) for _, u, ip, m in st.accepted)
        w("| User | Method | From | Count |\n|---|---|---|---:|")
        for (u, m, ip), n in by.most_common():
            w(f"| {u} | {m} | `{ip}` | {n} |")
        pw = [a for a in st.accepted if a[3] == "password"]
        if pw:
            w(f"\n> WARNING: {len(pw)} successful login(s) by **password**. If password auth was meant to be off — investigate.")
    else:
        w("None in this period.")

    bans = suggest_bans(st, ban_threshold)
    w(f"\n## Recommendation\n")
    w(f"- {len(bans)} IPs made >= {ban_threshold} attempts — candidates for a permanent block "
      f"(`--format bans` prints them one per line).")
    if st.failed:
        w("- Disable password login (`PasswordAuthentication no`), keep key-only access.")
        w("- Enable fail2ban for sshd and rate-limit port 22 with ufw (`ufw limit 22/tcp`).")
    return "\n".join(out) + "\n"


def to_json(st: Stats, top: int = 10, mask: bool = False) -> str:
    data = {
        "period": {"from": st.first.isoformat() if st.first else None,
                   "to": st.last.isoformat() if st.last else None},
        "failed_attempts": st.failed,
        "unique_ips": st.unique_ips,
        "invalid_user_attempts": st.invalid_user,
        "max_attempts_exceeded": st.max_attempts,
        "negotiation_failed": st.negotiation,
        "successful_logins": len(st.accepted),
        "top_ips": [{"ip": _ip(ip, mask), "attempts": n} for ip, n in st.by_ip.most_common(top)],
        "top_users": [{"user": u, "attempts": n} for u, n in st.by_user.most_common(top)],
        "per_day": dict(sorted(st.by_day.items())),
        "per_hour": {h: st.by_hour.get(h, 0) for h in range(24)},
    }
    return json.dumps(data, ensure_ascii=False, indent=2)


def to_csv(st: Stats, mask: bool = False) -> str:
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(["ip", "attempts", "users_tried", "first_seen", "last_seen"])
    for ip, n in st.by_ip.most_common():
        f, l = st.ip_first.get(ip), st.ip_last.get(ip)
        wr.writerow([_ip(ip, mask), n, len(st.ip_users[ip]),
                     f.isoformat() if f else "", l.isoformat() if l else ""])
    return buf.getvalue()
