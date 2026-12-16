# ssh-log-analyzer

Python CLI that reads OpenSSH logs (`/var/log/auth.log*`, plain or `.gz`) and turns
tens of thousands of noisy lines into a short brute-force report: how many attempts,
who attacks, which usernames are guessed, when, and whether anybody actually got in.

> RU: скрипт разбирает логи SSH и строит отчёт по атакам подбора пароля — топ IP,
> логины, график по дням и часам, успешные входы, список IP для бана.

Built while hardening my own Ubuntu 24.04 VPS (see [server-hardening](https://github.com/erem-it/server-hardening)):
I first did this by hand with `grep`/`journalctl`, then automated it.

## Real result — my server, 30 days, before hardening

Full report: [`examples/report.md`](examples/report.md) (IPs masked as `a.b.c.x`).

| Metric | Value |
|---|---:|
| Failed password attempts | **232,643** |
| Average per day | 7,504 |
| Unique attacking IPs | 1,917 |
| Attempts for non-existent users | 76,085 |
| Most targeted user | `root` — 140,311 attempts (60%) |
| Single loudest IP | 27,431 attempts in ~25 hours |

What the report showed and what I did about it:

* The server was exposed to a constant background of bots (~7.5k guesses/day) — normal
  for any public IP, but password login was **on** at the time.
* The report flagged **2 successful password logins** — they were mine (emergency access
  via a temporary password from the hoster's VNC console). Right after that, password
  auth was disabled and only keys are allowed.
* 464 IPs made 20+ attempts → `fail2ban` (sshd jail, incremental bans) and
  `ufw limit 22/tcp` were enabled.

## Usage

```bash
# default: /var/log/auth.log*
sudo python3 -m ssh_log_analyzer

# several files, masked IPs, save to file
python3 -m ssh_log_analyzer auth.log auth.log.1 auth.log.2.gz --mask -o report.md

# machine-readable
python3 -m ssh_log_analyzer auth.log* -f json
python3 -m ssh_log_analyzer auth.log* -f csv  > attackers.csv

# IPs with >= 50 failed attempts, one per line -> feed into ufw/ipset
python3 -m ssh_log_analyzer auth.log* -f bans --ban-threshold 50 \
  | xargs -r -I{} sudo ufw insert 1 deny from {}

# name a known address in the report
python3 -m ssh_log_analyzer auth.log* --alias 198.51.100.7=office
```

No dependencies — standard library only, Python 3.10+.

## What it understands

| Log line | Counted as |
|---|---|
| `Failed password for [invalid user] X from IP` | failed attempt (per IP, per user, per day/hour) |
| `message repeated N times: [ Failed password ... ]` | **N** attempts (syslog collapses duplicates — naive `grep -c` undercounts) |
| `Invalid user X from IP` | attempt for a non-existent account |
| `error: maximum authentication attempts exceeded` | aggressive client |
| `Unable to negotiate with IP` | old scanner / outdated crypto |
| `Accepted publickey/password for X from IP` | successful login (password logins are highlighted) |

Both timestamp formats are supported: RFC 3339 (Ubuntu 24.04 default) and classic
`Dec 13 00:01:57` syslog (`--year` sets the year).

## Project layout

```
ssh_log_analyzer/
  parser.py   regex parsing of sshd lines -> Event
  report.py   aggregation (Counter-based) + Markdown / JSON / CSV output, IP masking
  cli.py      argparse entry point
tests/        pytest, sample logs with RFC 5737 documentation IPs
examples/     real report from my server (masked)
```

```bash
pip install pytest && python -m pytest -q
```

## License

MIT
