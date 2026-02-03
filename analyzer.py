#!/usr/bin/env python3
"""
Security Log Analyzer (v1)

Parses simple authentication logs and flags:
- Brute force (many failures from a single IP)
- Password spraying (many usernames from a single IP)
- Excessive failures for a single user across IPs

Expected log format (space-separated):
YYYY-MM-DDTHH:MM:SSZ EVENT username ip [status]

Examples:
2026-01-23T02:10:11Z AUTH_FAIL mohamed 203.0.113.10
2026-01-23T02:10:20Z AUTH_OK   mohamed 203.0.113.10
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import datetime as dt
import json
import re
import sys
from typing import Iterable, Optional


LOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)\s+"
    r"(?P<event>AUTH_FAIL|AUTH_OK)\s+"
    r"(?P<user>[A-Za-z0-9_.@-]+)\s+"
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s*$"
)

UTC = dt.timezone.utc


@dataclasses.dataclass(frozen=True)
class LogEvent:
    ts: dt.datetime
    event: str
    user: str
    ip: str


def parse_line(line: str, lineno: int) -> Optional[LogEvent]:
    line = line.strip()
    if not line or line.startswith("#"):
        return None

    m = LOG_RE.match(line)
    if not m:
        raise ValueError(f"Line {lineno}: invalid format: {line!r}")

    ts = dt.datetime.strptime(m.group("ts"), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    return LogEvent(ts=ts, event=m.group("event"), user=m.group("user"), ip=m.group("ip"))


def load_events(path: str) -> list[LogEvent]:
    events: list[LogEvent] = []
    with open(path, "r", encoding="utf-8") as f:
        for i, line in enumerate(f, start=1):
            ev = parse_line(line, i)
            if ev:
                events.append(ev)
    events.sort(key=lambda e: e.ts)
    return events


def within_window(events: list[LogEvent], window_minutes: int) -> Iterable[list[LogEvent]]:
    """
    Sliding window over events list. Yields windows of events whose timestamps fall within window_minutes.
    Complexity is acceptable for small/medium logs; for very large logs, use deque indexing.
    """
    if not events:
        return

    window = dt.timedelta(minutes=window_minutes)
    start = 0
    for end in range(len(events)):
        while events[end].ts - events[start].ts > window:
            start += 1
        yield events[start : end + 1]


def detect_bruteforce(events: list[LogEvent], window_minutes: int, fail_threshold: int) -> list[dict]:
    alerts: list[dict] = []
    # Only failures matter for brute force
    failures = [e for e in events if e.event == "AUTH_FAIL"]

    seen = set()
    for w in within_window(failures, window_minutes):
        counts = collections.Counter(e.ip for e in w)
        for ip, c in counts.items():
            if c >= fail_threshold:
                key = (ip, w[0].ts, w[-1].ts, c)
                if key in seen:
                    continue
                seen.add(key)
                alerts.append(
                    {
                        "type": "bruteforce",
                        "ip": ip,
                        "failures": c,
                        "window_start": w[0].ts.isoformat(),
                        "window_end": w[-1].ts.isoformat(),
                    }
                )
    return alerts


def detect_password_spray(events: list[LogEvent], window_minutes: int, user_threshold: int) -> list[dict]:
    alerts: list[dict] = []
    failures = [e for e in events if e.event == "AUTH_FAIL"]

    seen = set()
    for w in within_window(failures, window_minutes):
        by_ip: dict[str, set[str]] = collections.defaultdict(set)
        for e in w:
            by_ip[e.ip].add(e.user)

        for ip, users in by_ip.items():
            if len(users) >= user_threshold:
                key = (ip, w[0].ts, w[-1].ts, len(users))
                if key in seen:
                    continue
                seen.add(key)
                alerts.append(
                    {
                        "type": "password_spray",
                        "ip": ip,
                        "unique_users_targeted": len(users),
                        "window_start": w[0].ts.isoformat(),
                        "window_end": w[-1].ts.isoformat(),
                        "sample_users": sorted(list(users))[:10],
                    }
                )
    return alerts


def detect_user_targeting(events: list[LogEvent], window_minutes: int, fail_threshold: int) -> list[dict]:
    alerts: list[dict] = []
    failures = [e for e in events if e.event == "AUTH_FAIL"]

    seen = set()
    for w in within_window(failures, window_minutes):
        by_user: dict[str, list[LogEvent]] = collections.defaultdict(list)
        for e in w:
            by_user[e.user].append(e)

        for user, evs in by_user.items():
            if len(evs) >= fail_threshold:
                ips = sorted({e.ip for e in evs})
                key = (user, w[0].ts, w[-1].ts, len(evs))
                if key in seen:
                    continue
                seen.add(key)
                alerts.append(
                    {
                        "type": "user_targeting",
                        "user": user,
                        "failures": len(evs),
                        "unique_ips": len(ips),
                        "window_start": w[0].ts.isoformat(),
                        "window_end": w[-1].ts.isoformat(),
                        "ips": ips[:10],
                    }
                )
    return alerts


def summarize(events: list[LogEvent]) -> dict:
    total = len(events)
    ok = sum(1 for e in events if e.event == "AUTH_OK")
    fail = sum(1 for e in events if e.event == "AUTH_FAIL")
    ips = len({e.ip for e in events})
    users = len({e.user for e in events})
    first = events[0].ts.isoformat() if events else None
    last = events[-1].ts.isoformat() if events else None

    return {
        "total_events": total,
        "auth_ok": ok,
        "auth_fail": fail,
        "unique_ips": ips,
        "unique_users": users,
        "first_ts": first,
        "last_ts": last,
    }


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(description="Analyze auth logs and flag suspicious patterns.")
    p.add_argument("logfile", help="Path to log file")
    p.add_argument("--window-minutes", type=int, default=10, help="Sliding window size in minutes (default: 10)")
    p.add_argument("--bf-threshold", type=int, default=8, help="Bruteforce failure threshold per IP (default: 8)")
    p.add_argument("--spray-users", type=int, default=6, help="Password spray unique users per IP (default: 6)")
    p.add_argument("--user-threshold", type=int, default=8, help="Failures per user across IPs (default: 8)")
    p.add_argument("--json", dest="json_out", action="store_true", help="Output machine-readable JSON")
    args = p.parse_args(argv)

    try:
        events = load_events(args.logfile)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2

    report = {
        "summary": summarize(events),
        "alerts": {
            "bruteforce": detect_bruteforce(events, args.window_minutes, args.bf_threshold),
            "password_spray": detect_password_spray(events, args.window_minutes, args.spray_users),
            "user_targeting": detect_user_targeting(events, args.window_minutes, args.user_threshold),
        },
    }

    if args.json_out:
        print(json.dumps(report, indent=2))
        return 0

    # Pretty-ish text output
    s = report["summary"]
    print("=== Security Log Analyzer Report ===")
    print(f"Time range: {s['first_ts']}  ->  {s['last_ts']}")
    print(f"Events: {s['total_events']}  (OK: {s['auth_ok']}, FAIL: {s['auth_fail']})")
    print(f"Unique users: {s['unique_users']} | Unique IPs: {s['unique_ips']}")
    print()

    any_alerts = False
    for category, items in report["alerts"].items():
        if not items:
            continue
        any_alerts = True
        print(f"--- {category.upper()} ({len(items)}) ---")
        for a in items[:20]:
            if a["type"] == "bruteforce":
                print(f"[BRUTEFORCE] ip={a['ip']} failures={a['failures']} window={a['window_start']}..{a['window_end']}")
            elif a["type"] == "password_spray":
                print(f"[SPRAY] ip={a['ip']} users={a['unique_users_targeted']} window={a['window_start']}..{a['window_end']}")
                print(f"        sample_users={a['sample_users']}")
            elif a["type"] == "user_targeting":
                print(f"[TARGETING] user={a['user']} failures={a['failures']} unique_ips={a['unique_ips']} window={a['window_start']}..{a['window_end']}")
        print()

    if not any_alerts:
        print("No alerts triggered with current thresholds.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
