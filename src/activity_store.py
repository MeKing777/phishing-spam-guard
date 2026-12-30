"""Local activity totals and domain-only site history; never store full URLs or content."""
from __future__ import annotations

import re
import sqlite3
from contextlib import contextmanager
from datetime import date, datetime
from pathlib import Path
from typing import Mapping


DB_PATH = Path(__file__).resolve().parents[1] / "data" / "alerter_activity.sqlite3"
ACTIVITY_TYPES = {
    "emails_scanned", "phishing_emails_flagged", "spam_emails_flagged", "high_risk_emails",
    "urls_scanned", "risky_urls_flagged", "ad_slots_hidden", "ad_popups_blocked",
    "deceptive_popups_blocked", "redirects_reversed", "user_overrides",
    "emails_moved_to_spam", "emails_moved_to_trash",
    "site_visits", "risky_sites_flagged", "phishing_sites_flagged", "risky_links_found",
    "phishing_links_found", "overlays_hidden", "overlays_restored",
}
SITE_ACTIVITY_TYPES = {
    "site_visits", "ad_slots_hidden", "ad_popups_blocked", "deceptive_popups_blocked",
    "redirects_reversed", "user_overrides", "risky_sites_flagged", "phishing_sites_flagged",
    "risky_links_found", "phishing_links_found", "overlays_hidden", "overlays_restored",
}
SITE_PATTERN = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.I)


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH, timeout=10)
    connection.execute("PRAGMA busy_timeout = 10000")
    connection.execute(
        "CREATE TABLE IF NOT EXISTS daily_totals (day TEXT NOT NULL, kind TEXT NOT NULL, count INTEGER NOT NULL, PRIMARY KEY(day, kind))"
    )
    connection.execute(
        "CREATE TABLE IF NOT EXISTS lifetime_totals (kind TEXT PRIMARY KEY, count INTEGER NOT NULL)"
    )
    connection.execute(
        "CREATE TABLE IF NOT EXISTS site_daily_totals (day TEXT NOT NULL, site TEXT NOT NULL, kind TEXT NOT NULL, count INTEGER NOT NULL, PRIMARY KEY(day, site, kind))"
    )
    return connection


@contextmanager
def _database():
    connection = _connect()
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def record_activity(counts: Mapping[str, object], *, day: date | None = None) -> None:
    """Increment allowlisted daily and lifetime aggregates in one transaction."""
    if not isinstance(counts, Mapping):
        return
    today = (day or datetime.now().date()).isoformat()
    increments: list[tuple[str, int]] = []
    for kind, raw_count in counts.items():
        if kind not in ACTIVITY_TYPES:
            continue
        try:
            count = int(raw_count)
        except (TypeError, ValueError, OverflowError):
            continue
        if count > 0:
            increments.append((kind, min(count, 10000)))
    if not increments:
        return
    with _database() as connection:
        for kind, count in increments:
            connection.execute(
                "INSERT INTO daily_totals(day, kind, count) VALUES (?, ?, ?) "
                "ON CONFLICT(day, kind) DO UPDATE SET count = MIN(1000000000, count + excluded.count)",
                (today, kind, count),
            )
            connection.execute(
                "INSERT INTO lifetime_totals(kind, count) VALUES (?, ?) "
                "ON CONFLICT(kind) DO UPDATE SET count = MIN(1000000000, count + excluded.count)",
                (kind, count),
            )
        cutoff = (day or datetime.now().date()).toordinal() - 89
        cutoff_day = date.fromordinal(max(1, cutoff)).isoformat()
        connection.execute("DELETE FROM daily_totals WHERE day < ?", (cutoff_day,))
        connection.execute("DELETE FROM site_daily_totals WHERE day < ?", (cutoff_day,))


def record_site_activity(site: str, counts: Mapping[str, object], *, day: date | None = None) -> None:
    """Store allowlisted domain-only activity for the last 90 days."""
    normalized = str(site or "").strip().lower().rstrip(".")
    if not SITE_PATTERN.fullmatch(normalized) or not isinstance(counts, Mapping):
        return
    today = (day or datetime.now().date()).isoformat()
    increments: list[tuple[str, int]] = []
    for kind, raw_count in counts.items():
        if kind not in SITE_ACTIVITY_TYPES:
            continue
        try:
            count = int(raw_count)
        except (TypeError, ValueError, OverflowError):
            continue
        if count > 0:
            increments.append((kind, min(count, 10000)))
    if not increments:
        return
    with _database() as connection:
        for kind, count in increments:
            connection.execute(
                "INSERT INTO site_daily_totals(day, site, kind, count) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(day, site, kind) DO UPDATE SET count = MIN(1000000000, count + excluded.count)",
                (today, normalized, kind, count),
            )
        cutoff = (day or datetime.now().date()).toordinal() - 89
        cutoff_day = date.fromordinal(max(1, cutoff)).isoformat()
        connection.execute("DELETE FROM site_daily_totals WHERE day < ?", (cutoff_day,))
        connection.execute(
            "DELETE FROM site_daily_totals WHERE site NOT IN ("
            "SELECT site FROM site_daily_totals GROUP BY site ORDER BY MAX(day) DESC, site LIMIT 300)"
        )


def read_activity() -> dict:
    """Return compact per-day and lifetime totals, excluding individual events."""
    try:
        with _database() as connection:
            days: dict[str, dict[str, int]] = {}
            for day, kind, count in connection.execute(
                "SELECT day, kind, count FROM daily_totals ORDER BY day, kind"
            ):
                days.setdefault(day, {})[kind] = int(count)
            lifetime = {kind: int(count) for kind, count in connection.execute(
                "SELECT kind, count FROM lifetime_totals ORDER BY kind"
            )}
            site_days: dict[str, dict[str, dict[str, int]]] = {}
            for day, site, kind, count in connection.execute(
                "SELECT day, site, kind, count FROM site_daily_totals ORDER BY day DESC, site, kind"
            ):
                site_days.setdefault(day, {}).setdefault(site, {})[kind] = int(count)
    except sqlite3.Error:
        return {"days": {}, "lifetime": {}, "site_days": {}}
    return {"days": days, "lifetime": lifetime, "site_days": site_days}


def clear_activity() -> None:
    with _database() as connection:
        connection.execute("DELETE FROM daily_totals")
        connection.execute("DELETE FROM lifetime_totals")
        connection.execute("DELETE FROM site_daily_totals")
