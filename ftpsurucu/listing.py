from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone


_MONTHS = {
    "jan": 1,
    "feb": 2,
    "mar": 3,
    "apr": 4,
    "may": 5,
    "jun": 6,
    "jul": 7,
    "aug": 8,
    "sep": 9,
    "oct": 10,
    "nov": 11,
    "dec": 12,
    "oca": 1,
    "şub": 2,
    "sub": 2,
    "nis": 4,
    "haz": 6,
    "tem": 7,
    "ağu": 8,
    "agu": 8,
    "eyl": 9,
    "eki": 10,
    "kas": 11,
    "ara": 12,
}

_UNIX = re.compile(
    r"^([bcdlps-])([rwxSsTt-]{9})[@.+]?\s+"
    r"\d+\s+\S+\s+\S+\s+"
    r"(\d+)\s+"
    r"(\S{3})\s+"
    r"(\d{1,2})\s+"
    r"(\d{1,2}:\d{2}|\d{4})\s+"
    r"(.+)$"
)

_DOS = re.compile(
    r"^(\d{2})-(\d{2})-(\d{2,4})\s+"
    r"(\d{1,2}):(\d{2})(AM|PM)?\s+"
    r"(<DIR>|\d+)\s+"
    r"(.+)$",
    re.IGNORECASE,
)


def parse_list_line(line: str, now: datetime | None = None) -> dict | None:
    text = line.rstrip("\r\n")
    if not text or text.lower().startswith("total "):
        return None
    unix = _UNIX.match(text)
    if unix:
        return _parse_unix(unix, now or datetime.now())
    dos = _DOS.match(text)
    if dos:
        return _parse_dos(dos)
    return None


def parse_list(text: str, now: datetime | None = None) -> list[dict]:
    entries = []
    for line in text.splitlines():
        item = parse_list_line(line, now)
        if item and item["name"] not in (".", ".."):
            entries.append(item)
    return entries


def _parse_unix(match: re.Match, now: datetime) -> dict | None:
    kind, _perms, size, month_name, day, stamp, name = match.groups()
    if kind == "l" and " -> " in name:
        name = name.split(" -> ", 1)[0]
    month = _MONTHS.get(month_name.lower())
    if month is None or not name or name in (".", ".."):
        return None
    hour = 0
    minute = 0
    if ":" in stamp:
        hour_text, minute_text = stamp.split(":", 1)
        hour = int(hour_text)
        minute = int(minute_text)
        year = now.year
        moment = datetime(year, month, int(day), hour, minute)
        if moment - now > timedelta(days=1):
            moment = moment.replace(year=year - 1)
    else:
        moment = datetime(int(stamp), month, int(day), 0, 0)
    return {
        "name": name,
        "is_dir": kind == "d",
        "size": int(size),
        "mtime": moment.replace(tzinfo=now.tzinfo) if now.tzinfo else moment,
    }


def _parse_dos(match: re.Match) -> dict | None:
    month, day, year, hour, minute, ampm, size, name = match.groups()
    if not name or name in (".", ".."):
        return None
    year_number = int(year)
    if year_number < 100:
        year_number += 2000 if year_number < 80 else 1900
    hour_number = int(hour)
    if ampm:
        hour_number %= 12
        if ampm.upper() == "PM":
            hour_number += 12
    moment = datetime(year_number, int(month), int(day), hour_number, int(minute), tzinfo=timezone.utc)
    is_dir = size.upper() == "<DIR>"
    return {
        "name": name,
        "is_dir": is_dir,
        "size": 0 if is_dir else int(size),
        "mtime": moment,
    }


def parse_mlsd_modify(value: str) -> datetime | None:
    digits = value.strip()
    if len(digits) < 14 or not digits[:14].isdigit():
        return None
    return datetime.strptime(digits[:14], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
