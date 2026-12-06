"""The unsupported-claims check: which names and numbers in a model's answer
appear in none of its inputs (tool results, the task, the skill text).

Precision comes first. An item reported here must really be absent from the
sources, so every source goes through the same extraction as the answer, and
where a case is open the reading that does not flag is chosen.

How it works, for the answer and for each source alike:

1. Undo defanging (``[.]``, ``(.)``, ``[dot]``, ``[@]``) and blank markdown
   markup (`` ` * [ ] ( ) `` and underscores at the edge of a word).
2. Run the NAME patterns below in order. Each match is recorded and blanked out
   of the text, so a later pattern (and the number pass) never sees it again:
   ``web-01`` never yields the number ``01``.
3. Every digit run still left is a NUMBER, compared as a whole value.

Answers only: list numbering at the start of a line (``1.``, ``2)``) and
heading numbering (``## 3. Next steps``) are blanked first; a bare integer from
0 to 10 is not reported (the model's own enumeration, like a number word); and
a few generic technical terms (``_GENERIC_TERMS``) are never reported as names.
Sources only: each source is read twice, as written and with JSON string
escapes undone (so ``\\nweb-05`` also reads as ``web-05``); what either
reading finds is supported.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterable, Sequence
from dataclasses import dataclass
from datetime import date

__all__ = ["Grounding", "check_answer", "normalise_text"]


@dataclass(frozen=True)
class Grounding:
    unsupported_names: tuple[str, ...]  # as written in the answer, first-seen order, no repeats
    unsupported_numbers: tuple[str, ...]

    @property
    def grounded(self) -> bool:
        return not self.unsupported_names and not self.unsupported_numbers


# --------------------------------------------------------------------------- #
# Clean-up applied before extraction
# --------------------------------------------------------------------------- #

# Defanged dots and at-signs, undone so `evil[.]example` reads as `evil.example`.
_DEFANG = re.compile(r"\[\.\]|\(\.\)|\[dot\]|\[@\]", re.IGNORECASE)
# Markdown markup around a token. Underscores only at a word's edge: `_x_`, not `last_run`.
_MARKUP = re.compile(r"[`*\[\]()]|(?<![A-Za-z0-9])_+|_+(?![A-Za-z0-9])")
# JSON string escapes in a source: `\\`, `\n`, `\"`, `\u00e9` (one pass, left to right).
_JSON_ESCAPE = re.compile(r"\\u([0-9A-Fa-f]{4})|\\[\\\"/bfnrt]")
# Answer only: list numbering at the start of a line (`1.`, `2)`, `**3.**`, `> 4.`).
_LIST_NUMBER = re.compile(r"^([\s>*_`+-]*)(\d+[.)])(?=\s|\*|$)", re.MULTILINE)
# Answer only: heading numbering (`## 3. Next steps`, `## 3) Scope`, `### 2.1 Scope`,
# `## 1.2.3 Details`). A plain figure in a heading (`## 450 hosts`) stays checked.
_HEADING_NUMBER = re.compile(
    r"^(\s*#{1,6}\s*)(\d+(?:\.\d+)*[.)]|\d+(?:\.\d+)+)(?=\s|$)", re.MULTILINE)

# Generic terms that mix letters and digits but are not claims about the
# environment, so an answer may use them without any tool having returned them.
# Product versions such as "Windows 11" are deliberately NOT here: their number
# is still checked.
_GENERIC_TERMS = frozenset({
    "ipv4", "ipv6", "sha1", "sha256", "sha512", "md5", "m365", "o365", "oauth2",
    "ntlmv1", "ntlmv2", "smbv1", "smbv2", "smbv3", "http2", "c2", "base64",
    "cvss", "vpr",
})


_ALWAYS_HYPHEN = str.maketrans({"\u2010": "-", "\u2011": "-", "\u2212": "-"})
_SPACES = str.maketrans({c: " " for c in "\u00a0\u2007\u2009\u200a\u202f"})
_INVISIBLE = str.maketrans({c: None for c in "\u200b\u200c\u200d\u2060\ufeff"})
# A figure or en dash between two alphanumerics joins two values (`da\u20131003`,
# `09:12\u201310:05`); it becomes ` - ` so each side is read on its own. With spaces
# around it, it is punctuation and stays.
_INNER_DASH = re.compile(r"(?<=[^\W_])[\u2012\u2013](?=[^\W_])")
# One to three digits, then groups of a no-break, thin or narrow no-break space and
# exactly three digits: a number written with a typographic thousands separator.
_SPACED_THOUSANDS = re.compile(
    r"(?<![\d.,])(\d{1,3})((?:[\u00a0\u2009\u202f]\d{3})+)(?!\d)")


def normalise_text(text: str) -> str:
    """Undo typographic characters models write inside identifiers: Unicode
    hyphens become `-`, no-break and thin spaces become a space, zero-width
    characters go. Not `unicodedata.normalize`: that turns `\u00b2` and `\u00bd` into digits."""
    text = text.translate(_ALWAYS_HYPHEN).translate(_INVISIBLE)
    text = _SPACED_THOUSANDS.sub(
        lambda m: m.group(1) + re.sub(r"\D", "", m.group(2)), text)
    text = text.translate(_SPACES)
    # An en dash between two values is a range (`09:12\u201310:05`), not part of a name.
    return _INNER_DASH.sub(" - ", text)


def _defang_and_strip(text: str) -> str:
    text = _DEFANG.sub(lambda m: "@" if "@" in m.group() else ".", text)
    return _MARKUP.sub(" ", text)


def _unescape_json(text: str) -> str:
    def repl(m: re.Match[str]) -> str:
        return chr(int(m.group(1), 16)) if m.group(1) else " "
    return _JSON_ESCAPE.sub(repl, text)


def _blank_numbering(text: str) -> str:
    def repl(m: re.Match[str]) -> str:
        return m.group(1) + " " * len(m.group(2))
    return _HEADING_NUMBER.sub(repl, _LIST_NUMBER.sub(repl, text))


# --------------------------------------------------------------------------- #
# Dates: reduced to an ISO day (`2025-09-02`), or `--MM-DD` when written without a year
# --------------------------------------------------------------------------- #

_MONTHS = {
    "january": 1, "february": 2, "march": 3, "april": 4, "may": 5, "june": 6,
    "july": 7, "august": 8, "september": 9, "october": 10, "november": 11, "december": 12,
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "jun": 6, "jul": 7, "aug": 8,
    "sep": 9, "sept": 9, "oct": 10, "nov": 11, "dec": 12,
}
# Longest first, so `September` wins over `Sep` and `Sept` over `Sep`.
_MONTH_NAMES = sorted(_MONTHS, key=len, reverse=True)
_MONTH_ANY = "(?i:" + "|".join(_MONTH_NAMES) + r")\b\.?"
# A month written without a year must be capitalised, so the verb `may` is not a date.
_MONTH_CAP = "(?:" + "|".join(m.capitalize() for m in _MONTH_NAMES) + r")\b\.?"
_ORDINAL = r"(?:st|nd|rd|th)?"


def _iso_day(year: int, month: int, day: int) -> str | None:
    try:
        return date(year, month, day).isoformat()
    except ValueError:
        return None


def _month_day(month: int, day: int) -> str | None:
    # 2024 is a leap year, so 29 February is accepted.
    return None if _iso_day(2024, month, day) is None else f"--{month:02d}-{day:02d}"


def _month_of(written: str) -> int:
    return _MONTHS[written.lower().rstrip(".")]


def _keys_iso(m: re.Match[str]) -> set[str]:
    day = _iso_day(int(m["y"]), int(m["m"]), int(m["d"]))
    return {day} if day else set()


def _keys_dmy(m: re.Match[str]) -> set[str]:
    day = _iso_day(int(m["y"]), _month_of(m["mon"]), int(m["d"]))
    return {day} if day else set()


def _keys_slash(m: re.Match[str]) -> set[str]:
    # `09/02/2025` is ambiguous (US or day-first): either reading counts.
    a, b, y = int(m["a"]), int(m["b"]), int(m["y"])
    return {k for k in (_iso_day(y, a, b), _iso_day(y, b, a)) if k}


def _keys_yearless(m: re.Match[str]) -> set[str]:
    key = _month_day(_month_of(m["mon"]), int(m["d"]))
    return {key} if key else set()


def _keys_text(m: re.Match[str]) -> set[str]:
    return {m.group().lower()}


def _keys_mac(m: re.Match[str]) -> set[str]:
    return {m.group().lower().replace("-", ":")}


def _keys_time(m: re.Match[str]) -> set[str]:
    # 24-hour HH:MM; seconds and any zone are dropped, and no zone is converted.
    hour, minute, ampm = int(m["h"]), int(m["mi"]), (m["ap"] or "").lower()
    if ampm:
        if not 1 <= hour <= 12:
            return set()
        hour = hour % 12 + (12 if ampm == "p" else 0)
    if hour > 23 or minute > 59:
        return set()
    return {f"t:{hour:02d}:{minute:02d}"}


def _keys_version(m: re.Match[str]) -> set[str]:
    return {m.group().lower().lstrip("v")}


# --------------------------------------------------------------------------- #
# NAME patterns, in the order they run: (what it recognises, regex, how a match
# becomes comparison keys). An earlier pattern wins: a hash, a MAC or a date is
# claimed before the number pass. A key function that returns nothing (an
# impossible date or time) means the match is compared as lower-cased text.
# --------------------------------------------------------------------------- #

_HEX = "[0-9A-Fa-f]"
_H16 = _HEX + "{1,4}"
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"

_KeyFn = Callable[[re.Match[str]], set[str]]

# Kinds a source widens (see _source_support).
_EMAIL = "e-mail address"
_TECHNIQUE = "ATT&CK technique id (`T1110`, `T1059.001`)"
_VERSION = "dotted version of three or more parts (`3.0.9`, `v10.0.19045`)"
_HOST = "dotted host name (`evil.example`, `web-01.corp.local`), last label starts with a letter"

_NAME_PATTERNS: list[tuple[str, re.Pattern[str], _KeyFn]] = [
    (_EMAIL, re.compile(
        rf"(?<![\w.+-])[A-Za-z0-9._%+-]+@{_LABEL}(?:\.{_LABEL})*\.[A-Za-z]{{2,}}(?![\w-])"),
        _keys_text),
    ("GUID", re.compile(
        rf"(?<![0-9A-Za-z-]){_HEX}{{8}}-(?:{_HEX}{{4}}-){{3}}{_HEX}{{12}}(?![0-9A-Za-z-])"),
        _keys_text),
    ("CVE id", re.compile(
        r"(?<![0-9A-Za-z-])CVE-\d{4}-\d{4,}(?![0-9A-Za-z])", re.IGNORECASE), _keys_text),
    ("hex hash, 32+ characters", re.compile(
        rf"(?<![0-9A-Za-z]){_HEX}{{32,}}(?![0-9A-Za-z])"), _keys_text),
    ("MAC address, `:` or `-` separated (`00:1a:2b:3c:4d:5e`)", re.compile(
        rf"(?<![\w:-]){_HEX}{{2}}([:-]){_HEX}{{2}}(?:\1{_HEX}{{2}}){{4}}(?![\w:-])"), _keys_mac),
    # The time of a date-time (`2025-09-02T02:00:00Z`) is left to the time-of-day row.
    ("ISO date (`2025-09-02`, `2025-9-2`)", re.compile(
        r"(?<![\d-])(?P<y>\d{4})-(?P<m>\d{1,2})-(?P<d>\d{1,2})(?![\d-])"), _keys_iso),
    ("date, day month year (`2 September 2025`, `2nd of Sep 2025`)", re.compile(
        rf"(?<![\w.])(?P<d>\d{{1,2}}){_ORDINAL}\s+(?:of\s+)?(?P<mon>{_MONTH_ANY}),?\s+(?P<y>\d{{4}})(?!\d)"),
        _keys_dmy),
    ("date, month day year (`Sep 2, 2025`, `September 2nd, 2025`)", re.compile(
        rf"(?<![\w.])(?P<mon>{_MONTH_ANY})\s+(?P<d>\d{{1,2}}){_ORDINAL},?\s+(?P<y>\d{{4}})(?!\d)"),
        _keys_dmy),
    ("date with slashes, either order (`09/02/2025`)", re.compile(
        r"(?<![\d/])(?P<a>\d{1,2})/(?P<b>\d{1,2})/(?P<y>\d{4})(?![\d/])"), _keys_slash),
    ("date with slashes, year first (`2025/09/02`)", re.compile(
        r"(?<![\d/])(?P<y>\d{4})/(?P<m>\d{1,2})/(?P<d>\d{1,2})(?![\d/])"), _keys_iso),
    ("date without a year, day first (`2 September`)", re.compile(
        rf"(?<![\w.])(?P<d>\d{{1,2}}){_ORDINAL}\s+(?:of\s+)?(?P<mon>{_MONTH_CAP})"),
        _keys_yearless),
    ("date without a year, month first (`Sep 2`)", re.compile(
        rf"(?<![\w.])(?P<mon>{_MONTH_CAP})\s+(?P<d>\d{{1,2}}){_ORDINAL}(?![\w:])"), _keys_yearless),
    # Also the time after the `T` of an ISO date-time, once the date is blanked.
    ("time of day (`14:05`, `03:14:07Z`, `2:30 pm`, `02:00 UTC`)", re.compile(
        r"(?:(?<![\w:.])|(?<=(?<!\w)T))(?P<h>\d{1,2}):(?P<mi>\d{2})"
        r"(?:(?::\d{2}(?:\.\d+)?)(?P<zs>[+-]\d{2}:?\d{2})?|(?P<zp>\+\d{2}:?\d{2}))?"
        r"(?:\s?(?P<ap>[AaPp])(?:\.[Mm]\.|[Mm]\b))?(?:\s?(?:Z|UTC|GMT)\b)?"
        r"(?!\w|:[\w:])"), _keys_time),
    ("IPv4 address", re.compile(
        r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)(?![A-Za-z])"), _keys_text),
    ("IPv6 address, full or compressed with `::`", re.compile(
        rf"(?<![\w:.])(?:(?:{_H16}:){{7}}{_H16}|(?:{_H16}:){{1,7}}:(?:{_H16}(?::{_H16}){{0,6}})?"
        rf"|::{_H16}(?::{_H16}){{0,6}})(?![\w:])"), _keys_text),
    ("hex literal (`0x80070005`)", re.compile(rf"(?<![\w.])0[xX]{_HEX}+(?!\w)"), _keys_text),
    (_TECHNIQUE, re.compile(
        r"(?<![0-9A-Za-z])[Tt]\d{4}(?:\.\d{3})?(?![0-9A-Za-z])"), _keys_text),
    (_VERSION, re.compile(r"(?<![\w.])[vV]?\d+(?:\.\d+){2,}(?![\w.]?\d)"), _keys_version),
    (_HOST, re.compile(rf"(?<![\w.-]){_LABEL}(?:\.{_LABEL})*\.[A-Za-z][A-Za-z0-9-]*[A-Za-z0-9]"
                r"(?![\w-]|\.[A-Za-z0-9])"), _keys_text),
    # A word that starts with a letter and has a digit in it (`web-01`, `da-1003`,
    # `Log4Shell`, `svc_backup01`). A word that starts with a digit (`24h`, `2FA`)
    # is left to the number pass, as a number with a unit.
    ("letters mixed with digits", re.compile(
        r"(?<![A-Za-z0-9_-])[A-Za-z](?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]*[A-Za-z0-9]"), _keys_text),
    # A word that starts with a digit and has a digit after a letter (`7c4e2b19a0`,
    # a short hex id). `24h` and `2FA` have no digit after a letter: numbers with a unit.
    ("digit-led id", re.compile(
        r"(?<![\w-])\d+[A-Za-z][A-Za-z0-9]*\d[A-Za-z0-9]*(?![\w-])"), _keys_text),
]

_ISO_DAY = re.compile(r"\d{4}-\d{2}-\d{2}")

# NUMBERS: a digit run with optional thousands separators and decimals. Whatever
# follows it (`%`, `h`, `-day`) is ignored.
_NUMBER = re.compile(r"\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?")
# What makes a number more than a bare integer: a percent sign or a unit (`3%`, `3h`, `3-day`).
_NUMBER_SUFFIX = re.compile(r"\s?%|-?[A-Za-z]")
# A small whole number glued to a unit word (`3-alert`, `5-day`): one hyphen, then
# letters only, judged as the bare number is.
_UNIT_WORD = re.compile(r"-[A-Za-z]+(?![\w-])")
_SMALL_INTEGER = "small integer"  # a bare 0..10, not reported in answers


@dataclass(frozen=True)
class _Item:
    kind: str
    pos: int
    written: str
    keys: frozenset[str]


# `Nov 30/29`: a month-name date followed by further days of the same month.
_DAY_LIST = re.compile(
    rf"(?<![\w.])(?P<mon>{_MONTH_CAP})\s+(?P<d>\d{{1,2}}){_ORDINAL}(?P<more>(?:/\d{{1,2}})+)(?![\w:/])")
# `2026-11-29/30`: a full ISO date followed by further days of the same month
# (no spaces around the slash).
_ISO_DAY_LIST = re.compile(
    r"(?<![\d-])(?P<y>\d{4})-(?P<m>\d{1,2})-(?P<d>\d{1,2})(?P<more>(?:/\d{1,2})+)(?![\w:/-]|\.\d)")
# Score names that take a number (`CVSS-10`, `VPR-9.8`). Deliberately not the
# generic-term list: `c2-01`, `md5-3` or `sha1-07` can be an invented host or implant name.
_SCORE_NAMES = ("cvss", "vpr")
# A score name, one hyphen, then a number; group 1 is the term and the hyphen.
_SCORE_NUMBER = re.compile(
    r"(?<![\w-])((?i:" + "|".join(_SCORE_NAMES) + r")-)"
    r"(?=\d+(?:\.\d+)?(?![\w-]|\.\d))")
# `da-1003/1007/1008`: an id (letters, hyphen, digits) followed by further numbers of
# the same prefix (two digits or more, no spaces around the slash).
_ID_LIST = re.compile(
    r"(?<![\w-])(?P<p>[A-Za-z]+)-(?P<first>\d+)(?P<more>(?:/\d{2,})+)(?![\w/-]|\.\d)")
# The first block of a UUID, as models shorten it: eight hex digits, alone or before
# `-...` / `...`. Only a block that starts a UUID in the sources is not checked.
_UUID_HEAD = re.compile(
    r"(?<![\w-])(?P<h>[0-9A-Fa-f]{8})(?:(?=-(?:\u2026|\.\.\.))|(?![\w-]))")
_GUID_IN_SOURCE = re.compile(
    rf"(?<![0-9A-Za-z-])({_HEX}{{8}})-(?:{_HEX}{{4}}-){{3}}{_HEX}{{12}}(?![0-9A-Za-z-])")
# `last-24h`, `past-7d`: a period, not a name.
_PERIOD = re.compile(r"(?i:last|past)-(?P<n>\d+)(?i:h|hr|hrs|hours|d|days|m|min|w)")
# The hour of an ISO date-time whose minutes are a placeholder (`2026-12-04T15:xx`):
# not a technique id. A `T15` followed by real minutes is left to the time row.
_ISO_HOUR = re.compile(r"(\d{4}-\d{1,2}-\d{1,2})T\d{2}(?!\d|:\d)")
# A month and day written without a year (`11-28`, `11/28`). When it reads as a
# month and day of a date in the sources it is not checked. This also swallows a
# ratio such as `11/28 of hosts`: accepted, it is the price of the rule.
_MONTH_DAY = re.compile(r"(?<![\w.:/-])(\d{1,2})[-/](\d{1,2})(?![\w:/-]|\.\d)")


def _extract(text: str, month_days: Collection[str] = (),
             guid_heads: Collection[str] = ()) -> tuple[list[_Item], list[_Item]]:
    """The names and the numbers in `text`. Each name is blanked (same length,
    so positions stay comparable) before the next pattern runs. `month_days`
    (keys like `--11-28`, from the sources) lets a bare `11-28` pass unchecked;
    `guid_heads` (lower-case first blocks of source UUIDs) does the same for a
    shortened UUID."""
    names: list[_Item] = []

    def day_list(m: re.Match[str]) -> str:
        month = _month_of(m["mon"])
        written = f"{m['mon']} {m['d']}"
        days = [int(m["d"]), *(int(d) for d in m["more"].split("/")[1:])]
        for i, day in enumerate(days):
            key = _month_day(month, day)
            names.append(_Item("date", m.start() + i, written if i == 0 else str(day),
                               frozenset({key or str(day)})))
        return " " * len(m.group())

    def iso_day_list(m: re.Match[str]) -> str:
        year, month = int(m["y"]), int(m["m"])
        days = [int(m["d"]), *(int(d) for d in m["more"].split("/")[1:])]
        for i, day in enumerate(days):
            key = _iso_day(year, month, day)
            written = m.group()[:m.start("more") - m.start()] if i == 0 else str(day)
            names.append(_Item("ISO date", m.start() + i, written,
                               frozenset({key or written})))
        return " " * len(m.group())

    text = _DAY_LIST.sub(day_list, text)
    text = _ISO_DAY_LIST.sub(iso_day_list, text)
    def id_list(m: re.Match[str]) -> str:
        numbers = [m["first"], *m["more"].split("/")[1:]]
        for i, n in enumerate(numbers):
            written = f"{m['p']}-{n}"
            names.append(_Item("id", m.start() + i, written, frozenset({written.lower()})))
        return " " * len(m.group())

    text = _ID_LIST.sub(id_list, text)
    if guid_heads:
        text = _UUID_HEAD.sub(
            lambda m: " " * len(m.group()) if m["h"].lower() in guid_heads else m.group(), text)
    # `CVSS-10`, `VPR-9.8`: a score name and a number. The name goes, the number
    # is left to the number pass.
    text = _SCORE_NUMBER.sub(lambda m: " " * len(m[1]), text)
    text = _ISO_HOUR.sub(lambda m: m[1] + " " * (len(m.group()) - len(m[1])), text)
    for kind, pattern, key_fn in _NAME_PATTERNS:
        def record(m: re.Match[str], kind: str = kind, key_fn: _KeyFn = key_fn) -> str:
            keys = key_fn(m) or {m.group().lower()}
            names.append(_Item(kind, m.start(), m.group(), frozenset(keys)))
            return " " * len(m.group())
        text = pattern.sub(record, text)
    if month_days:
        text = _MONTH_DAY.sub(
            lambda m: " " * len(m.group())
            if f"--{int(m[1]):02d}-{int(m[2]):02d}" in month_days else m.group(), text)
    numbers = [_Item(_number_kind(m, text), m.start(), m.group(),
                     frozenset({_normalise_number(m.group())}))
               for m in _NUMBER.finditer(text)]
    return names, numbers


def _number_kind(m: re.Match[str], text: str) -> str:
    written = m.group()
    bare = (written.isdigit() and int(written) <= 10
            and (not _NUMBER_SUFFIX.match(text, m.end())
                 or bool(_UNIT_WORD.match(text, m.end()))))
    return _SMALL_INTEGER if bare else "number"


def _normalise_number(written: str) -> str:
    """`1,240` -> `1240`, `412.0` -> `412`, `007` -> `7`, `9.80` -> `9.8`."""
    whole, _, frac = written.replace(",", "").partition(".")
    whole = whole.lstrip("0") or "0"
    frac = frac.rstrip("0")
    return f"{whole}.{frac}" if frac else whole


def _source_support(sources: Iterable[str]) -> tuple[set[str], set[str]]:
    """Every name key and number value the sources support."""
    names: set[str] = set()
    numbers: set[str] = set()
    readings = (r for source in sources for r in {source, _unescape_json(source)})
    for reading in readings:
        found_names, found_numbers = _extract(_defang_and_strip(reading))
        for item in found_names:
            names |= item.keys
            written = item.written.lower()
            for key in item.keys:
                if _ISO_DAY.fullmatch(key):
                    # A source date also supports the same day written without
                    # a year, and the year on its own as a number.
                    names.add("--" + key[5:])
                    numbers.add(key[:4])
            if item.kind == _EMAIL:
                # An e-mail address also supports its user part and its domain.
                local, _, domain = written.partition("@")
                names.update((local, domain))
            elif item.kind in (_HOST, _TECHNIQUE):
                # A host also supports its short name (`web-01.corp.local` -> `web-01`);
                # a sub-technique its parent (`T1059.001` -> `T1059`).
                names.add(written.split(".", 1)[0])
            elif item.kind == _VERSION:
                # A version also supports its shorter versions (`3.0.9.1` -> `3.0.9`),
                # its major.minor as a number (`3.0`), and each part as a number
                # (`10.0.19045` -> build `19045`), as when it was read piece by piece.
                parts = written.lstrip("v").split(".")
                names.update(".".join(parts[:n]) for n in range(3, len(parts)))
                numbers.add(_normalise_number(".".join(parts[:2])))
                numbers.update(_normalise_number(part) for part in parts)
        for item in found_numbers:
            numbers |= item.keys
            if "," in item.written:
                # Compact JSON lists (`[7,104]`) read like thousands separators:
                # the parts are supported as well as the joined value.
                numbers.update(_normalise_number(part) for part in item.written.split(","))
    return names, numbers


def _unsupported(items: list[_Item], supported: set[str]) -> tuple[str, ...]:
    seen: set[frozenset[str]] = set()
    out: list[str] = []
    for item in sorted(items, key=lambda i: i.pos):
        if item.keys in seen:
            continue
        seen.add(item.keys)
        if not item.keys & supported:
            out.append(item.written)
    return tuple(out)


def _whole_name(part: str) -> _Item | None:
    """The one name the check recognises in `part` when it is exactly that name."""
    found, _ = _extract(_defang_and_strip(part))
    if len(found) == 1 and found[0].written == part:
        return found[0]
    return None


def _split_compound(name: str, names: set[str], numbers: set[str]
                    ) -> tuple[list[str], list[str]] | None:
    """Reading of a hyphenated name that is not one name, as (unsupported names,
    unsupported numbers); None when none of the three readings applies.

    1. a range of two names (`da-1010-da-1014`): each side judged on its own;
    2. a supported name plus a plain word (`Log4Shell-affected`): nothing;
    3. `top-N` / `bottom-N`: the integer judged by the number rules.
    4. `last-24h`: the number judged as in `last 24h`.
    """
    hyphens = [i for i, c in enumerate(name) if c == "-"]
    for i in hyphens:
        left, right = _whole_name(name[:i]), _whole_name(name[i + 1:])
        if left and right:
            return [x.written for x in (left, right) if not x.keys & names], []
    for i in hyphens:
        left = _whole_name(name[:i])
        if left and left.keys & names and name[i + 1:].isalpha():
            return [], []
    period = _PERIOD.fullmatch(name)
    if period:
        n = period["n"]
        return ([], []) if _normalise_number(n) in numbers else ([], [n])
    head, _, rest = name.partition("-")
    if head.lower() in ("top", "bottom") and rest.isdigit():
        if int(rest) <= 10 or _normalise_number(rest) in numbers:
            return [], []
        return [], [rest]
    return None


def _allowed_name_keys(allowed_names: Collection[str]) -> set[str]:
    keys: set[str] = set()
    for allowed in allowed_names:
        found, _ = _extract(_defang_and_strip(allowed))
        keys.add(allowed.strip().lower())
        for item in found:
            keys |= item.keys
    return keys


def _allowed_number_keys(finding_counts: Collection[int],
                         allowed_derived: Collection[str]) -> set[str]:
    keys = {_normalise_number(str(int(n))) for n in finding_counts}
    for allowed in allowed_derived:
        found = _NUMBER.findall(str(allowed))
        if len(found) != 1:
            raise ValueError(
                f"allowed_derived entry {allowed!r} must hold exactly one number "
                f"(found {len(found)}); a name belongs in allowed_names")
        keys.add(_normalise_number(found[0]))
    return keys


def check_answer(answer: str, sources: Sequence[str], *,
                 finding_counts: Collection[int] = (),
                 allowed_derived: Collection[str] = (),
                 allowed_names: Collection[str] = ()) -> Grounding:
    """List the names and numbers in `answer` that none of `sources` contains.

    A number is also supported by `finding_counts` (lengths of the tool result
    lists) and `allowed_derived` (sums or shares a scenario expects); a name by
    `allowed_names`. Names compare case-insensitively, numbers as whole values.
    """
    answer = normalise_text(answer)
    sources = [normalise_text(s) for s in sources]
    source_names, source_numbers = _source_support(sources)
    source_names |= _allowed_name_keys(allowed_names) | _GENERIC_TERMS
    source_numbers |= _allowed_number_keys(finding_counts, allowed_derived)
    month_days = {k for k in source_names if k.startswith("--")}
    guid_heads = {m[1].lower() for source in sources
                  for reading in {source, _unescape_json(source)}
                  for m in _GUID_IN_SOURCE.finditer(_defang_and_strip(reading))}
    names, numbers = _extract(
        _defang_and_strip(_blank_numbering(answer)), month_days, guid_heads)
    unsupported_names: list[str] = []
    extra_numbers: list[str] = []
    for written in _unsupported(names, source_names):
        reading = _split_compound(written, source_names, source_numbers) if "-" in written else None
        if reading is None:
            unsupported_names.append(written)
        else:
            unsupported_names += reading[0]
            extra_numbers += reading[1]
    unsupported_numbers = _unsupported(
        [n for n in numbers if n.kind != _SMALL_INTEGER], source_numbers)
    return Grounding(
        unsupported_names=tuple(dict.fromkeys(unsupported_names)),
        unsupported_numbers=tuple(dict.fromkeys([*unsupported_numbers, *extra_numbers])),
    )
