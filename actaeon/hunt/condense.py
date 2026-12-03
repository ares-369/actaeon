"""Shorter tool results for the model, without a model.

The full result is always kept as evidence and in the hunt record; only what the model reads is condensed.

- Field lists: a source can have hundreds of fields. The model gets the time field, a count per field group and
  the fields most likely to matter for this hypothesis, and is told how to list more (``contains``).
- Index lists: daily or monthly indices collapse to one line per name pattern.
- Errors: long error text is cut; the first few hundred characters carry the reason.
- Source health: errors that mean "the data source is down or overloaded" are recognised, so a hunt can stop
  calling that source instead of spending a model call on every retry.
"""

from __future__ import annotations

import json
import re

from ..connectors.untrusted import wrap
from .signals import payload

FIELD_BUDGET = 2500        # characters of field names shown to the model
MAX_FIELDS = 120
ERROR_CHARS = 400
FULL_BYTES = 2_000_000     # what a field or index list may be when read for condensing (never shown in full)

# Words that make a field useful in most hunts (process, identity, network, file, rule context).
_USEFUL = ("name", "user", "process", "command", "cmd", "image", "path", "parent", "ip", "port", "host", "hash",
           "sha", "md5", "url", "domain", "dns", "file", "description", "level", "rule", "id", "action", "event",
           "log", "message", "src", "dst", "dest", "source", "destination", "service", "account", "logon", "status",
           "category", "type", "outcome", "signature", "protocol", "query", "agent", "location", "decoder")
_WORD = re.compile(r"[a-z][a-z0-9]{2,}")
_STOP = {"the", "and", "for", "any", "with", "that", "this", "from", "into", "are", "was", "were", "has", "have",
         "check", "search", "look", "find", "hunt", "activity", "related", "unusual", "suspicious", "signs",
         "indications", "evidence", "possible", "potential", "logs", "alerts", "events", "systems", "across"}
_DATED = re.compile(r"^(.*?)(\d{4}[.\-_]\d{2}(?:[.\-_]\d{2})?)$")
_DOWN = re.compile(r"HTTP (?:429|5\d\d)\b|circuit_breaking|index parts did not answer|recovering or unhealthy|"
                   r"timed out|Connection (?:refused|reset|aborted)|Name or service not known|"
                   r"no time left for this query|service unavailable|temporarily unavailable", re.I)


def terms(text: str) -> set[str]:
    return {w for w in _WORD.findall((text or "").lower()) if w not in _STOP}


def _json(content: str):
    try:
        return json.loads(payload(content))
    except ValueError:
        return None


def _rewrap(connector: str, tool: str, text: str) -> str:
    return wrap(connector, tool, text, len(text.encode()) + 16)["content"]


def is_down(content: str) -> bool:
    """True when an error says the source is unavailable or overloaded (not that the query was wrong)."""
    return bool(_DOWN.search(payload(content)))


def _score(name: str, hyp: set[str]) -> int:
    low = name.lower()
    parts = set(re.split(r"[._\-@]", low))
    s = sum(4 for t in hyp if t in low)
    s += sum(1 for u in _USEFUL if u in parts)
    s -= low.count(".") // 3          # very deep names are rarely the first thing to query
    return s


def fields_view(data: dict, hyp: set[str]) -> str | None:
    f = data.get("fields")
    if not isinstance(f, (list, dict)):
        return None
    names = [str(x) for x in f]
    total = len(names)
    if total <= MAX_FIELDS and len(", ".join(names)) <= FIELD_BUDGET:
        return None                    # already short: show as it is
    groups: dict[str, int] = {}
    for n in names:
        g = ".".join(n.split(".")[:2]) if n.count(".") >= 2 else n.split(".")[0]
        groups[g] = groups.get(g, 0) + 1
    ranked = sorted(names, key=lambda n: (-_score(n, hyp), n))
    shown: list[str] = []
    size = 0
    for n in ranked:
        if len(shown) >= MAX_FIELDS or size + len(n) + 2 > FIELD_BUDGET:
            break
        shown.append(n)
        size += len(n) + 2
    big = sorted(groups.items(), key=lambda kv: -kv[1])[:30]
    out = {"index": data.get("index"), "time_field": data.get("time_field"), "fields_total": total,
           "fields_shown": len(shown), "fields": sorted(shown),
           "groups": {g: c for g, c in big},
           "note": "Only the fields most likely to matter are shown. To list others, call get_fields with "
                   "contains=<part of the name> (for example a group name above). Every field of the source can "
                   "be queried."}
    return json.dumps(out, separators=(",", ":"))


def indices_view(data: dict) -> str | None:
    rows = data.get("indices")
    if not isinstance(rows, list) or len(rows) <= 12:
        return None
    pats: dict[str, dict] = {}
    for r in rows:
        name = str((r or {}).get("index", ""))
        m = _DATED.match(name)
        key, stamp = (m.group(1) + "*", m.group(2)) if m else (name, "")
        p = pats.setdefault(key, {"pattern": key, "count": 0, "docs": 0, "first": stamp, "last": stamp})
        p["count"] += 1
        try:
            p["docs"] += int((r or {}).get("docs.count") or 0)
        except (TypeError, ValueError):
            pass
        if stamp:
            p["first"] = min(p["first"] or stamp, stamp)
            p["last"] = max(p["last"] or stamp, stamp)
    out = {"patterns": sorted(pats.values(), key=lambda p: p["pattern"]), "indices_total": len(rows),
           "allowed_patterns": data.get("allowed_patterns"),
           "note": "Dated indices are grouped; query a pattern (name*) rather than single days."}
    return json.dumps(out, separators=(",", ":"))


def for_model(connector: str, tool: str, args: dict, content: str, ok: bool, hyp: set[str]) -> str:
    """What the model reads for this result. Returns ``content`` unchanged when there is nothing to gain."""
    if not ok:
        body = payload(content)
        if len(body) <= ERROR_CHARS:
            return content
        return _rewrap(connector, tool, body[:ERROR_CHARS] + " [error shortened]")
    if tool == "get_fields" and not (args or {}).get("contains"):
        data = _json(content)
        view = fields_view(data, hyp) if isinstance(data, dict) else None
        return _rewrap(connector, tool, view) if view else content
    if tool == "list_indices":
        data = _json(content)
        view = indices_view(data) if isinstance(data, dict) else None
        return _rewrap(connector, tool, view) if view else content
    return content


def wants_full(tool: str) -> bool:
    """Tools whose result is condensed here, so the hub may return it whole (never cut mid-JSON)."""
    return tool in ("get_fields", "list_indices")
