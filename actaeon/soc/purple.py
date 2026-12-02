"""Purple-team link: lets another program (OniOps) tell Actaeon about an authorised test before it runs,
score tests afterwards, and draft a detection for a test nobody noticed.

All four are MCP tools (see mcp_server.py):

* ``register_authorised_test`` (operator): appends the test window to ``soc.authorised_tests``, so alerts of the
  test are recognised as an authorised test (soc/floor.py), never silently dismissed as noise.
* ``detection_check`` (viewer): soc/detection_check.py on the tests given: case / alert / source / missed / unknown.
* ``draft_detection`` (operator): a model-drafted Sigma rule for a technique, saved as a draft in the rule library.
* ``convert_rule`` (viewer): a library rule converted to each connector's query language, optionally with a
  backtest (how often the query matched over recent days).

Nothing here writes to a data source or deploys a rule; a person approves rules in the library.
"""

from __future__ import annotations

import json
import re
from datetime import timedelta
from typing import Any

from .floor import MAX_WINDOW_H
from .util import iso, now, parse_iso

_ADDR = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}$")


def register_test(cfg, item: dict[str, Any], *, actor: str = "mcp") -> dict[str, Any]:
    """Record one authorised test window. Raises ValueError on bad input."""
    if not cfg.soc.authorised_tests:
        raise ValueError("authorised tests are off: set soc.authorised_tests (Settings > Connect a tool turns it on)")
    name = str(item.get("name") or "authorised test").strip()[:120]
    source, target = str(item.get("source") or "").strip(), str(item.get("target") or "").strip()
    if not (_ADDR.match(source) and _ADDR.match(target)):
        raise ValueError("source and target must be an IP address or host name")
    try:
        a, b = parse_iso(str(item.get("started"))), parse_iso(str(item.get("finished")))
    except (ValueError, TypeError):
        raise ValueError("started and finished must be ISO-8601 times") from None
    if b < a or b - a > timedelta(hours=MAX_WINDOW_H):
        raise ValueError(f"the window must end after it starts and last at most {MAX_WINDOW_H} hours")
    if a < now() - timedelta(minutes=15):
        raise ValueError("register a test before it starts (started is more than 15 minutes ago)")
    if a > now() + timedelta(days=1):
        raise ValueError("started is more than a day away")
    row = {"name": name, "source": source, "target": target, "started": iso(a), "finished": iso(b),
           "registered_by": str(actor)[:60], "registered_at": iso(now())}
    path = cfg.data_dir / cfg.soc.authorised_tests
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(row) + "\n")
    return {"ok": True, **row}


def score_tests(cfg, tests: list[dict[str, Any]], *, grace_min: int = 10, query: str | None = None, hub=None,
                store=None) -> dict[str, Any]:
    from ..connectors import get_hub
    from . import service
    from .detection_check import check, load_run
    if not isinstance(tests, list) or not tests or len(tests) > 50:
        raise ValueError("tests must be a list of 1 to 50 tests")
    run = load_run(json.dumps(tests))
    return check(cfg, store or service.store_for(cfg), hub or get_hub(cfg), run,
                 grace_min=max(1, min(int(grace_min), 120)), query=query)


def add_tools(add, cfg, *, work: dict) -> None:
    from ..bridges.server import ToolInputError

    def reg(a: dict) -> Any:
        try:
            return register_test(cfg, a, actor="mcp")
        except ValueError as exc:
            raise ToolInputError(str(exc)) from None

    def score(a: dict) -> Any:
        try:
            return score_tests(cfg, a.get("tests"), grace_min=int(a.get("grace_min", 10)),
                               query=(str(a["query"])[:500] if a.get("query") else None))
        except (ValueError, TypeError) as exc:
            raise ToolInputError(str(exc)) from None

    def draft(a: dict) -> Any:
        from ..hunt.service import privacy_llm
        from ..providers import get_llm
        from ..rules import service as S
        from ..rules.config import of
        if not of(cfg).enabled:
            raise ToolInputError("the rule library is off (rules.enabled: false)")
        try:
            r = S.draft_for_technique(cfg, privacy_llm(cfg, get_llm()), str(a.get("technique", "")).strip(),
                                      actor="mcp", context=str(a.get("context", ""))[:2000])
        except ValueError as exc:
            raise ToolInputError(str(exc)) from None
        return {k: r.get(k) for k in ("id", "title", "status", "sigma", "attack", "lint", "last_run")}

    def convert(a: dict) -> Any:
        from ..connectors import get_hub
        from ..hunt.sigma_convert import convert_for, targets
        from ..rules import service as S
        r = S.store_for(cfg).get(str(a.get("id", "")))
        if not r or not S.visible(r):
            raise ToolInputError("no such rule")
        tg = targets(cfg)
        if not tg:
            raise ToolInputError("no connector has a sigma: block, so there is nothing to convert to")
        days = max(1, min(30, int(a.get("days", 7) or 7)))
        return {"rule": r["id"], "converted": convert_for(r["sigma"], tg, hub=get_hub(cfg) if a.get("backtest") else None,
                                                          h={"id": f"rule-{r['id']}"}, days=days)}

    test_props = {"type": "object", "properties": {
        "name": {"type": "string"}, "source": {"type": "string"}, "target": {"type": "string"},
        "started": {"type": "string"}, "finished": {"type": "string"}, "status": {"type": "string"}}}
    add("register_authorised_test", "Record an authorised test BEFORE it runs (name, source, target, started, planned "
        "finished; at most 6 hours) so its alerts are recognised as the test.",
        test_props["properties"], reg, required=["source", "target", "started", "finished"], ann=work)
    add("detection_check", "Score finished authorised tests: for each, the furthest layer reached (case, alert, "
        "source, missed, unknown), the case verdict, rules that fired and minutes to the first alert.",
        {"tests": {"type": "array", "items": test_props}, "grace_min": {"type": "integer"},
         "query": {"type": "string"}}, score, required=["tests"])
    add("draft_detection", "Draft a Sigma rule for an ATT&CK technique (saved as a draft in the rule library for a "
        "person to review). Needs a model.", {"technique": {"type": "string"}, "context": {"type": "string"}},
        draft, required=["technique"], ann=work)
    add("convert_rule", "Convert a library rule to each connector's query language; backtest=true counts matches "
        "over the last days.", {"id": {"type": "string"}, "backtest": {"type": "boolean"}, "days": {"type": "integer"}},
        convert, required=["id"])
