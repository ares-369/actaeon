import json

from actaeon.hunt import HuntLimits
from actaeon.hunt.condense import fields_view, for_model, indices_view, is_down, terms
from actaeon.hunt.signals import payload
from tests.test_hunt import GET_FIELDS, SEARCH, Hub, call, run

LIST = {"connector": "logs", "name": "list_indices", "description": "indices",
        "inputSchema": {"type": "object", "properties": {}}}


def wrapped(text):
    return f"<<UNTRUSTED-DATA x>>\n{text}\n<<END-UNTRUSTED-DATA x>>"


def big_fields(n=900):
    f = {f"geo.region{i}.name": "keyword" for i in range(n)}
    f.update({"process.name": "keyword", "process.command_line": "keyword", "user.name": "keyword",
              "scheduled.task.name": "keyword"})
    return {"index": "logs-*", "time_field": "@timestamp", "fields": f}


def test_field_list_is_shortened_and_keeps_relevant_fields():
    view = json.loads(fields_view(big_fields(), terms("scheduled task running python")))
    assert view["fields_total"] == 904 and view["fields_shown"] <= 120
    assert {"scheduled.task.name", "process.command_line", "process.name"} <= set(view["fields"])
    assert len(json.dumps(view)) < 4500                    # was ~25 KB


def test_short_field_list_is_left_alone():
    assert fields_view({"fields": {"a": "keyword", "b": "long"}}, set()) is None


def test_dated_indices_collapse():
    rows = [{"index": f"alerts-2026.11.{d:02d}", "docs.count": "10"} for d in range(1, 31)]
    rows.append({"index": "inventory-ports", "docs.count": "5"})
    view = json.loads(indices_view({"indices": rows}))
    pats = {p["pattern"]: p for p in view["patterns"]}
    assert pats["alerts-*"]["count"] == 30 and pats["alerts-*"]["docs"] == 300
    assert pats["alerts-*"]["first"] == "2026.11.01" and pats["alerts-*"]["last"] == "2026.11.30"
    assert "inventory-ports" in pats


def test_errors_shortened_and_down_errors_recognised():
    long = wrapped("RuntimeError: HTTP 429: circuit_breaking_exception " + "x" * 3000)
    out = for_model("logs", "search", {}, long, False, set())
    assert len(payload(out)) < 500 and is_down(long)
    assert not is_down(wrapped("invalid input: leading wildcards are not allowed"))
    assert is_down(wrapped("invalid input: incomplete result: 21 of 549 index parts did not answer"))


def test_untrusted_marker_kept_on_condensed_results():
    out = for_model("logs", "get_fields", {}, wrapped(json.dumps(big_fields())), True, set())
    assert out.startswith("<<UNTRUSTED-DATA ") and out.rstrip().endswith(">>")


def test_large_field_list_is_learned_but_model_sees_short_one(tmp_path):
    hub = Hub(tools={"log_search": [SEARCH, GET_FIELDS]}, results={"get_fields": json.dumps(big_fields())})
    h, llm = run(tmp_path, [call(index="e", time_from="now-7d", query="bogus.field:1"),
                            {"action": "verdict", "outcome": "no_results", "summary": "x"}], hub=hub)
    assert [c[1] for c in hub.calls] == ["get_fields"]      # unknown field refused: the full list was learned
    seen = "\n".join(m["content"] for m in llm.roles["analyst"].seen[-1] if m["role"] == "user")
    assert "fields_shown" in seen and "geo.region500.name" not in seen
    step = next(s for s in h["steps"] if s.get("tool") == "get_fields")
    assert "geo.region500.name" in step["result"]           # the record keeps the full list


class DownHub(Hub):
    def call(self, connector, tool, args, actor="", hunt_id="", **kw):
        self.calls.append((connector, tool, args))
        return {"content": wrapped("RuntimeError: HTTP 429: circuit_breaking_exception data too large"),
                "is_error": True}


def test_source_down_stops_the_hunt_without_more_model_calls(tmp_path):
    hub = DownHub(tools={"log_search": [SEARCH]})
    actions = [call(index="e", time_from=f"now-{d}d", query="a") for d in range(1, 12)]
    h, llm = run(tmp_path, actions, hub=hub, limits=HuntLimits(max_steps=20))
    assert len(hub.calls) == 2                              # max_source_errors
    assert h["outcome"] == "inconclusive" and "down or overloaded" in h["verdict"]["summary"]
    assert len(llm.roles["analyst"].seen) == 2


def test_wrong_query_errors_do_not_trip_the_breaker(tmp_path):
    class BadQuery(Hub):
        def call(self, connector, tool, args, actor="", hunt_id="", **kw):
            self.calls.append((connector, tool, args))
            return {"content": wrapped("invalid input: leading wildcards are not allowed"), "is_error": True}
    hub = BadQuery(tools={"log_search": [SEARCH]})
    actions = [call(index="e", time_from=f"now-{d}d", query="a") for d in range(1, 5)]
    run(tmp_path, [*actions, {"action": "verdict", "outcome": "inconclusive", "summary": "x"}], hub=hub,
        limits=HuntLimits(max_steps=10))
    assert len(hub.calls) == 4
