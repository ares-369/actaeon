"""Purple-team link for OniOps: register authorised tests, score them, draft detections, pairing token."""

import json
import os
from datetime import timedelta

import pytest

from actaeon import config
from actaeon.soc import purple
from actaeon.soc.util import iso, now


@pytest.fixture
def cfg(home):
    c = config.get_config(reload=True)
    c.soc.authorised_tests = "authorised-tests.jsonl"
    return c


def test_register_appends_window_read_by_floor(cfg):
    from actaeon.soc.floor import windows
    a = now() + timedelta(minutes=1)
    r = purple.register_test(cfg, {"name": "recon", "source": "10.0.0.191", "target": "10.0.0.186",
                                   "started": iso(a), "finished": iso(a + timedelta(minutes=25))}, actor="oniops")
    assert r["ok"]
    w = windows(cfg)
    assert w and w[-1]["source"] == "10.0.0.191" and w[-1]["target"] == "10.0.0.186"


@pytest.mark.parametrize("bad", [
    {"source": "10.0.0.1", "target": "x y", "started": "s", "finished": "f"},
    {"source": "a", "target": "b", "started": iso(now() - timedelta(hours=2)), "finished": iso(now())},
    {"source": "a", "target": "b", "started": iso(now()), "finished": iso(now() + timedelta(hours=7))},
])
def test_register_rejects_bad_windows(cfg, bad):
    with pytest.raises(ValueError):
        purple.register_test(cfg, bad)


def test_register_needs_feature_on(cfg):
    cfg.soc.authorised_tests = ""
    with pytest.raises(ValueError, match="authorised tests are off"):
        purple.register_test(cfg, {"source": "a", "target": "b", "started": iso(now()), "finished": iso(now())})


def test_mcp_tools_and_roles(cfg):
    from actaeon.jobs import JobManager
    from actaeon.mcp_server import build
    role = {"r": "viewer"}
    srv = build(cfg, JobManager.from_config(cfg), role_of=lambda: role["r"])
    for name in ("register_authorised_test", "detection_check", "draft_detection", "convert_rule"):
        assert name in srv.tools
    a = now() + timedelta(minutes=1)
    args = {"source": "10.0.0.191", "target": "10.0.0.186", "started": iso(a), "finished": iso(a + timedelta(minutes=5))}
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "register_authorised_test", "arguments": args}}
    assert srv.handle(msg)["result"]["isError"] is True          # viewer may not register
    role["r"] = "operator"
    res = srv.handle(msg)["result"]
    assert not res.get("isError") and json.loads(res["content"][0]["text"])["ok"]


def test_detection_check_tool_scores(cfg, monkeypatch):
    calls = {}
    monkeypatch.setattr(purple, "score_tests", lambda c, tests, **kw: calls.update(tests=tests, **kw) or {"tests": [], "scored": 0})
    from actaeon.jobs import JobManager
    from actaeon.mcp_server import build
    srv = build(cfg, JobManager.from_config(cfg), role_of=lambda: "viewer")
    t = [{"name": "x", "target": "10.0.0.186", "source": "10.0.0.191", "started": "2026-01-01T00:00:00Z",
          "finished": "2026-01-01T00:05:00Z"}]
    r = srv.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "detection_check", "arguments": {"tests": t, "grace_min": 5}}})["result"]
    assert not r.get("isError") and calls["tests"] == t and calls["grace_min"] == 5


def test_pairing_token_endpoint(home, monkeypatch):
    (home / ".env").write_text("OTHER=1\n")
    monkeypatch.chdir(home)
    monkeypatch.delenv("ACTAEON_MCP_TOKEN", raising=False)
    from actaeon.web import create_app
    app = create_app()
    c = app.test_client()
    r = c.post("/api/settings/mcp/token", json={"role": "operator"}).get_json()
    tok = r["token"]
    assert tok.startswith("act_") and r["role"] == "operator"
    assert "ACTAEON_MCP_TOKEN=" in (home / ".env").read_text() and oct(os.stat(home / ".env").st_mode & 0o777) == "0o600"
    g = c.get("/api/settings/mcp").get_json()
    assert g["token_set"] is True and tok not in json.dumps(g) and g["authorised_tests"]
    init = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    ok = c.post("/mcp", json=init, headers={"Authorization": "Bearer " + tok})
    assert ok.status_code == 200 and "register_authorised_test" in ok.get_data(as_text=True)
    c.post("/api/settings/mcp/token", json={"revoke": True})
    assert "ACTAEON_MCP_TOKEN" not in (home / ".env").read_text()


def test_draft_retries_once_with_the_yaml_error(cfg):
    from actaeon.rules import service as S
    good = "title: SSH bad user\nlogsource:\n  product: linux\n  service: sshd\ndetection:\n  sel:\n    message|contains: invalid user\n  condition: sel\nlevel: medium\n"
    replies = [json.dumps({"sigma": "title: x\ndetection:\n  sel:\n    user: !regex 'a'\n  condition: sel\n"}),
               json.dumps({"sigma": good})]
    seen = []

    class R:
        def __init__(self, text):
            self.text, self.error = text, None

    class LLM:
        def for_role(self, role):
            return self

        def chat(self, msgs, **kw):
            seen.append(list(msgs))
            return R(replies[len(seen) - 1])
    r = S.draft_for_technique(cfg, LLM(), "T1110.001", actor="t")
    assert r["title"] == "SSH bad user" and len(seen) == 2 and "not valid Sigma" in seen[1][-1]["content"]
