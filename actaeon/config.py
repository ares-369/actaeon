"""Configuration loader for Actaeon.

``config.yaml`` holds the layout (server, auth, LLM roles, connectors) and
``.env`` holds secrets. Nothing about a particular environment is hardcoded.

Config path resolution:
  1. ``ACTAEON_CONFIG`` env var, if set
  2. ``./config.yaml`` in the current working directory
  3. ``<home>/config.yaml`` (the checkout root, or ``~/.actaeon``)
"""

from __future__ import annotations

import difflib
import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv

from .paths import home_dir

_log = logging.getLogger("actaeon")

# Model roles the hunt engine asks for. Each maps to a provider + model.
LLM_ROLES = ("planner", "analyst", "reporter")
PROVIDERS = ("ollama", "anthropic", "gemini", "openai", "azure_openai", "openai_compatible", "cli", "demo")


def _load_env() -> None:
    for candidate in (Path.cwd() / ".env", home_dir() / ".env"):
        if candidate.exists():
            load_dotenv(candidate)
            return


def config_path() -> Path:
    if os.getenv("ACTAEON_CONFIG"):
        return Path(os.environ["ACTAEON_CONFIG"]).expanduser()
    cwd_cfg = Path.cwd() / "config.yaml"
    if cwd_cfg.exists():
        return cwd_cfg
    return home_dir() / "config.yaml"


@dataclass
class AuthConfig:
    # none | basic | local | oidc | proxy
    mode: str = "none"
    username: str = "actaeon"
    password: str = ""          # from .env ACTAEON_AUTH_PASSWORD
    password_hash: str = ""     # optional pbkdf2 hash (preferred over password)
    secret_key: str = ""        # session signing; from .env ACTAEON_SECRET_KEY
    proxy_header: str = "X-Forwarded-User"
    proxy_trusted_ips: list = field(default_factory=list)
    allowed_users: list = field(default_factory=list)
    oidc: dict = field(default_factory=dict)
    default_role: str = "admin"               # admin | operator | viewer
    roles: dict[str, str] = field(default_factory=dict)
    users: dict[str, dict] = field(default_factory=dict)   # username -> {password_hash, role, name, groups}
    group_roles: dict[str, str] = field(default_factory=dict)   # IdP group -> role (highest match wins)
    require_group_role: bool = False         # with group_roles: refuse people in none of those groups
    proxy_groups_header: str = ""            # proxy mode: header with the user's groups (comma separated)

    @property
    def enabled(self) -> bool:
        return self.mode != "none"


@dataclass
class HuntLimits:
    max_steps: int = 25            # tool calls per hunt
    max_runtime_sec: int = 900
    max_result_bytes: int = 8_000    # per tool result fed back to the model (search hits are compacted)
    max_results: int = 200         # cap on size/limit arguments
    max_tokens: int = 0            # model tokens per hunt before a verdict is forced (0 = no cap)
    max_query_sec: int = 120       # one tool call, retries included


@dataclass
class Config:
    raw: dict[str, Any]
    instance_name: str
    external_url: str
    bind_host: str
    bind_port: int
    auth: AuthConfig
    llm: dict[str, Any]
    connectors: list[dict[str, Any]]
    intel: dict[str, Any]
    hunt: HuntLimits
    data_dir: Path
    path: Path
    allow_unauthenticated_network: bool = False
    soc: Any = None            # alert triage settings (actaeon/soc/config.py)
    rules: Any = None          # detection rule library (actaeon/rules/config.py)
    dfir: Any = None           # offline investigations (actaeon/dfir/config.py)

    def secret(self, name: str) -> str:
        return os.getenv(name, "") or ""

    def provider_cfg(self, name: str) -> dict[str, Any]:
        """Provider settings with ``${VAR}`` references filled from the environment."""
        from .connectors.spec import expand_env
        raw = (self.llm.get("providers") or {}).get(name, {}) or {}
        return {k: expand_env(v) if isinstance(v, str) else v for k, v in raw.items()}

    def role_cfg(self, role: str) -> dict[str, Any]:
        return (self.llm.get("roles") or {}).get(role, {}) or {}


def _truthy(v: Any) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes")


def load_config() -> Config:
    _load_env()
    path = config_path()
    if not path.exists():
        raise FileNotFoundError(
            f"No config.yaml found at {path}. Run `actaeon init` (or copy "
            "config.example.yaml to config.yaml) and edit it for your environment.")
    data = yaml.safe_load(path.read_text()) or {}
    srv = data.get("actaeon", {}) or {}

    auth_raw = data.get("auth", {}) or {}
    oidc_raw = auth_raw.get("oidc", {}) or {}
    auth = AuthConfig(
        mode=str(auth_raw.get("mode", "none")),
        username=str(auth_raw.get("username", "actaeon")),
        password=os.getenv("ACTAEON_AUTH_PASSWORD", auth_raw.get("password", "")) or "",
        password_hash=str(auth_raw.get("password_hash", "")),
        secret_key=os.getenv("ACTAEON_SECRET_KEY", auth_raw.get("secret_key", "")) or "",
        proxy_header=str(auth_raw.get("proxy_header", "X-Forwarded-User")),
        proxy_trusted_ips=list(auth_raw.get("proxy_trusted_ips", []) or []),
        allowed_users=list(auth_raw.get("allowed_users", []) or []),
        oidc={
            "issuer": str(oidc_raw.get("issuer", "")),
            "client_id": str(oidc_raw.get("client_id", "")),
            "client_secret": os.getenv("OIDC_CLIENT_SECRET", oidc_raw.get("client_secret", "")) or "",
            "scopes": str(oidc_raw.get("scopes", "openid email profile")),
            "username_claim": str(oidc_raw.get("username_claim", "email")),
            "groups_claim": str(oidc_raw.get("groups_claim", "groups")),
        },
        default_role=str(auth_raw.get("default_role", "admin")).lower(),
        roles={str(k): str(v).lower() for k, v in (auth_raw.get("roles") or {}).items()},
        users={str(k): dict(v or {}) for k, v in (auth_raw.get("users") or {}).items()},
        group_roles={str(k): str(v).lower() for k, v in (auth_raw.get("group_roles") or {}).items()},
        require_group_role=bool(auth_raw.get("require_group_role", False)),
        proxy_groups_header=str(auth_raw.get("proxy_groups_header", "") or ""),
    )
    bad = {g: r for g, r in auth.group_roles.items() if r not in ("viewer", "operator", "admin")}
    if bad:
        raise ValueError(f"auth.group_roles: roles must be viewer, operator or admin, got {bad}")
    for un, u in auth.users.items():
        if u.get("password"):
            raise ValueError(f"auth.users.{un}: store a password_hash (actaeon users add), not a password")
    if auth.mode not in ("none", "basic", "local", "oidc", "proxy"):
        raise ValueError(f"auth.mode {auth.mode!r} is not one of none/basic/local/oidc/proxy")

    h = data.get("hunt", {}) or {}
    hunt = HuntLimits(
        max_steps=max(1, int(h.get("max_steps", 25))),
        max_runtime_sec=max(10, int(h.get("max_runtime_sec", 900))),
        max_result_bytes=max(1024, int(h.get("max_result_bytes", 8_000))),
        max_results=max(1, int(h.get("max_results", 200))),
        max_tokens=max(0, int(h.get("max_tokens", 0) or 0)),
        max_query_sec=max(0, int(h.get("max_query_sec", 120) or 0)),
    )

    from .connectors.spec import parse_connectors
    specs = parse_connectors(list(data.get("connectors", []) or []))  # fail fast on a bad connector
    from .soc.config import parse as parse_soc
    soc = parse_soc(data.get("soc"), {s.name for s in specs})
    from .rules.config import parse as parse_rules
    rules = parse_rules(data.get("rules"))
    from .dfir.config import parse as parse_dfir
    dfir = parse_dfir(data.get("dfir"))
    intel = data.get("intel", {}) or {}
    intel.setdefault("local", True)
    from .intel.feeds import validate_feed
    for f in intel.get("feeds") or []:
        validate_feed(f)
    from .privacy import validate as validate_privacy
    validate_privacy(data.get("privacy") or {})
    from .outputs import validate as validate_outputs
    validate_outputs(list(data.get("outputs") or []))
    for src in ((data.get("autopilot") or {}).get("intel_sources") or []):
        if not isinstance(src, dict) or not src.get("connector") or not src.get("tool") \
                or not isinstance(src.get("arguments", {}), dict):
            raise ValueError("autopilot.intel_sources: each needs connector and tool (and optional arguments)")
    from .hunt.drift import validate_target
    for t in ((data.get("drift") or {}).get("targets") or []):
        validate_target(t)
    env = data.get("environment") or {}
    if not isinstance(env, dict):
        raise ValueError("environment: must be a mapping (summary, platforms, crown_jewels, not_present, notes)")

    data_dir = Path(str(srv.get("data_dir", "") or (home_dir() / "data"))).expanduser()
    dbc = data.get("database") or {}
    from . import db
    from .connectors.spec import expand_env
    db.configure(expand_env(str(dbc.get("url", "") or "")), str(dbc.get("schema", "actaeon") or "actaeon"))
    return Config(
        raw=data,
        instance_name=str(srv.get("instance_name", "Actaeon")),
        external_url=str(srv.get("external_url", "")).rstrip("/"),
        bind_host=str(os.getenv("ACTAEON_BIND_HOST") or srv.get("bind_host", "127.0.0.1")),
        bind_port=int(os.getenv("ACTAEON_BIND_PORT") or srv.get("bind_port", 8601)),
        auth=auth,
        llm=data.get("llm", {}) or {},
        connectors=list(data.get("connectors", []) or []),
        intel=intel,
        hunt=hunt,
        data_dir=data_dir,
        path=path,
        allow_unauthenticated_network=(
            _truthy(os.getenv("ACTAEON_ALLOW_UNAUTHENTICATED_NETWORK", ""))
            or bool(srv.get("allow_unauthenticated_network", False))),
        soc=soc, rules=rules, dfir=dfir,
    )


_CONFIG: Config | None = None


def get_config(reload: bool = False) -> Config:
    global _CONFIG
    if _CONFIG is None or reload:
        _CONFIG = load_config()
    return _CONFIG


# --- Settings: model picker -------------------------------------------------

def _build_llm_update(roles: dict) -> tuple[Path, str, dict]:
    """Validate a model-picker update ``{role: {provider, model}}`` and return
    ``(path, old_text, new_data)`` without writing."""
    path = config_path()
    old_text = path.read_text()
    data = yaml.safe_load(old_text) or {}
    llm = data.setdefault("llm", {}) or {}
    data["llm"] = llm
    llm.setdefault("roles", {})
    for role, rc in (roles or {}).items():
        if role not in LLM_ROLES:
            raise ValueError(f"unknown model role {role!r}; expected one of {LLM_ROLES}")
        if not isinstance(rc, dict):
            raise ValueError(f"role {role!r} must be an object with provider and model")
        prov = str(rc.get("provider", "")).strip()
        if prov not in PROVIDERS:
            raise ValueError(f"unknown provider {prov!r}; expected one of {PROVIDERS}")
        model = str(rc.get("model", "")).strip()
        if model and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@\-\[\]]{0,127}", model):
            raise ValueError(f"model name {model!r} has unexpected characters")
        entry = {"provider": prov, "model": model}
        fb = []
        for f in rc.get("fallback") or []:
            if not isinstance(f, dict) or str(f.get("provider", "")) not in PROVIDERS:
                raise ValueError(f"role {role!r}: each fallback needs a known provider")
            fm = str(f.get("model", "")).strip()
            if fm and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@\-\[\]]{0,127}", fm):
                raise ValueError(f"fallback model name {fm!r} has unexpected characters")
            fb.append({"provider": str(f["provider"]), "model": fm})
        if fb:
            entry["fallback"] = fb[:5]
        llm["roles"][role] = entry
    return path, old_text, data


def _redact(text: str) -> str:
    return re.sub(r"(?im)^(\s*(?:api_key|secret|password|token|client_secret)\s*:\s*).+$", r"\1***", text)


def preview_llm_update(roles: dict) -> dict:
    _p, old_text, data = _build_llm_update(roles)
    old = yaml.safe_load(old_text) or {}

    def dump(d):
        return _redact(yaml.safe_dump(d, sort_keys=False))
    diff = "".join(difflib.unified_diff(dump(old).splitlines(True), dump(data).splitlines(True),
                                        "config.yaml (current)", "config.yaml (proposed)"))
    return {"changed": old != data, "diff": diff}


def apply_llm_update(roles: dict) -> Config:
    """Persist a model-picker change (writes config.yaml.bak first), then reload."""
    path, old_text, data = _build_llm_update(roles)
    path.with_name(path.name + ".bak").write_text(old_text)
    path.write_text(yaml.safe_dump(data, sort_keys=False))
    return get_config(reload=True)


def set_user(username: str, *, password_hash: str | None = None, role: str = "operator", name: str = "",
             remove: bool = False) -> None:
    """Add, update or remove a named account in config.yaml (writes config.yaml.bak first)."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,63}", username or ""):
        raise ValueError("username: letters, digits, . _ @ - (max 64)")
    if role not in ("viewer", "operator", "admin"):
        raise ValueError("role must be viewer, operator or admin")
    path = config_path()
    old = path.read_text()
    data = yaml.safe_load(old) or {}
    users = data.setdefault("auth", {}).setdefault("users", {}) or {}
    data["auth"]["users"] = users
    if remove:
        users.pop(username, None)
    else:
        entry = dict(users.get(username) or {})
        if password_hash:
            entry["password_hash"] = password_hash
        if not entry.get("password_hash"):
            raise ValueError("a password is required for a new user")
        entry["role"] = role
        if name:
            entry["name"] = name[:80]
        users[username] = entry
    path.with_name(path.name + ".bak").write_text(old)
    path.write_text(yaml.safe_dump(data, sort_keys=False))


def update_connectors(entry: dict | None = None, *, remove: str | None = None, preview: bool = False) -> dict:
    """Add/replace one connector (by name) or remove one, validating the whole list. Returns a diff."""
    from .connectors.spec import parse_connectors
    path = config_path()
    old_text = path.read_text()
    data = yaml.safe_load(old_text) or {}
    items = [c for c in data.get("connectors") or [] if isinstance(c, dict)]
    if remove:
        items = [c for c in items if c.get("name") != remove]
    if entry:
        clean = {k: v for k, v in entry.items() if v not in (None, "", [], {})}
        items = [c for c in items if c.get("name") != clean.get("name")] + [clean]
    parse_connectors(items)                      # raises ValueError with a clear message
    data["connectors"] = items
    old = yaml.safe_load(old_text) or {}

    def dump(d):
        return _redact(yaml.safe_dump(d.get("connectors") or [], sort_keys=False))
    diff = "".join(difflib.unified_diff(dump(old).splitlines(True), dump(data).splitlines(True),
                                        "connectors (current)", "connectors (proposed)"))
    if not preview and old != data:
        path.with_name(path.name + ".bak").write_text(old_text)
        path.write_text(yaml.safe_dump(data, sort_keys=False))
        get_config(reload=True)
    return {"changed": old != data, "diff": diff}


# Secrets the web UI may write (write-only, never read back).
UI_WRITABLE_SECRETS = frozenset({"ACTAEON_MCP_TOKEN"})


def env_file_path() -> Path:
    for candidate in (Path.cwd() / ".env", home_dir() / ".env"):
        if candidate.exists():
            return candidate
    return home_dir() / ".env"


def set_env_secret(name: str, value: str) -> None:
    """Set (or clear with "") one allowed secret in .env (atomic, mode 600) and in this process."""
    import re as _re
    if name not in UI_WRITABLE_SECRETS:
        raise ValueError(f"{name} cannot be set from the UI")
    value = str(value or "")
    if any(c in value for c in "\r\n\x00") or "${" in value or len(value) > 512:
        raise ValueError("invalid secret value")
    path = env_file_path()
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    lines = [ln for ln in lines if not _re.match(rf"^\s*(export\s+)?{_re.escape(name)}\s*=", ln)]
    if value:
        lines.append(f"{name}='" + value.replace("\\", "\\\\").replace("'", "\\'") + "'")
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + ("\n" if lines else ""))
    os.replace(tmp, path)
    os.chmod(path, 0o600)
    if value:
        os.environ[name] = value
    else:
        os.environ.pop(name, None)


def update_mcp_pairing(*, token_role: str = "operator", enable_tests: bool = True) -> dict:
    """Point mcp.token_env at ACTAEON_MCP_TOKEN with the given role and, if asked, turn on
    soc.authorised_tests. Writes config.yaml.bak first. Returns the new mcp section."""
    if token_role not in ("viewer", "operator"):
        raise ValueError("token role must be viewer or operator")
    path = config_path()
    old = path.read_text()
    data = yaml.safe_load(old) or {}
    mcp = data.setdefault("mcp", {}) or {}
    data["mcp"] = mcp
    mcp["token_env"] = "ACTAEON_MCP_TOKEN"
    mcp["token_role"] = token_role
    if enable_tests:
        soc = data.setdefault("soc", {}) or {}
        data["soc"] = soc
        soc.setdefault("authorised_tests", "authorised-tests.jsonl")
    path.with_name(path.name + ".bak").write_text(old)
    path.write_text(yaml.safe_dump(data, sort_keys=False))
    return dict(mcp)
