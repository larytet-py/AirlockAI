"""Shared config file (SPEC 7.3): YAML or JSON, versioned, strict, never holds secrets."""
from __future__ import annotations

import glob
import json
import os
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, PrivateAttr, ValidationError, field_validator, model_validator

HOME = Path(os.environ.get("AIRLOCK_HOME", Path.home() / ".airlock"))
REF_RE = re.compile(r"^(\$\{[A-Z_][A-Z0-9_]*\}|secret:[\w.-]+)$")
VAR_RE = re.compile(r"\$\{([A-Z_][A-Z0-9_]*)\}")
SECRET_KEYS = re.compile(r"(^|_)(password|passwd|token|secret|api_key|dsn)$")
SECRET_VARS = ("USER_PASSWORD",)
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class ConfigError(Exception):
    pass


class MissingSecret(ConfigError):
    pass


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Exec(Strict):
    mode: Literal["direct", "ssh", "ssh_sudo"] = "ssh"
    host: str | None = None
    port: int = 22
    user: str | None = None
    auth: Literal["password", "key"] = "key"
    sudo_password: str | None = None
    kubectl_path: str = "kubectl"
    kubeconfig: str | None = None
    host_key: str | None = None


class Kube(Strict):
    server: str
    token_cmd: str | None = None
    context: str = "airlock"


LINK_VARS = {"instance_id", "name", "host", "user", "port", "context"}  # {context}: kube context, PROD rows only
INSTANCE_RE = re.compile(r"\bi-[0-9a-f]{8,17}\b")
LINK_SCHEMES = ("http://", "https://", "ssh://")


class Node(Strict):
    @model_validator(mode="before")
    @classmethod
    def _drop_legacy_keys(cls, data):
        """`bootstrap:` and `allow_bootstrap:` were removed: node access always uses USER_NAME / USER_PASSWORD. Old files still load."""
        if isinstance(data, dict):
            tags = data.get("tags") if isinstance(data.get("tags"), dict) else {}
            data = {k: v for k, v in data.items() if k not in ("bootstrap", "allow_bootstrap", "tags")}
            if tags.get("aws_instance_id") and not data.get("instance_id"):   # tags were removed; the EC2 id/region moved to fields
                data["instance_id"] = tags["aws_instance_id"]
            if tags.get("aws_region") and not data.get("region"):
                data["region"] = tags["aws_region"]
        return data

    name: str
    host: str
    instance_id: str | None = None  # EC2 id; else the aws_instance_id tag, else found in the host or name
    port: int = 22
    region: str | None = None
    labels: list[str] = []
    notes: str = ""
    created_by: str = ""   # EC2 InitiatedBy / CreatedBy tag, filled by the AWS import
    exec: Exec = Exec()
    local: bool = False
    urls: dict[str, str] = {}
    kube: Kube | None = None

    _links: dict[str, str] = PrivateAttr(default_factory=dict)

    @property
    def links(self) -> dict[str, str]:
        """Computed from defaults.links templates plus this node's explicit `urls` (never written back to the file)."""
        return self._links

    def resolved_instance_id(self) -> str | None:
        if self.instance_id:
            return self.instance_id
        for text in (self.host, self.name):
            m = INSTANCE_RE.search(text)
            if m:
                return m.group(0)
        return None

    def ssh_exec(self) -> Exec:
        """Exec settings with the node's own address filled in."""
        return self.exec.model_copy(update={"host": self.exec.host or self.host,
                                            "port": self.exec.port if self.exec.host else self.port})



FLEET_KEYS = {"users", "default_visibility", "max_sessions_per_user", "quotas", "node_slots", "stuck_after_s", "user_header",
              "control_hosts", "net_ttl_s", "net_request_timeout_s"}
FLEET_ROLES = ("operator", "viewer")
FLEET_VISIBILITIES = ("private", "team", "everyone")
USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@\-]{0,63}$")
HEADER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9\-]{0,63}$")


def _count(v, what: str, minimum: int = 1) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or v < minimum:
        raise ValueError(f"{what} must be a whole number of at least {minimum}")
    return v


def check_fleet(v: dict) -> dict:
    """The optional `fleet:` block (docs/fleet/FLEET_SRS.md GOV-1, GOV-2, LIF-7, NOD-4): unknown keys and bad values are refused."""
    bad = set(v) - FLEET_KEYS
    if bad:
        raise ValueError(f"fleet: unknown key(s) {', '.join(sorted(map(str, bad)))}")
    n = v.get("stuck_after_s")
    if n is not None and (isinstance(n, bool) or not isinstance(n, (int, float)) or n <= 0):
        raise ValueError("fleet.stuck_after_s must be a positive number of seconds")
    if "users" in v:
        users = v["users"]
        if not isinstance(users, dict):
            raise ValueError("fleet.users must be a mapping of user name to operator or viewer")
        for u, role in users.items():
            if not isinstance(u, str) or not USER_RE.match(u):
                raise ValueError(f"fleet.users: bad user name {u!r}")
            if role not in FLEET_ROLES:
                raise ValueError(f"fleet.users.{u}: role must be one of {', '.join(FLEET_ROLES)}")
    if "default_visibility" in v and v["default_visibility"] not in FLEET_VISIBILITIES:
        raise ValueError(f"fleet.default_visibility must be one of {', '.join(FLEET_VISIBILITIES)}")
    if "max_sessions_per_user" in v:
        _count(v["max_sessions_per_user"], "fleet.max_sessions_per_user")
    for key, what in (("quotas", "user"), ("node_slots", "node")):
        if key in v:
            m = v[key]
            if not isinstance(m, dict):
                raise ValueError(f"fleet.{key} must be a mapping of {what} name to a number")
            for k, n in m.items():
                if not isinstance(k, str) or not USER_RE.match(k):
                    raise ValueError(f"fleet.{key}: bad {what} name {k!r}")
                _count(n, f"fleet.{key}.{k}")
    if "user_header" in v and (not isinstance(v["user_header"], str) or not HEADER_RE.match(v["user_header"])):
        raise ValueError("fleet.user_header must be an HTTP header name (letters, digits, dash)")
    if "control_hosts" in v:
        ch = v["control_hosts"]
        if not isinstance(ch, list) or not all(isinstance(x, str) and re.fullmatch(r"[A-Za-z0-9.\-]{1,253}", x) for x in ch):
            raise ValueError("fleet.control_hosts must be a list of DNS names that can never be granted to a session")
    if "net_ttl_s" in v:
        n = _count(v["net_ttl_s"], "fleet.net_ttl_s", 0)
        if n > 7 * 86400:
            raise ValueError("fleet.net_ttl_s must be at most 604800 (7 days); 0 = until the session stops")
    if "net_request_timeout_s" in v:
        _count(v["net_request_timeout_s"], "fleet.net_request_timeout_s", 10)
    return v

TEMPLATE_KEYS = {"harness", "image", "egress", "mounts", "budget_usd", "idle_sleep_s", "remove_after_s", "mcp", "setup", "secrets", "description", "gate"}
TEMPLATE_REQUIRED = ("harness", "image", "egress")
EGRESS_PROFILES = ("model", "mirrors")          # narrowest first: model API only, then plus the package mirrors
IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/@\-]{0,200}$")
ID_LIST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")


def _id_list(v, what: str) -> list[str]:
    if not isinstance(v, list) or any(not isinstance(x, str) or not ID_LIST_RE.match(x) for x in v):
        raise ValueError(f"{what} must be a list of names (letters, digits, dot, dash, underscore)")
    if len(set(v)) != len(v):
        raise ValueError(f"{what} lists a name twice")
    return v


GATE_KEYS = ("tests", "lint", "types")
GATE_CMD_MAX = 1000
GATE_TIMEOUT_DEFAULT, GATE_TIMEOUT_MAX = 300, 3600


def check_gate(g, w: str) -> dict:
    """`templates.<name>.gate` (docs/fleet/FLEET_SRS.md CHG-3): `{tests: cmd, lint: cmd, types: cmd, timeout_s: n}`, every key optional but
    at least one command. A command is text for `sh -c` INSIDE the session container (never on the host); `timeout_s` bounds each command."""
    if not isinstance(g, dict) or not g:
        raise ValueError(f"{w}.gate must be a mapping with at least one of {', '.join(GATE_KEYS)}")
    bad = set(g) - set(GATE_KEYS) - {"timeout_s"}
    if bad:
        raise ValueError(f"{w}.gate: unknown key(s) {', '.join(sorted(map(str, bad)))}; use {', '.join(GATE_KEYS)} and timeout_s")
    if not any(k in g for k in GATE_KEYS):
        raise ValueError(f"{w}.gate needs at least one of {', '.join(GATE_KEYS)}")
    for k in GATE_KEYS:
        if k in g and (not isinstance(g[k], str) or not g[k].strip() or len(g[k]) > GATE_CMD_MAX or "\x00" in g[k]):
            raise ValueError(f"{w}.gate.{k} must be a command of 1 to {GATE_CMD_MAX} characters")
    t = g.get("timeout_s")
    if "timeout_s" in g and (isinstance(t, bool) or not isinstance(t, int) or not 1 <= t <= GATE_TIMEOUT_MAX):
        raise ValueError(f"{w}.gate.timeout_s must be a whole number of seconds from 1 to {GATE_TIMEOUT_MAX}")
    return g


def check_templates(v: dict) -> dict:
    """The optional `templates:` block (docs/fleet/FLEET_SRS.md LIF-1): unknown keys, missing required keys and bad values are refused,
    each message names the template and the key. `setup` and `secrets` are validated and kept but not acted on in phase 1."""
    if not isinstance(v, dict):
        raise ValueError("templates must be a mapping of template name to its settings")
    for name, t in v.items():
        w = f"templates.{name}"
        if not isinstance(name, str) or not NAME_RE.match(name):
            raise ValueError(f"templates: bad template name {name!r}")
        if not isinstance(t, dict):
            raise ValueError(f"{w} must be a mapping")
        bad = set(t) - TEMPLATE_KEYS
        if bad:
            raise ValueError(f"{w}: unknown key(s) {', '.join(sorted(map(str, bad)))}")
        missing = [k for k in TEMPLATE_REQUIRED if k not in t]
        if missing:
            raise ValueError(f"{w}: missing required key(s) {', '.join(missing)}")
        if not isinstance(t["harness"], str) or not re.match(r"^[a-z][a-z0-9_-]{0,31}$", t["harness"]):
            raise ValueError(f"{w}.harness must be a lower-case name such as claude")
        if not isinstance(t["image"], str) or not IMAGE_RE.match(t["image"]):
            raise ValueError(f"{w}.image must be a docker image reference")
        if t["egress"] not in EGRESS_PROFILES:
            raise ValueError(f"{w}.egress must be one of {', '.join(EGRESS_PROFILES)}")
        for k in ("mounts", "mcp", "secrets"):
            if k in t:
                _id_list(t[k], f"{w}.{k}")
        b = t.get("budget_usd")
        if "budget_usd" in t and (isinstance(b, bool) or not isinstance(b, (int, float)) or b <= 0):
            raise ValueError(f"{w}.budget_usd must be a positive number of US dollars")
        for k in ("idle_sleep_s", "remove_after_s"):
            if k in t:
                _count(t[k], f"{w}.{k}")
        if "gate" in t:
            check_gate(t["gate"], w)
        if "setup" in t and (not isinstance(t["setup"], str) or len(t["setup"]) > 4000):
            raise ValueError(f"{w}.setup must be a script of at most 4000 characters (validated, not run in phase 1)")
        if "description" in t and (not isinstance(t["description"], str) or len(t["description"]) > 300):
            raise ValueError(f"{w}.description must be text of at most 300 characters")
    return v

MCP_SERVER_KEYS = {"name", "url", "auth", "production", "tools", "policy", "token_env"}
MCP_AUTH = ("token", "oauth-gateway")
MCP_RISKS = ("read", "mutating")
MCP_POLICIES = ("off", "allow", "ask")
MCP_SECRET_LIKE = re.compile(r"(token|password|passwd|secret|api_?key|bearer|credential|authorization)", re.I)
ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
MCP_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")
MCP_TOOL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")


def mcp_env_name(server_id: str) -> str:
    """The container variable that carries the token of one server: MCP_TOKEN_<ID> (upper case, other characters become `_`)."""
    return "MCP_TOKEN_" + re.sub(r"[^A-Za-z0-9]", "_", server_id).upper()


def mcp_policy(p):
    """A policy as written in the file: YAML 1.1 reads an unquoted `off` as the boolean false, which here means `off`."""
    return "off" if p is False else p


def mcp_default_policy(production: bool, risk: str) -> str:
    """MCP-1: a production server asks before a mutating tool and allows the read tools; other servers allow both."""
    return "ask" if production and risk == "mutating" else "allow"


def check_mcp_servers(v) -> dict:
    """The optional `mcp_servers:` block (docs/fleet/FLEET_SRS.md MCP-1): `{id: {name, url, auth, production, tools, policy, token_env}}`.
    Unknown keys, unknown tools in `policy`, bad risks or policies and a missing or unsafe URL are refused, each message names the server
    and the key. No token values in the file: a key that looks like a secret is refused, `token_env` is only the NAME of an environment
    variable, and the URL may not carry credentials. A refused value is never echoed in the message (it might be a pasted secret)."""
    if not isinstance(v, dict):
        raise ValueError("mcp_servers must be a mapping of server id to its settings")
    from urllib.parse import urlsplit
    envs: dict[str, str] = {}
    for sid, s in v.items():
        w = f"mcp_servers.{sid}"
        if not isinstance(sid, str) or not MCP_ID_RE.match(sid):
            raise ValueError("mcp_servers: bad server id (letters, digits, dot, dash, underscore)")
        if sid in ("airlock", "airlock-git"):
            raise ValueError(f"{w}: the id {sid!r} is reserved for the session's own gateway server")
        if not isinstance(s, dict):
            raise ValueError(f"{w} must be a mapping")
        for k in s:
            if k not in MCP_SERVER_KEYS:
                if isinstance(k, str) and MCP_SECRET_LIKE.search(k):
                    raise ValueError(f"{w}.{k}: no token or password values in the config file; name an environment variable with token_env "
                                     "and store the value with `airlock mcp token set`")
                raise ValueError(f"{w}: unknown key {str(k)[:40]!r}")
        if "url" not in s:
            raise ValueError(f"{w}: missing required key url (the server's host is the only host the session may reach for it)")
        url = s["url"]
        try:
            u = urlsplit(url) if isinstance(url, str) else None
            port = u.port if u else None
        except ValueError:
            u, port = None, None
        if not u or u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError(f"{w}.url must be an http or https URL with a host")
        if u.username or u.password or u.query or u.fragment or port == 0:
            raise ValueError(f"{w}.url must not carry credentials, a query or a fragment")
        if "name" in s and (not isinstance(s["name"], str) or not s["name"].strip() or len(s["name"]) > 80):
            raise ValueError(f"{w}.name must be text of 1 to 80 characters")
        auth = s.get("auth", "token")
        if auth not in MCP_AUTH:
            raise ValueError(f"{w}.auth must be one of {', '.join(MCP_AUTH)}")
        if "production" in s and not isinstance(s["production"], bool):
            raise ValueError(f"{w}.production must be true or false")
        if "token_env" in s:
            te = s["token_env"]
            if not isinstance(te, str) or not ENV_NAME_RE.match(te):
                raise ValueError(f"{w}.token_env must be the NAME of an environment variable (never a token value)")
            if auth != "token":
                raise ValueError(f"{w}.token_env only applies to auth: token")
        tools = s.get("tools", {})
        if not isinstance(tools, dict):
            raise ValueError(f"{w}.tools must be a mapping of tool name to read or mutating")
        for t, risk in tools.items():
            if not isinstance(t, str) or not MCP_TOOL_RE.match(t):
                raise ValueError(f"{w}.tools: bad tool name {str(t)[:40]!r}")
            if risk not in MCP_RISKS:
                raise ValueError(f"{w}.tools.{t}: risk must be one of {', '.join(MCP_RISKS)}")
        policy = s.get("policy", {})
        if not isinstance(policy, dict):
            raise ValueError(f"{w}.policy must be a mapping of tool name to off, allow or ask")
        for t, pol in policy.items():
            if t not in tools:
                raise ValueError(f"{w}.policy: unknown tool {str(t)[:40]!r} (not listed under tools)")
            if mcp_policy(pol) not in MCP_POLICIES:
                raise ValueError(f"{w}.policy.{t}: must be one of {', '.join(MCP_POLICIES)}")
        env = mcp_env_name(sid)
        if env in envs:
            raise ValueError(f"{w}: its token variable {env} is the same as the one of {envs[env]!r}; rename one of the ids")
        envs[env] = sid
    return v


def check_template_mcp(templates: dict, servers: dict) -> None:
    """With a registry, every `mcp` id of a template must name a server in it (without one, the lists are not checked: they were
    free text before the registry existed)."""
    if not servers:
        return
    for name, t in templates.items():
        bad = [m for m in (t.get("mcp") or []) if m not in servers]
        if bad:
            raise ValueError(f"templates.{name}.mcp: unknown server(s) {', '.join(bad)}; known: {', '.join(servers)}")


class Config(Strict):
    version: Literal[1] = 1
    include: list[str] = []
    defaults: dict[str, Any] = {}
    nodes: list[Node] = []
    operations: list[dict[str, Any]] = []
    environments: list[dict[str, Any]] = []
    query_patterns: list[dict[str, Any]] = []
    integrations: dict[str, Any] = {}
    fleet: dict[str, Any] = {}      # optional: see FLEET_KEYS and check_fleet above
    templates: dict[str, Any] = {}  # optional: session templates, see check_templates above
    mcp_servers: dict[str, Any] = {}  # optional: the MCP registry, see check_mcp_servers above

    @field_validator("fleet")
    @classmethod
    def _check_fleet(cls, v):
        return check_fleet(v)

    @field_validator("templates")
    @classmethod
    def _check_templates(cls, v):
        return check_templates(v)

    @field_validator("mcp_servers")
    @classmethod
    def _check_mcp_servers(cls, v):
        return check_mcp_servers(v)

    @model_validator(mode="after")
    def _check_template_mcp(self):
        check_template_mcp(self.templates, self.mcp_servers)
        return self

    def node(self, name: str) -> Node:
        for n in self.nodes:
            if n.name == name:
                return n
        raise ConfigError(f"unknown node {name!r}; known: {', '.join(n.name for n in self.nodes) or 'none'}")


def template_fields(tpl: str) -> set[str]:
    import string
    return {f for _, f, _, _ in string.Formatter().parse(tpl) if f}


def expand_link(tpl: str, node: Node) -> str | None:
    """Fill {instance_id}, {name}, {host}, {user}, {port}. Returns None when a value is unknown for this node,
    so a node without an EC2 id simply gets no link that needs one."""
    from urllib.parse import quote
    user = node.exec.user
    if user and "$" in user:
        user = resolve_env_user(user)
    vals = {"instance_id": node.resolved_instance_id(), "name": quote(node.name, safe="._-"), "host": node.host,
            "user": quote(user, safe="._-@") if user else None, "port": str(node.port), "context": None}
    fields = template_fields(tpl)
    if any(vals[f] is None for f in fields):
        return None
    return tpl.format(**vals)


def resolve_env_user(user: str) -> str | None:
    try:
        return resolve(user, "exec.user")
    except MissingSecret:
        return None


def compute_links(node: Node, templates: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, tpl in {**templates, **node.urls}.items():  # explicit node urls override a template of the same name
        url = expand_link(tpl, node)
        if url and url.startswith(LINK_SCHEMES):
            out[key] = url
    return out


def check_link_templates(templates) -> dict[str, str]:
    if not isinstance(templates, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in templates.items()):
        raise ConfigError("defaults.links must map a link name to a URL template")
    for k, v in templates.items():
        bad = template_fields(v) - LINK_VARS
        if bad:
            raise ConfigError(f"defaults.links.{k}: unknown placeholder(s) {', '.join('{' + b + '}' for b in sorted(bad))}; "
                              f"allowed: {', '.join('{' + x + '}' for x in sorted(LINK_VARS))}")
        if not v.startswith(LINK_SCHEMES):
            raise ConfigError(f"defaults.links.{k}: must start with http://, https:// or ssh://")
    return templates


def default_path() -> Path:
    return Path(os.environ.get("AIRLOCK_CONFIG") or HOME / "airlock.yaml")


def _duplicate_servers(text: str) -> list[str]:
    """Ids that appear twice under the top-level `mcp_servers:` (YAML would silently keep the last one, and that could swap a server's URL)."""
    try:
        root = yaml.compose(text)
    except yaml.YAMLError:
        return []
    if not isinstance(root, yaml.MappingNode):
        return []
    for k, v in root.value:
        if getattr(k, "value", None) == "mcp_servers" and isinstance(v, yaml.MappingNode):
            seen, dup = set(), []
            for kk, _ in v.value:
                if kk.value in seen:
                    dup.append(kk.value)
                seen.add(kk.value)
            return dup
    return []


def _read(path: Path) -> dict[str, Any]:
    text = path.read_text()
    data = json.loads(text) if path.suffix == ".json" else yaml.safe_load(text)
    if path.suffix != ".json":
        dup = _duplicate_servers(text)
        if dup:
            raise ConfigError(f"{path}: mcp_servers lists the id {dup[0]!r} twice")
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: top level must be a mapping")
    return data


def find_literal_secrets(obj: Any, where: str = "") -> list[str]:
    """Fields known to hold secrets must be references, never literal values."""
    bad: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            here = f"{where}.{k}" if where else str(k)
            if SECRET_KEYS.search(str(k)) and isinstance(v, str) and not REF_RE.match(v):
                bad.append(here)
            bad += find_literal_secrets(v, here)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            bad += find_literal_secrets(v, f"{where}[{i}]")
    return bad


def referenced_vars(obj: Any) -> set[str]:
    return set(VAR_RE.findall(json.dumps(obj)))


def load_config(path: str | Path | None = None) -> Config:
    path = Path(path) if path else default_path()
    if not path.exists():
        raise ConfigError(f"config file not found: {path}")
    raw = _read(path)
    for pattern in raw.get("include", []):
        for inc in sorted(glob.glob(str(path.parent / pattern))):
            extra = _read(Path(inc))
            for key in ("nodes", "operations", "environments", "query_patterns"):
                if key in extra:
                    raw.setdefault(key, []).extend(extra.pop(key))
            if extra:
                raise ConfigError(f"{inc}: only nodes/operations/environments/query_patterns may be included")
    secrets = find_literal_secrets(raw)
    if secrets:
        raise ConfigError("literal value in secret field (use ${VAR} or secret:<name>): " + ", ".join(secrets))
    if "mcp_servers" in raw:     # before pydantic: its messages echo the input, and a bad value here may be a pasted token
        try:
            check_mcp_servers(raw["mcp_servers"])
        except ValueError as e:
            raise ConfigError(f"{path}: {e}") from None
    dex = (raw.get("defaults") or {}).get("exec", {})
    for n in raw.get("nodes", []):
        n["exec"] = {**dex, **(n.get("exec") or {})}
    try:
        cfg = Config.model_validate(raw)
    except ValidationError as e:
        raise ConfigError(f"{path}: {e}") from e
    names = [n.name for n in cfg.nodes]
    for n in cfg.nodes:
        if not NAME_RE.match(n.name):
            raise ConfigError(f"node name {n.name!r} must match {NAME_RE.pattern}")
    templates = check_link_templates((cfg.defaults or {}).get("links", {}))
    for n in cfg.nodes:
        for k, v in n.urls.items():
            bad = template_fields(v) - LINK_VARS
            if bad:
                raise ConfigError(f"node {n.name} urls.{k}: unknown placeholder(s) {', '.join(sorted(bad))}")
        n._links = compute_links(n, templates)
    dup = {x for x in names if names.count(x) > 1}
    if dup:
        raise ConfigError(f"duplicate node names: {', '.join(sorted(dup))}")
    from . import envs, patterns  # unknown keys are errors in environments and query patterns too (SPEC 7.3)
    envs.environments(cfg)
    for raw_p in cfg.query_patterns:
        try:
            patterns.Pattern.model_validate(raw_p)
        except ValidationError as e:
            raise ConfigError(f"query pattern {raw_p.get('name', '?')!r}: {e}") from e
    return cfg


def missing_vars(cfg: Config) -> list[str]:
    return sorted(v for v in referenced_vars(cfg.model_dump()) if v not in os.environ)


def resolve(value: str | None, where: str = "") -> str | None:
    """Expand a ${VAR} or secret:<name> reference. Raises MissingSecret naming `where`."""
    if value is None:
        return None
    if value.startswith("secret:"):
        f = HOME / "secrets" / value[7:]
        if not f.exists():
            raise MissingSecret(f"{where}: secret {value[7:]!r} not found at {f}")
        return f.read_text().strip()

    def sub(m: re.Match[str]) -> str:
        v = os.environ.get(m.group(1))
        if v is None:
            raise MissingSecret(f"{where}: environment variable {m.group(1)} is not set")
        return v

    return VAR_RE.sub(sub, value)


TOKEN_FILE = HOME / "secrets" / "claude_oauth_token"


def claude_oauth_token() -> str | None:
    """Long-lived subscription token from `claude setup-token`: $CLAUDE_CODE_OAUTH_TOKEN, else ~/.airlock/secrets/claude_oauth_token.

    The file must not be readable by others (like an ssh key); a loose file is an error, not silently ignored."""
    t = os.environ.get("CLAUDE_CODE_OAUTH_TOKEN")
    f = HOME / "secrets" / "claude_oauth_token"
    if not t and f.exists():
        if f.stat().st_mode & 0o077:
            raise ConfigError(f"{f} is readable by other users: run chmod 600 {f}")
        t = f.read_text()
    t = (t or "").strip()
    return t if t and not any(c.isspace() for c in t) else None


def save_claude_oauth_token(token: str) -> Path:
    token = token.strip()
    if len(token) < 20 or any(c.isspace() for c in token):
        raise ConfigError("that does not look like a token (expected one long string from `claude setup-token`)")
    f = HOME / "secrets" / "claude_oauth_token"
    f.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(token + "\n")
    f.chmod(0o600)
    return f


def remove_claude_oauth_token() -> bool:
    f = HOME / "secrets" / "claude_oauth_token"
    if f.exists():
        f.unlink()
        return True
    return False


def claude_token_status() -> tuple[str, str]:
    """(state, detail) for the UI: state is `env`, `file`, `none` or `error`. Never returns the token."""
    if os.environ.get("CLAUDE_CODE_OAUTH_TOKEN", "").strip():
        return "env", "from the CLAUDE_CODE_OAUTH_TOKEN variable of this server"
    try:
        return ("file", "saved in ~/.airlock/secrets") if claude_oauth_token() else ("none", "")
    except ConfigError as e:
        return "error", str(e)


LOGIN_USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")
_LOGIN_FROM_UI: set[str] = set()   # env vars this process set from the Settings tab (so removing it can unset them)


def save_node_login(user: str, password: str) -> None:
    """Keep the login used to inject the session key and the passwordless sudoers file on the nodes in memory only.

    It is held as USER_NAME / USER_PASSWORD in this process, which is what node access, ssh/ssh_sudo exec, AWS import,
    gateway sessions and log redaction already read. Nothing is written to disk; a restart forgets it."""
    user = user.strip()
    if not LOGIN_USER_RE.match(user):
        raise ConfigError("user name: letters, digits, . _ - only (it is written into the sudoers rule)")
    if not password or "\n" in password or "\r" in password:
        raise ConfigError("password is empty or contains a line break")
    if {"USER_NAME", "USER_PASSWORD"} & (set(os.environ) - _LOGIN_FROM_UI):
        raise ConfigError("USER_NAME / USER_PASSWORD are set in the environment of this server and take precedence: unset them to use this form")
    os.environ["USER_NAME"], os.environ["USER_PASSWORD"] = user, password
    _LOGIN_FROM_UI.update(("USER_NAME", "USER_PASSWORD"))


def remove_node_login() -> bool:
    had = bool(_LOGIN_FROM_UI)
    for var in _LOGIN_FROM_UI:
        os.environ.pop(var, None)
    _LOGIN_FROM_UI.clear()
    return had


def node_login_status() -> tuple[str, str]:
    """(state, detail) for the UI: `env` (from the server's environment), `memory` (entered in Settings) or `none`.
    detail is the user name, never the password."""
    if not (os.environ.get("USER_NAME") and os.environ.get("USER_PASSWORD")):
        return "none", ""
    return ("memory" if _LOGIN_FROM_UI else "env"), os.environ["USER_NAME"]


def check_claude_token(token: str, timeout: float = 8.0) -> str:
    """Ask the API whether the token is accepted: `valid`, `invalid` (HTTP 401) or `unknown` (offline, proxy, anything else).

    GET /v1/models costs no inference. The token only goes in a request header, never in a URL, argv or message."""
    import urllib.error
    import urllib.request
    req = urllib.request.Request("https://api.anthropic.com/v1/models?limit=1", headers={
        "Authorization": f"Bearer {token}", "anthropic-beta": "oauth-2025-04-20", "anthropic-version": "2023-06-01"})
    try:
        with urllib.request.urlopen(req, timeout=timeout):
            return "valid"
    except urllib.error.HTTPError as e:
        return "invalid" if e.code == 401 else "unknown"
    except Exception:
        return "unknown"


EXTRA_SECRETS: set[str] = set()  # values registered at runtime (the gateway adds every value from its secrets dir)


def register_secret(value: str) -> None:
    if value and len(value) >= 4:
        EXTRA_SECRETS.add(value)


def secret_values() -> list[str]:
    vals = [os.environ[v] for v in SECRET_VARS if os.environ.get(v)] + sorted(EXTRA_SECRETS, key=len, reverse=True)
    try:
        t = claude_oauth_token()
    except ConfigError:
        t = None
    try:
        from . import mcpreg
        extra = mcpreg.stored_secret_values()
    except Exception:       # noqa: BLE001 - redaction must never fail because the token store is unreadable
        extra = []
    return vals + ([t] if t else []) + extra


def redact(text: str) -> str:
    for s in secret_values():
        text = text.replace(s, "***")
    return text


def export_config(cfg: Config) -> str:
    """Config export: drops local nodes and refuses to emit secret values."""
    data = cfg.model_dump(exclude_none=True)
    data["nodes"] = [n for n in data["nodes"] if not n.get("local")]
    out = yaml.safe_dump(data, sort_keys=False)
    leaked = [v for v in secret_values() if v in out]
    if leaked:
        raise ConfigError("export refused: output contains the value of a secret variable")
    return out


# --- write-back: UI and CLI edits go to the config file, which stays the source of truth (SPEC 7.3) ---

def _round_trip():
    from ruamel.yaml import YAML
    y = YAML()
    y.preserve_quotes = True
    y.indent(mapping=2, sequence=4, offset=2)
    y.width = 4096
    return y


def _edit(path: str | Path | None, mutate) -> Config:
    """Apply `mutate` to the raw file, validate the result with the real loader, then replace atomically.
    Comments and layout of the YAML file are preserved. A change that fails validation is never written."""
    import io
    path = Path(path) if path else default_path()
    if not path.exists():
        raise ConfigError(f"config file not found: {path}")
    if path.suffix == ".json":
        data = json.loads(path.read_text())
        mutate(data)
        out = json.dumps(data, indent=2) + "\n"
    else:
        y = _round_trip()
        data = y.load(path.read_text()) or {}
        mutate(data)
        buf = io.StringIO()
        y.dump(data, buf)
        out = buf.getvalue()
    tmp = path.with_name(f"{path.stem}.airlock-tmp{path.suffix}")
    tmp.write_text(out)
    try:
        cfg = load_config(tmp)  # raises ConfigError on a bad change; _guard removes the temp file
    except yaml.YAMLError as ex:
        raise ConfigError(f"that change would produce an invalid YAML file, nothing was written: {ex}") from ex
    os.replace(tmp, path)
    return cfg


def _empty_list(data, key: str) -> None:
    """Set a round-tripped YAML list to `[]`. Emptying a list that has comments before its first item makes ruamel
    emit an invalid file (the comment lines swallow the next key), so the comments move above the key instead."""
    from ruamel.yaml.comments import CommentedSeq
    old = data[key]
    lines = [t.value.rstrip("\n").lstrip("# ").strip() for t in ((old.ca.comment or [None, []])[1] or [])]
    empty = CommentedSeq()
    empty.fa.set_flow_style()
    data[key] = empty
    data.ca.items.pop(key, None)
    if lines:
        data.yaml_set_comment_before_after_key(key, before="\n".join(lines))


def _own_node(data: dict, name: str) -> dict:
    for n in data.get("nodes") or []:
        if n.get("name") == name:
            return n
    raise ConfigError(f"node {name!r} is not defined in this file (unknown, or defined in an included file)")


def add_node(path, spec: dict) -> Config:
    def mutate(data):
        nodes = data.setdefault("nodes", [])
        if any(n.get("name") == spec["name"] for n in nodes):
            raise ConfigError(f"node {spec['name']!r} already exists")
        if hasattr(nodes, "fa") and nodes.fa.flow_style():   # an emptied `nodes: []` grows into a normal block list
            nodes.fa.set_block_style()
        nodes.append(spec)
    return _guard(path, mutate)


def remove_nodes(path, names: list[str]) -> Config:
    if not names:
        raise ConfigError("select at least one node")

    def mutate(data):
        for name in names:
            _own_node(data, name)
        keep = [n for n in data["nodes"] if n.get("name") not in set(names)]
        if keep or not hasattr(data["nodes"], "ca"):
            data["nodes"] = keep
        else:
            _empty_list(data, "nodes")
    return _guard(path, mutate)


def remove_node(path, name: str) -> Config:
    return remove_nodes(path, [name])


def rename_node(path, old: str, new: str) -> Config:
    new = new.strip()
    if not NAME_RE.match(new):
        raise ConfigError(f"node name {new!r} must match {NAME_RE.pattern}")

    def mutate(data):
        n = _own_node(data, old)
        if new != old and any(x.get("name") == new for x in data["nodes"]):
            raise ConfigError(f"node {new!r} already exists")
        n["name"] = new
    return _guard(path, mutate)


def set_exec_mode(path, name: str, mode: str) -> Config:
    if mode not in ("direct", "ssh", "ssh_sudo"):
        raise ConfigError(f"bad execution mode {mode!r}")

    def mutate(data):
        n = _own_node(data, name)
        n.setdefault("exec", {})["mode"] = mode
    return _guard(path, mutate)


def parse_kv(text: str) -> dict[str, str]:
    out = {}
    for part in filter(None, (x.strip() for x in text.split(","))):
        if "=" not in part:
            raise ConfigError(f"bad tag {part!r}, use key=value")
        k, v = part.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def parse_list(text: str) -> list[str]:
    return [x.strip() for x in text.split(",") if x.strip()]


def edit_meta(path, names: list[str], *, add_labels: list[str] = (), remove_labels: list[str] = (),
              replace_labels: list[str] | None = None) -> Config:
    """Edit the labels of one or many nodes."""
    if not names:
        raise ConfigError("select at least one node")

    def mutate(data):
        for name in names:
            n = _own_node(data, name)
            if replace_labels is not None:
                n["labels"] = list(replace_labels)
            labels = list(n.get("labels") or [])
            labels += [l for l in add_labels if l not in labels]
            labels = [l for l in labels if l not in set(remove_labels)]
            if labels:
                n["labels"] = labels
            else:
                n.pop("labels", None)
    return _guard(path, mutate)


def set_fleet_limit(path, kind: str, name: str, limit: int | None) -> Config:
    """NOD-4: persist one limit into the `fleet:` block of the config file (comments and layout kept, the result validated before
    it replaces the file). kind: `user` (fleet.quotas[name]), `node` (fleet.node_slots[name]) or `default` (fleet.max_sessions_per_user,
    name ignored). `limit=None` removes it."""
    if kind not in ("user", "node", "default"):
        raise ConfigError("kind is user, node or default")
    if limit is not None:
        try:
            _count(limit, "the limit")
        except ValueError as ex:
            raise ConfigError(str(ex)) from None
    if kind != "default" and not USER_RE.match(name or ""):
        raise ConfigError(f"bad {kind} name")
    key = {"user": "quotas", "node": "node_slots"}.get(kind)

    def mutate(data):
        fl = data.get("fleet")
        if fl is None:
            if limit is None:
                return
            fl = data["fleet"] = {}
        if key is None:
            if limit is None:
                fl.pop("max_sessions_per_user", None)
            else:
                fl["max_sessions_per_user"] = limit
            return
        m = fl.get(key)
        if m is None:
            if limit is None:
                return
            m = fl[key] = {}
        if limit is None:
            m.pop(name, None)
            if not m:
                fl.pop(key, None)
        else:
            m[name] = limit
    return _guard(path, mutate)


def _guard(path, mutate) -> Config:
    """_edit, but a failed validation leaves no temp file behind."""
    p = Path(path) if path else default_path()
    tmp = p.with_name(f"{p.stem}.airlock-tmp{p.suffix}")
    try:
        return _edit(path, mutate)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def node_spec(name: str, host: str, *, port: int = 22, user: str = "", mode: str = "ssh",
) -> dict:
    """Build a node entry from simple form fields."""
    spec: dict = {"name": name.strip(), "host": host.strip()}
    if port != 22:
        spec["port"] = port
    ex: dict = {"mode": mode}
    if user.strip():
        ex["user"] = user.strip()
    spec["exec"] = ex
    return spec
