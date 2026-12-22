from __future__ import annotations

import json
import logging
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from ipaddress import IPv4Address
from types import MappingProxyType
from typing import Final, NewType, cast
from urllib.parse import unquote, urlsplit

from django.core.exceptions import ImproperlyConfigured

Host = NewType("Host", str)
Fields = dict[str, object]

POPPY: Final = "/.well-known/poppy.json"
OAUTH: Final = "/.well-known/oauth-protected-resource"
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_STANDARD = frozenset(
    {
        "browser-control",
        "disclosures",
        "links",
        "mediated-sign-in",
        "operations",
        "ucp",
    }
)
_RESERVED = frozenset(
    {
        "grant_type",
        "scope",
        "client_id",
        "client_secret",
        "client_assertion",
        "client_assertion_type",
        "resource",
        "sign_in_id",
        "one_time_code",
    }
)


def _fields(value: object, path: str, allowed: str = "") -> Fields:
    if not isinstance(value, dict):
        raise ImproperlyConfigured(f"{path} must be a dictionary")
    if not all(isinstance(key, str) for key in cast(dict[object, object], value)):
        raise ImproperlyConfigured(f"{path} requires string keys")
    fields = cast(Fields, value)
    if allowed and (unknown := fields.keys() - allowed.split()):
        raise ImproperlyConfigured(
            f"Unknown field in {path}: {min(unknown)!r}; expected {allowed}"
        )
    return fields


def _items(value: object, path: str) -> Sequence[object]:
    if not isinstance(value, (list, tuple)):
        raise ImproperlyConfigured(f"{path} must be a list")
    return cast(Sequence[object], value)


def _text(value: object, path: str) -> str:
    if not isinstance(value, str) or not value:
        raise ImproperlyConfigured(f"{path} must be nonempty text")
    # Python strip() leaves the BOM that JavaScript consumers trim from tokens.
    if value != value.strip() or "\ufeff" in value:
        raise ImproperlyConfigured(
            f"{path} must not contain surrounding whitespace or a BOM"
        )
    return value


def _flag(value: object, path: str) -> bool:
    if not isinstance(value, bool):
        raise ImproperlyConfigured(f"{path} must be a boolean")
    return value


def _host(value: object, path: str = "Host") -> Host:
    host = _text(value, path)
    name, sep, port = host.partition(":")
    # Django also accepts wildcards in settings and doesn't validate the port range.
    if len(name) > 253 or not re.fullmatch(rf"{_LABEL}(?:\.{_LABEL})+", name):
        raise ImproperlyConfigured("Use an exact dotted host, e.g. example.com")
    if sep and (
        not re.fullmatch("[1-9][0-9]{0,4}", port) or int(port) > 65535 or port == "443"
    ):
        raise ImproperlyConfigured("Use a non-default port from 1 to 65535; omit :443")
    # Browsers can interpret numeric DNS labels as abbreviated, octal or hex IPv4.
    if re.fullmatch(r"(?:[0-9]+|0[xX][0-9a-fA-F]*)", name.rpartition(".")[2]):
        try:
            if IPv4Address(name).is_unspecified:
                raise ValueError
        except ValueError:
            raise ImproperlyConfigured(
                "Use a canonical, nonzero IPv4 address"
            ) from None
    return Host(host.lower())


def _https(
    value: object, path: str, *, base: bool = False, exclude: tuple[str, ...] = ()
) -> Host:
    url = _text(value, path)
    # urlsplit strips control characters and accepts credentials and malformed escapes.
    if not url.startswith("https://") or re.search(
        r"[^A-Za-z0-9._~:/?@!$&'()*+,;=%-]|%(?![0-9a-fA-F]{2})", url
    ):
        raise ImproperlyConfigured(
            f"{path} needs a percent-encoded HTTPS URL without a fragment"
        )
    if base and "?" in url:
        raise ImproperlyConfigured(f"{path} must not include a query")
    parts = urlsplit(url)
    if exclude and unquote(parts.path) in exclude:
        raise ImproperlyConfigured(f"{path} cannot point to a managed path")
    try:
        return _host(parts.netloc)
    except ImproperlyConfigured:
        raise ImproperlyConfigured(
            f"Invalid authority in {path}; omit credentials and :443"
        ) from None


def _scope(value: object) -> None:
    # RFC 6749 scope tokens exclude space, double quote, backslash and non-ASCII.
    if not re.fullmatch(r"[\x21\x23-\x5b\x5d-\x7e]+", _text(value, "Scope")):
        raise ImproperlyConfigured("Use an RFC 6749 scope token")


def _oauth(value: object) -> tuple[Fields, Fields]:
    auth = _fields(
        value, "oauth", "issuer disabled scopes_supported scopes scope_hints"
    ).copy()
    _https(auth.get("issuer"), "oauth.issuer", base=True)
    _flag(auth.get("disabled", False), "oauth.disabled")
    for key, description in _fields(auth.get("scopes", {}), "oauth.scopes").items():
        _scope(key)
        _text(description, "Scope description")
    for key, hint in _fields(auth.get("scope_hints", {}), "oauth.scope_hints").items():
        _scope(key)
        fields = _fields(hint, "Scope hint", "changes personal_data")
        if fields.get("changes") not in ("none", "reversible", "irreversible"):
            raise ImproperlyConfigured("Invalid scope hint changes")
        _flag(fields.get("personal_data"), "personal_data")
    metadata: Fields = {"authorization_servers": [auth["issuer"]]}
    if scopes := _items(auth.pop("scopes_supported", []), "oauth.scopes_supported"):
        for scope in scopes:
            _scope(scope)
        metadata["scopes_supported"] = scopes
    return auth, metadata


def _extensions(value: object, sign_in: bool, browser_join: bool) -> Fields:
    extensions = _fields(value, "extensions")
    for name, versions in extensions.items():
        if name == "mediated-sign-in" and not sign_in:
            raise ImproperlyConfigured("Mediated sign-in requires an enabled issuer")
        if name not in _STANDARD:
            domain, _, suffix = name.partition("/")
            if ":" in domain or not re.fullmatch(r"\S+", suffix):
                raise ImproperlyConfigured(
                    "Namespace custom extensions as example.com/name"
                )
            _host(domain)
        entries = _items(versions, "Extension versions")
        if not entries:
            raise ImproperlyConfigured("List at least one version per extension")
        for entry in entries:
            extension = _fields(entry, "Extension")
            version = _text(extension.get("version"), "Extension version")
            if "endpoint" in extension:
                _https(extension["endpoint"], "Extension endpoint")
            if not browser_join and (
                (name == "browser-control" and version == "1")
                or (name == "operations" and version == "3" and "endpoint" in extension)
            ):
                raise ImproperlyConfigured(
                    f"{name} requires web.browser_session_endpoint"
                )
            if name == "mediated-sign-in" and version == "1":
                _mediated(extension)
    return extensions


def _mediated(extension: Fields) -> None:
    fields = _items(extension.get("fields"), "Mediated fields")
    scopes = _items(extension.get("scopes"), "Mediated scopes")
    if not fields or not scopes:
        raise ImproperlyConfigured("Mediated sign-in requires fields and scopes")
    for field in fields:
        item = _fields(field, "Mediated field")
        if _text(item.get("name"), "Field name") in _RESERVED:
            raise ImproperlyConfigured("Reserved mediated sign-in field name")
        _text(item.get("label"), "Field label")
        _flag(item.get("secret"), "Field secret")
    for scope in scopes:
        _scope(scope)


def _agent(value: object, sign_in: bool, extensions: Fields) -> Host | None:
    agent = _fields(value, "agent", "protocols")
    protocols = _items(agent.get("protocols"), "agent.protocols")
    if not protocols:
        raise ImproperlyConfigured("List at least one agent protocol")
    profile_host = None
    for entry in protocols:
        protocol = _fields(entry, "Protocol", "type endpoint description access")
        kind = _text(protocol.get("type"), "Protocol type")
        _text(protocol.get("description"), "Protocol description")
        endpoint = protocol.get("endpoint")
        host = _https(endpoint, "Protocol endpoint")
        if kind == "ucp":
            if "ucp" not in extensions:
                raise ImproperlyConfigured("UCP Ask requires extensions.ucp")
            if endpoint != f"https://{host}/.well-known/ucp" or profile_host not in (
                None,
                host,
            ):
                raise ImproperlyConfigured(
                    "Use the Company's UCP profile at /.well-known/ucp"
                )
            profile_host = host
        if "access" not in protocol:
            continue
        if kind != "poppy" or protocol["access"] not in ("session", "signed_in"):
            raise ImproperlyConfigured("Use session or signed_in for Poppy access")
        if protocol["access"] == "signed_in" and not sign_in:
            raise ImproperlyConfigured("signed_in requires an enabled issuer")
    return profile_host


def _channels(config: Fields, sign_in: bool) -> Host | None:
    web = _fields(
        config.get("web", {}), "web", "disabled unscoped browser_session_endpoint"
    )
    disabled = _flag(web.get("disabled", False), "web.disabled")
    unscoped = _flag(web.get("unscoped", False), "web.unscoped")
    if "browser_session_endpoint" in web:
        _https(
            web["browser_session_endpoint"], "web.browser_session_endpoint", base=True
        )
        if disabled:
            raise ImproperlyConfigured("Disabled web cannot offer browser join")
    elif unscoped:
        raise ImproperlyConfigured("web.unscoped requires browser_session_endpoint")
    apis = _items(config.get("apis", []), "apis")
    for index, item in enumerate(apis):
        path = f"apis[{index}]"
        api = _fields(item, path, "type url description")
        if api.get("type") not in ("mcp", "openapi"):
            raise ImproperlyConfigured(f"Use mcp or openapi for {path}.type")
        _https(api.get("url"), f"{path}.url")
        _text(api.get("description"), f"{path}.description")
    extensions = _extensions(
        config.get("extensions", {}), sign_in, "browser_session_endpoint" in web
    )
    if "tasks" in config:
        tasks = _fields(config["tasks"], "tasks", "endpoint")
        _https(tasks.get("endpoint"), "tasks.endpoint")
    if "agent" in config:
        return _agent(config["agent"], sign_in, extensions)
    if disabled and not apis:
        raise ImproperlyConfigured("Disabled web requires an API or agent")
    return None


def _hosts(value: object) -> set[Host]:
    hosts = {_host(item) for item in _items(value, "hosts")}
    if not hosts:
        raise ImproperlyConfigured("hosts must not be empty")
    return hosts


def _overrides(
    hosts: set[Host], enabled: bool, env: Mapping[str, str], *, fixed_host: bool
) -> set[Host]:
    try:
        if "POPPY_ENABLED" in env:
            enabled = {"true": True, "false": False}[env["POPPY_ENABLED"].lower()]
        if "POPPY_HOSTS" in env:
            override = _hosts(json.loads(env["POPPY_HOSTS"]))
            if fixed_host and hosts != override:
                raise ImproperlyConfigured("Host-specific links cannot move hosts")
            hosts = override
    except (KeyError, ValueError, RecursionError, ImproperlyConfigured):
        # An invalid deployment override must not stop unrelated Django pages.
        logging.getLogger(__name__).warning(
            "Invalid POPPY_ENABLED or POPPY_HOSTS; discovery disabled"
        )
        return set()
    return hosts if enabled else set()


def _check_keys(value: object) -> None:
    # json.dumps coerces numeric keys, potentially duplicating a public string key.
    if isinstance(value, dict):
        fields = _fields(cast(dict[object, object], value), "Extension JSON")
        for child in fields.values():
            _check_keys(child)
    elif isinstance(value, (list, tuple)):
        for child in cast(Sequence[object], value):
            _check_keys(child)


def _encode(document: Fields) -> bytes:
    try:
        # Python emits NaN and Infinity by default, but neither is JSON.
        return json.dumps(document, allow_nan=False, separators=(",", ":")).encode()
    except (ValueError, TypeError, RecursionError):
        raise ImproperlyConfigured(
            "Poppy metadata must contain only public JSON data"
        ) from None


@dataclass(frozen=True)
class Discovery:
    paths: tuple[str, ...]
    documents: Mapping[tuple[str, str], bytes]
    cache_control: str


def configure(value: object, env: Mapping[str, str]) -> Discovery:
    if value is None:
        raise ImproperlyConfigured("POPPY is required in Django settings")
    config = _fields(
        value,
        "POPPY",
        "organization protocol_version supported_versions web apis "
        "agent tasks extensions oauth hosts enabled manage_oauth_route cache_control",
    )
    organization = _fields(
        config.get("organization"), "organization", "name domain logo_uri"
    )
    _text(organization.get("name"), "organization.name")
    domain = _host(organization.get("domain"), "organization.domain")
    if "logo_uri" in organization:
        _https(organization["logo_uri"], "organization.logo_uri")
    if config.get("protocol_version", "1.0") != "1.0":
        raise ImproperlyConfigured("Only Poppy 1.0 is supported")
    hosts = _hosts(config["hosts"]) if "hosts" in config else {domain}
    manage = _flag(config.get("manage_oauth_route", True), "manage_oauth_route")
    paths = (POPPY, OAUTH) if manage else (POPPY,)
    cache = _text(config.get("cache_control", "public, max-age=3600"), "cache_control")
    # Django's header checks do not catch an unfinished quoted directive.
    if (
        not cache.isascii()
        or not cache.isprintable()
        or not re.fullmatch(r'(?:[^"\\]|"(?:[^"\\]|\\.)*")+', cache)
    ):
        raise ImproperlyConfigured(
            "cache_control must be printable ASCII with balanced quoting"
        )
    versions = _fields(config.get("supported_versions", {}), "supported_versions")
    for version, url in versions.items():
        if not re.fullmatch(r"[0-9]+\.[0-9]+", version) or version == "1.0":
            raise ImproperlyConfigured("Specify another version as major.minor")
        if hosts - {_https(url, "supported_versions", exclude=paths)}:
            raise ImproperlyConfigured("Version links must match the serving host")

    public = ("apis", "agent", "tasks", "extensions", "supported_versions")
    document = {key: config[key] for key in public if key in config}
    document.update(protocol_version="1.0", web=config.get("web", {}))
    auth: Fields = {}
    metadata: Fields = {}
    if "oauth" in config:
        auth, metadata = _oauth(config["oauth"])
        document["auth"] = auth
    profile = _channels(config, bool(auth) and not auth.get("disabled"))
    if profile and hosts != {profile}:
        raise ImproperlyConfigured("UCP profile must match the serving host")
    hosts = _overrides(
        hosts,
        _flag(config.get("enabled", True), "enabled"),
        env,
        fixed_host=bool(versions or profile),
    )

    document["organization"] = {**organization, "domain": domain}
    default_document = _encode(document)
    _check_keys(document.get("extensions"))

    documents: dict[tuple[str, str], bytes] = {}
    for host in hosts:
        documents[POPPY, host] = (
            default_document
            if host == domain
            else _encode({**document, "organization": {**organization, "domain": host}})
        )
        if manage and metadata:
            documents[OAUTH, host] = _encode(
                {**metadata, "resource": f"https://{host}"}
            )
    return Discovery(paths, MappingProxyType(documents), cache)
