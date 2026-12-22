"""Poppy 1.0 discovery for Django."""

from typing import Literal, TypedDict, TypeVar

__all__ = ["PoppySettings"]

_T = TypeVar("_T")
_Items = list[_T] | tuple[_T, ...]


class _Identity(TypedDict):
    name: str
    domain: str


class _Organization(_Identity, total=False):
    logo_uri: str


class _Web(TypedDict, total=False):
    disabled: bool
    unscoped: bool
    browser_session_endpoint: str


class _ScopeHint(TypedDict):
    changes: Literal["none", "reversible", "irreversible"]
    personal_data: bool


class _Issuer(TypedDict):
    issuer: str


class _OAuth(_Issuer, total=False):
    disabled: bool
    scopes_supported: _Items[str]
    scopes: dict[str, str]
    scope_hints: dict[str, _ScopeHint]


class _API(TypedDict):
    type: Literal["openapi", "mcp"]
    url: str
    description: str


class _Tasks(TypedDict):
    endpoint: str


class _Conversation(_Tasks):
    type: str
    description: str


class _Protocol(_Conversation, total=False):
    access: Literal["session", "signed_in"]


class _Agent(TypedDict):
    protocols: _Items[_Protocol]


class _RequiredSettings(TypedDict):
    organization: _Organization


class PoppySettings(_RequiredSettings, total=False):
    """Optional type annotation for POPPY in settings.py."""

    protocol_version: Literal["1.0"]
    supported_versions: dict[str, str]
    web: _Web
    apis: _Items[_API]
    oauth: _OAuth
    agent: _Agent
    tasks: _Tasks
    extensions: dict[str, _Items[dict[str, object]]]
    hosts: _Items[str]
    enabled: bool
    manage_oauth_route: bool
    cache_control: str
