import json
import os
from pathlib import Path

import pytest
from django.core.exceptions import ImproperlyConfigured

from django_poppy.config import OAUTH, POPPY, configure

DOMAIN = "example.test"
ORG = {"name": "Example", "domain": DOMAIN}
ISSUER = "https://auth.example.test/shop"
JOIN = "https://example.test/join"
AGENT = {
    "type": "poppy",
    "endpoint": "https://example.test/chat",
    "description": "Help",
}
MEDIATED = {
    "version": "1",
    "fields": [{"name": "pin", "secret": True, "label": "PIN"}],
    "scopes": ["read"],
}


def test_public_documents_are_frozen_at_startup():
    oauth = {
        "issuer": ISSUER,
        "scopes": {"read": "Read orders"},
        "scope_hints": {"read": {"changes": "none", "personal_data": True}},
    }
    channels = {
        "web": {"browser_session_endpoint": JOIN, "unscoped": True},
        "apis": [
            {
                "type": "openapi",
                "url": "https://example.test/schema",
                "description": "Orders",
            },
            {
                "type": "mcp",
                "url": "https://example.test/mcp",
                "description": "Catalog",
            },
        ],
        "agent": {"protocols": [{**AGENT, "access": "signed_in"}]},
        "tasks": {"endpoint": "https://example.test/tasks"},
        "extensions": {
            "example.test/support": [{"version": "1", "options": {"public": True}}],
            "mediated-sign-in": [MEDIATED],
        },
        "supported_versions": {"0.9": "https://example.test/old.json"},
    }
    organization = {**ORG, "logo_uri": "https://example.test/logo"}
    settings = {
        "organization": organization.copy(),
        "oauth": {**oauth, "scopes_supported": ["read"]},
        **channels,
    }
    discovery = configure(settings, {})
    with pytest.raises(TypeError, match="does not support item assignment"):
        discovery.documents[POPPY, DOMAIN] = b"changed"
    settings["organization"]["name"] = "New"
    assert json.loads(discovery.documents[POPPY, DOMAIN]) == {
        "organization": organization,
        "protocol_version": "1.0",
        "auth": oauth,
        **channels,
    }
    assert json.loads(discovery.documents[OAUTH, DOMAIN]) == {
        "resource": "https://example.test",
        "authorization_servers": [ISSUER],
        "scopes_supported": ["read"],
    }


def test_agent_only_and_disabled_sign_in_retain_issuer():
    auth = {"issuer": ISSUER, "disabled": True}
    discovery = configure(
        {
            "organization": ORG,
            "web": {"disabled": True},
            "agent": {"protocols": [AGENT]},
            "oauth": {**auth, "scopes_supported": []},
        },
        {},
    )
    assert json.loads(discovery.documents[POPPY, DOMAIN])["auth"] == auth
    assert json.loads(discovery.documents[OAUTH, DOMAIN]) == {
        "resource": "https://example.test",
        "authorization_servers": [ISSUER],
    }


@pytest.mark.parametrize(
    "host",
    [
        "999.999.999.999",
        "0177.0.0.1",
        "0.0.0.0",
        "127.1",
        "0x7f.0.0.1",
        "localhost",
        "example.test:8443:443",
        "example.test:",
        "example.test:443",
        "example.test:080",
        "example.test:65536",
        "example.test.",
        "a..test",
        "*.test",
        "user@example.test",
    ],
)
def test_reject_invalid_authorities(host):
    with pytest.raises(
        ImproperlyConfigured, match="dotted host|non-default port|nonzero IPv4"
    ):
        configure({"organization": ORG, "hosts": [host]}, {})


@pytest.mark.parametrize(
    "extra,reason",
    [
        ({"hosts": []}, "hosts must not be empty"),
        ({"hosts": DOMAIN}, "hosts must be a list"),
        ({"enable": True}, "Unknown field in POPPY: 'enable'"),
        ({"enabled": "false"}, "enabled must be a boolean"),
        ({"organization": {"domain": DOMAIN, "name": " "}}, "organization.name"),
        ({"protocol_version": 1.0}, "Only Poppy 1.0"),
        ({"cache_control": "public\r\nFoo: bar"}, "cache_control"),
        ({"web": None}, "web must be a dictionary"),
        ({"web": {"disabled": True}}, "requires an API or agent"),
        (
            {
                "web": {"disabled": True, "browser_session_endpoint": JOIN},
                "agent": {"protocols": [AGENT]},
            },
            "cannot offer browser join",
        ),
        ({"web": {"unscoped": True}}, "unscoped requires"),
        ({"web": {"browser_session_endpoint": JOIN + "?"}}, "must not include a query"),
        (
            {"apis": [{"type": "mcp", "url": JOIN + "#foo", "description": "Catalog"}]},
            "fragment",
        ),
        (
            {"apis": [{"type": "graphql", "url": JOIN, "description": "Catalog"}]},
            "mcp or openapi",
        ),
        ({"oauth": {}}, "oauth.issuer must be"),
        (
            {"oauth": {"issuer": "https://auth.example.test:443"}},
            "Invalid authority in oauth.issuer",
        ),
        (
            {"oauth": {"issuer": "https://user@auth.example.test"}},
            "Invalid authority in oauth.issuer",
        ),
        ({"oauth": {"issuer": ISSUER + "?q"}}, "must not include a query"),
        ({"oauth": {"issuer": ISSUER + '/foo<>"bar'}}, "HTTPS URL"),
        (
            {"extensions": {"operations": [{"version": "3", "endpoint": JOIN}]}},
            "operations requires",
        ),
        (
            {"extensions": {"browser-control": [{"version": "1"}]}},
            "browser-control requires",
        ),
        (
            {"agent": {"protocols": [{**AGENT, "type": "ucp"}]}},
            "requires extensions.ucp",
        ),
        (
            {"oauth": {"issuer": ISSUER, "scopes": {"read write": "Read and write"}}},
            "RFC 6749",
        ),
        (
            {
                "oauth": {
                    "issuer": ISSUER,
                    "scope_hints": {"read": {"changes": "none", "personal_data": 1}},
                }
            },
            "personal_data must be a boolean",
        ),
        ({"agent": {"protocols": []}}, "at least one agent protocol"),
        (
            {"agent": {"protocols": [{**AGENT, "access": "signed_in"}]}},
            "signed_in requires",
        ),
        ({"tasks": {"endpoint": "http://example.test/tasks"}}, "tasks.endpoint"),
        ({"extensions": {"custom": [{"version": "1"}]}}, "Namespace custom"),
        ({"extensions": {"links": []}}, "at least one version"),
        (
            {
                "extensions": {"mediated-sign-in": [MEDIATED]},
                "oauth": {"issuer": ISSUER, "disabled": True},
            },
            "Mediated sign-in requires an enabled issuer",
        ),
        (
            {
                "extensions": {
                    "mediated-sign-in": [
                        {
                            **MEDIATED,
                            "fields": [
                                {
                                    "name": "client_secret",
                                    "label": "Key",
                                    "secret": True,
                                }
                            ],
                        }
                    ]
                },
                "oauth": {"issuer": ISSUER},
            },
            "Reserved mediated",
        ),
        ({"supported_versions": {"0.9": ISSUER}}, "Version links must match"),
    ],
)
def test_reject_invalid_settings(extra, reason):
    with pytest.raises(ImproperlyConfigured, match=reason):
        configure({"organization": ORG, **extra}, {})


@pytest.mark.parametrize(
    "env",
    [
        {"POPPY_ENABLED": "private-value"},
        {"POPPY_HOSTS": "private-value"},
        {"POPPY_HOSTS": "[]"},
        {"POPPY_HOSTS": '["example.test", "private-value"]'},
    ],
)
def test_invalid_overrides_fail_closed_without_logging_values(env, caplog):
    assert not configure({"organization": ORG}, env).documents
    assert "discovery disabled" in caplog.text
    assert "private-value" not in caplog.text


def test_operations_without_website_and_ucp_ask():
    configure(
        {
            "organization": ORG,
            "agent": {
                "protocols": [
                    {
                        **AGENT,
                        "type": "ucp",
                        "endpoint": "https://example.test/.well-known/ucp",
                    }
                ]
            },
            "extensions": {"ucp": [{"version": "1"}], "operations": [{"version": "3"}]},
        },
        {},
    )


def test_host_override_cannot_move_version_links(caplog):
    discovery = configure(
        {
            "organization": ORG,
            "supported_versions": {"0.9": "https://example.test/old"},
        },
        {"POPPY_HOSTS": '["new.example.test"]'},
    )
    assert not discovery.documents and "discovery disabled" in caplog.text


@pytest.mark.parametrize("name", ["\ufeff", "Ex\ufeffample", " Example", "Example\t"])
def test_reject_ambiguous_text(name):
    with pytest.raises(ImproperlyConfigured, match="organization.name"):
        configure({"organization": {**ORG, "name": name}}, {})


@pytest.mark.parametrize("name", [" client_secret ", "scope\t", "\ufeffscope"])
def test_reject_padded_field_names(name):
    mediated = {**MEDIATED, "fields": [{"name": name, "secret": True, "label": "Key"}]}
    with pytest.raises(ImproperlyConfigured, match="Field name"):
        configure(
            {
                "organization": ORG,
                "oauth": {"issuer": ISSUER},
                "extensions": {"mediated-sign-in": [mediated]},
            },
            {},
        )


@pytest.mark.parametrize("enabled", [False, True])
@pytest.mark.parametrize(
    "value", [float("inf"), float("nan"), {1, 2}, [{1: "one", "1": "two"}]]
)
def test_extension_json_even_when_disabled(enabled, value):
    extension = {"version": "1", "options": value}
    with pytest.raises(ImproperlyConfigured, match="JSON|string keys"):
        configure(
            {
                "organization": ORG,
                "enabled": enabled,
                "extensions": {"example.test/test": [extension]},
            },
            {},
        )


def test_extension_cycle_with_disabled_override():
    extension = {"version": "1"}
    extension["options"] = extension
    with pytest.raises(ImproperlyConfigured, match="JSON"):
        configure(
            {"organization": ORG, "extensions": {"example.test/test": [extension]}},
            {"POPPY_ENABLED": "false"},
        )


@pytest.mark.parametrize(
    "path", [POPPY, POPPY + "?old", OAUTH, "/.well-known/%70oppy.json"]
)
def test_version_cannot_link_to_managed_route(path):
    with pytest.raises(ImproperlyConfigured, match="managed path"):
        configure(
            {
                "organization": ORG,
                "supported_versions": {"0.9": "https://example.test" + path},
            },
            {},
        )


@pytest.mark.parametrize(
    "url",
    [
        JOIN,
        "https://other.test/.well-known/ucp",
        "https://example.test/.well-known/ucp?foo",
    ],
)
def test_ucp_requires_local_profile(url):
    with pytest.raises(ImproperlyConfigured, match="UCP profile"):
        configure(
            {
                "organization": ORG,
                "agent": {"protocols": [{**AGENT, "type": "ucp", "endpoint": url}]},
                "extensions": {"ucp": [{"version": "1"}]},
            },
            {},
        )


def test_ucp_cannot_move_to_another_host(caplog):
    discovery = configure(
        {
            "organization": ORG,
            "agent": {
                "protocols": [
                    {
                        **AGENT,
                        "type": "ucp",
                        "endpoint": "https://example.test/.well-known/ucp",
                    }
                ]
            },
            "extensions": {"ucp": [{"version": "1"}]},
        },
        {"POPPY_HOSTS": '["new.example.test"]'},
    )
    assert not discovery.documents and "discovery disabled" in caplog.text


@pytest.mark.parametrize("header", ['public, foo="bar', 'foo="bar\\"', 'foo="bar\\'])
def test_cache_control_must_close_quotes(header):
    with pytest.raises(ImproperlyConfigured, match="cache_control"):
        configure({"organization": ORG, "cache_control": header}, {})


def test_cache_control_allows_quoted_commas_and_escapes():
    header = 'public, foo="bar,\\"baz"'
    assert (
        configure({"organization": ORG, "cache_control": header}, {}).cache_control
        == header
    )


vectors = os.getenv("POPPY_VECTORS")


@pytest.mark.skipif(not vectors, reason="Set POPPY_VECTORS to run shared vectors")
@pytest.mark.parametrize(
    "case",
    json.loads(Path(vectors).read_text())["vectors"] if vectors else [None],
    ids=lambda case: case["id"] if case else "POPPY_VECTORS",
)
def test_conformance(case):
    if case["valid"]:
        configure(case["config"], {})
    else:
        with pytest.raises(ImproperlyConfigured):
            configure(case["config"], {})
