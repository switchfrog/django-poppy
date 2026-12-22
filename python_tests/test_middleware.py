import asyncio
import gzip
import json
import os
import ssl
import subprocess
from contextlib import contextmanager
from pathlib import Path
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from wsgiref.simple_server import WSGIRequestHandler, make_server

import django
import pytest
from django.conf import settings
from django.core import checks
from django.core.management import call_command
from django.core.management.base import SystemCheckError
from django.core.wsgi import get_wsgi_application
from django.http import HttpResponse, JsonResponse
from django.test import (
    AsyncClient,
    AsyncRequestFactory,
    Client,
    RequestFactory,
    override_settings,
)
from django.urls import path, re_path

from django_poppy.middleware import PoppyMiddleware

HOST = "example.test"
POPPY = "/.well-known/poppy.json"
OAUTH = "/.well-known/oauth-protected-resource"
ORG = {"name": "Example", "domain": HOST}
ISSUER = "https://auth.example.test"
CONFIG = {"organization": ORG}
PAGE = b"Ordinary page " * 80

settings.configure(
    SECRET_KEY="test-only",
    ROOT_URLCONF=__name__,
    INSTALLED_APPS=["django_poppy"],
    MIDDLEWARE=[
        "django.middleware.security.SecurityMiddleware",
        "django_poppy.middleware.PoppyMiddleware",
        "django.middleware.gzip.GZipMiddleware",
        "django.middleware.locale.LocaleMiddleware",
        "django.middleware.common.CommonMiddleware",
    ],
    LANGUAGES=[("fr", "French"), ("en", "English")],
    LANGUAGE_CODE="en",
    APPEND_SLASH=True,
    ALLOWED_HOSTS=[HOST, "shop.example.test", "127.0.0.1", "testserver"],
    POPPY=CONFIG,
)
django.setup()


def page(request):
    return HttpResponse(PAGE)


def issuer_metadata(request):
    origin = f"https://{request.get_host()}"
    return JsonResponse(
        {
            "issuer": origin,
            "protected_resources": [origin],
            "token_endpoint": origin + "/token",
            "revocation_endpoint": origin + "/revoke",
            "authorization_endpoint": origin + "/authorize",
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "scopes_supported": ["read"],
        }
    )


urlpatterns = [
    path("catalog/", page),
    path(".well-known/oauth-authorization-server", issuer_metadata),
    re_path(r"^\.well-known/.*$", page),
]


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    monkeypatch.delenv("POPPY_HOSTS", raising=False)
    monkeypatch.delenv("POPPY_ENABLED", raising=False)


def poppy_checks():
    return {
        m.id: m
        for m in checks.run_checks()
        if m.id and m.id.startswith("django_poppy.")
    }


def test_check_invalid_config():
    with (
        override_settings(POPPY={"organization": {**ORG, "domain": "localhost"}}),
        pytest.raises(SystemCheckError, match="django_poppy.E001"),
    ):
        call_command("check")


def test_check_middleware_order_and_route_ownership(monkeypatch):
    monkeypatch.setenv("POPPY_ENABLED", "false")
    with override_settings(MIDDLEWARE=[]):
        assert "django_poppy.W001" in poppy_checks()
    with override_settings(MIDDLEWARE=list(reversed(settings.MIDDLEWARE[:2]))):
        assert "SecurityMiddleware" in poppy_checks()["django_poppy.W002"].msg
    with override_settings(
        MIDDLEWARE=[
            "django.contrib.sessions.middleware.SessionMiddleware",
            *settings.MIDDLEWARE,
        ]
    ):
        messages = poppy_checks()
        assert "SessionMiddleware" in messages["django_poppy.W002"].msg
        assert "manage_oauth_route" in messages["django_poppy.W003"].hint
    with override_settings(POPPY={**CONFIG, "manage_oauth_route": False}):
        assert poppy_checks() == {}
    with override_settings(SILENCED_SYSTEM_CHECKS=["django_poppy.W003"]):
        assert poppy_checks()["django_poppy.W003"].is_silenced()


def test_asgi_mount_does_not_claim_origin_routes():
    async def downstream(request):
        return page(request)

    async def mounted():
        middleware = PoppyMiddleware(downstream)
        for route in (POPPY, OAUTH):
            request = AsyncRequestFactory(root_path="/app").get(route)
            assert request.META["SCRIPT_NAME"] == "/app"
            assert (await middleware(request)).content == PAGE

    asyncio.run(mounted())


def test_asgi():
    async def downstream(request):
        return page(request)

    async def with_host():
        middleware = PoppyMiddleware(downstream)
        response = await middleware(RequestFactory(HTTP_HOST=HOST).get(POPPY))
        assert json.loads(response.content)["organization"] == ORG
        assert (await AsyncClient().get("/catalog/")).content == PAGE

    asyncio.run(with_host())


@pytest.mark.parametrize(
    "route,host",
    [
        (OAUTH, HOST),
        (POPPY, "invalid.test"),
        (POPPY, "example.test:8443:443"),
        (POPPY, "example.test:80"),
        (POPPY, "example.test, example.test"),
        (POPPY, "shop.example.test"),
        (POPPY, ""),
    ],
)
def test_json_not_found(route, host):
    client = Client(HTTP_HOST=host, HTTP_X_FORWARDED_HOST=HOST)
    get, head = client.get(route), client.head(route)
    assert get.status_code == head.status_code == 404
    assert get.json() == {"detail": "Not Found"}
    assert get["Cache-Control"] == head["Cache-Control"] == "no-store"
    assert head.content == b""


def test_django_host_policy_is_an_additional_gate():
    with override_settings(ALLOWED_HOSTS=["other.test"]):
        assert Client(HTTP_HOST=HOST).get(POPPY).status_code == 404
    with override_settings(USE_X_FORWARDED_HOST=True):
        assert (
            Client(HTTP_HOST="invalid.test", HTTP_X_FORWARDED_HOST=HOST)
            .get(POPPY)
            .status_code
            == 404
        )


def test_alternate_host_and_method_policy(monkeypatch):
    monkeypatch.setenv("POPPY_HOSTS", '["SHOP.EXAMPLE.TEST:8443"]')
    monkeypatch.setenv("POPPY_ENABLED", "true")
    with override_settings(
        POPPY={**CONFIG, "enabled": False, "oauth": {"issuer": ISSUER}}
    ):
        client = Client(HTTP_HOST="shop.example.test:8443")
        assert (
            client.get(POPPY).json()["organization"]["domain"]
            == "shop.example.test:8443"
        )
        assert client.get(OAUTH).json()["resource"] == "https://shop.example.test:8443"
        assert client.get(POPPY, HTTP_HOST=HOST).status_code == 404
        assert (
            client.get(POPPY, HTTP_HOST="shop.example.test:8443:443").status_code == 404
        )
        for route in (POPPY, OAUTH):
            for method in ("POST", "PUT", "OPTIONS", "DELETE"):
                response = client.generic(
                    method, route, HTTP_HOST="shop.example.test:8443"
                )
                assert response.status_code == 405 and response["Allow"] == "GET, HEAD"
                assert response["Cache-Control"] == "no-store"


def test_default_port_and_head_without_client_body_stripping():
    middleware = PoppyMiddleware(page)
    request = RequestFactory(HTTP_HOST="EXAMPLE.TEST:443")
    assert json.loads(middleware(request.get(POPPY)).content)["organization"] == ORG
    assert middleware(request.head(POPPY)).content == b""


def test_app_owned_metadata_and_emergency_disable(monkeypatch):
    monkeypatch.setenv("POPPY_ENABLED", "false")
    with override_settings(POPPY={**CONFIG, "manage_oauth_route": False}):
        client = Client(HTTP_HOST=HOST)
        assert client.get(OAUTH).content == PAGE
        assert client.get(POPPY).status_code == 404


class QuietHandler(WSGIRequestHandler):
    def log_message(self, *args):
        pass


@contextmanager
def serve(config, tls=None):
    with make_server("127.0.0.1", 0, None, handler_class=QuietHandler) as server:
        if tls:
            server.socket = tls.wrap_socket(server.socket, server_side=True)
        host = f"127.0.0.1:{server.server_port}"
        origin = f"{'https' if tls else 'http'}://{host}"
        with override_settings(POPPY=config(host, origin)):
            server.set_app(get_wsgi_application())
            thread = Thread(target=server.serve_forever, args=(0.02,))
            thread.start()
            try:
                yield origin
            finally:
                server.shutdown()
                thread.join()


def test_live_stack():
    with serve(
        lambda host, origin: {
            **CONFIG,
            "hosts": [host],
            "oauth": {"issuer": ISSUER, "scopes": {"read": "Read " * 100 + "orders"}},
        }
    ) as origin:
        headers = {"Accept-Encoding": "gzip", "Accept-Language": "fr"}
        for route in (POPPY, OAUTH):
            with (
                urlopen(Request(origin + route, headers=headers)) as get,
                urlopen(
                    Request(origin + route, headers=headers, method="HEAD")
                ) as head,
            ):
                assert get.status == head.status == 200
                assert get.headers["Vary"] == head.headers["Vary"] == "Host"
                assert (
                    get.headers["Content-Encoding"]
                    == head.headers["Content-Encoding"]
                    is None
                )
                assert get.headers["Referrer-Policy"] == "same-origin"
                assert get.headers["X-Content-Type-Options"] == "nosniff"
                assert "default-src 'none'" in get.headers["Content-Security-Policy"]
                assert (
                    get.headers["Content-Type"]
                    == head.headers["Content-Type"]
                    == "application/json; charset=utf-8"
                )
                assert (
                    get.headers["Cache-Control"]
                    == head.headers["Cache-Control"]
                    == "public, max-age=3600"
                )
                assert len(get.read()) == int(head.headers["Content-Length"])
                assert head.read() == b""
        with urlopen(Request(origin + "/catalog", headers=headers)) as response:
            assert response.url == origin + "/catalog/"
            assert response.headers["Content-Language"] == "fr"
            assert gzip.decompress(response.read()) == PAGE
        with pytest.raises(HTTPError) as denied:
            urlopen(Request(origin + POPPY, headers={"Host": "invalid.test"}))
        assert denied.value.code == 404 and json.load(denied.value) == {
            "detail": "Not Found"
        }


cli = os.getenv("POPPY_CONFORMANCE")


@pytest.mark.skipif(not cli, reason="Set POPPY_CONFORMANCE to run this check")
@pytest.mark.parametrize("mode", ["none", "configured", "disabled"])
def test_http_matrix(mode):
    hosts = [HOST, "shop.example.test:8443"]
    config = {**CONFIG, "hosts": hosts}
    options = ["--host", HOST, "--allow-host", hosts[1], "--oauth", mode]
    if mode != "none":
        config["oauth"] = {"issuer": ISSUER, "disabled": mode == "disabled"}
        options += ["--issuer", ISSUER]
    with serve(lambda host, origin: config) as origin:
        report = subprocess.run(
            ["node", cli, "--url", origin, *options, "--json"],
            capture_output=True,
            check=True,
        )
        result = json.loads(report.stdout)
        assert result["ok"], [c for c in result["checks"] if not c["ok"]]
        print(mode, len(result["checks"]), "checks passed")


validator = os.getenv("POPPY_VALIDATOR")


@pytest.mark.skipif(not validator, reason="Set POPPY_VALIDATOR to run this check")
@pytest.mark.parametrize("oauth", [False, True])
def test_https(tmp_path, oauth):
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "1",
            "-keyout",
            key,
            "-out",
            cert,
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
    )
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)

    def config(host, origin):
        result = {"organization": {**ORG, "domain": host}}
        if oauth:
            result["oauth"] = {
                "issuer": origin,
                "scopes_supported": ["read"],
                "scopes": {"read": "Read orders"},
            }
        return result

    with serve(config, tls) as origin:
        report = subprocess.run(
            [
                "node",
                Path(validator).resolve(),
                "check",
                origin,
                "--milestone",
                "foundation",
                "--allow-private-addresses",
                "--json",
            ],
            env={**os.environ, "NODE_EXTRA_CA_CERTS": str(cert)},
            cwd=tmp_path,
            check=False,
            capture_output=True,
        )
        assert report.returncode == 0, report.stderr or report.stdout
        total = json.loads(report.stdout)["summary"]["total"]
        print("OAuth" if oauth else "Guest", total)
        assert total["pass"] and not total["fail"] and not total["warn"]
