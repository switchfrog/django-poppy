from __future__ import annotations

import os
from collections.abc import Awaitable, Callable

from django.conf import settings
from django.core.exceptions import DisallowedHost
from django.http import HttpRequest, HttpResponse
from django.http.response import HttpResponseBase
from django.utils.deprecation import MiddlewareMixin

from .config import configure


def _authority(request: HttpRequest) -> str:
    try:
        host = request.get_host().lower()
    except DisallowedHost:
        return ""
    # get_host() can substitute SERVER_NAME or X-Forwarded-Host for the actual Host.
    if host != request.META.get("HTTP_HOST", "").lower():
        return ""
    return host.removesuffix(":443")


class PoppyMiddleware(MiddlewareMixin):
    """Serve discovery before URL resolution and pass other requests through."""

    def __init__(
        self,
        get_response: Callable[
            [HttpRequest], HttpResponseBase | Awaitable[HttpResponseBase]
        ],
    ) -> None:
        super().__init__(get_response)
        self.discovery = configure(getattr(settings, "POPPY", None), os.environ)

    def __call__(
        self, request: HttpRequest
    ) -> HttpResponseBase | Awaitable[HttpResponseBase]:
        # Bypass MiddlewareMixin's sync_to_async hop on ordinary ASGI requests.
        if request.path not in self.discovery.paths or request.META.get(
            "SCRIPT_NAME", ""
        ).strip("/"):
            return self.get_response(request)
        return super().__call__(request)

    def process_request(self, request: HttpRequest) -> HttpResponse:
        body = self.discovery.documents.get((request.path, _authority(request)))
        if body is None:
            status, body = 404, b'{"detail":"Not Found"}'
        elif request.method not in ("GET", "HEAD"):
            status, body = 405, b'{"detail":"Method Not Allowed"}'
        else:
            status = 200
        response = HttpResponse(
            b"" if request.method == "HEAD" else body,
            status=status,
            content_type="application/json; charset=utf-8",
        )
        response["Content-Length"] = str(len(body))
        response["Cache-Control"] = (
            self.discovery.cache_control if status == 200 else "no-store"
        )
        response["X-Content-Type-Options"] = "nosniff"
        response["Content-Security-Policy"] = (
            "default-src 'none'; frame-ancestors 'none'"
        )
        if status == 200:
            response["Vary"] = "Host"
        if status == 405:
            response["Allow"] = "GET, HEAD"
        return response
