# django-poppy

Django app and middleware that publishes [Personal Agent Protocol (Poppy 1.0)](https://personalagentprotocol.org/docs/1.0/spec.md) discovery so personal AI agents can find your site, APIs, and OAuth server. It serves `/.well-known/poppy.json` and, by default, `/.well-known/oauth-protected-resource` for optional [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) OAuth resource metadata without URLconf edits or database migrations.

Serving a static `poppy.json` file breaks down when staging hosts advertise your production domain, or when a catch-all Django view returns `200 text/html` on `/.well-known/oauth-protected-resource` where agents expect a JSON `404`. On those two `/.well-known/` paths, `PoppyMiddleware` checks the incoming `Host` header before URL resolution, returning a JSON `404` on unlisted hosts and on `oauth-protected-resource` when OAuth isn't configured. Every other URL passes straight through untouched.

Supports Python 3.10+ and Django 4.2+.

Using `django-allauth`? The companion `django-allauth-poppy` (not yet released) adds `allauth.idp.oidc` issuer metadata and a `login_browser` session-join helper. It uses `ALLAUTH_POPPY` instead of `POPPY` and replaces this middleware.

## Setup

```sh
pip install django-poppy
```

Add `"django_poppy"` to `INSTALLED_APPS`, configure `POPPY`, and insert `PoppyMiddleware` right after `SecurityMiddleware` in `settings.py`:

```python
# settings.py
ALLOWED_HOSTS = ["example.com", "127.0.0.1", "localhost"]

INSTALLED_APPS = [
    # ...
    "django_poppy",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django_poppy.middleware.PoppyMiddleware",
    # ... SessionMiddleware, CommonMiddleware, etc.
]

POPPY = {
    "organization": {
        "name": "Example",
        "domain": "example.com",
    },
}
```

If your site already serves `/.well-known/oauth-protected-resource` through `django-oauth-toolkit` or a custom view, add `"manage_oauth_route": False` to `POPPY` so `PoppyMiddleware` leaves that URL alone.

### Middleware ordering and system checks

Place `PoppyMiddleware` after `SecurityMiddleware` (and after `django-cors-headers`'s `CorsMiddleware` if browser clients need CORS headers on discovery), and ahead of `SessionMiddleware`, `GZipMiddleware`, `LocaleMiddleware`, and `CommonMiddleware`. Running ahead of `SessionMiddleware` keeps `Set-Cookie` off cacheable discovery responses, and running ahead of `GZipMiddleware` keeps `HEAD` and `GET` headers consistent because `GZipMiddleware` skips empty `HEAD` bodies.

`PoppyMiddleware` raises `ImproperlyConfigured` at WSGI/ASGI startup if `POPPY` contains invalid settings, and `django_poppy` surfaces that same check early during `manage.py check` as `django_poppy.E001`. System checks also warn on missing or misordered middleware (`W001`, `W002`) and URL patterns at `/.well-known/oauth-protected-resource` that `PoppyMiddleware` would shadow (`W003`). If `W003` fires only because you have an intentional root catch-all HTML pattern, add `"django_poppy.W003"` to `SILENCED_SYSTEM_CHECKS`.

### Testing locally

Opening `http://127.0.0.1:8000/.well-known/poppy.json` directly in a browser returns `404` because `127.0.0.1:8000` isn't in `POPPY`'s allowed hosts. With `"example.com"` in `ALLOWED_HOSTS`, start `python manage.py runserver` and pass `-H 'Host: example.com'` to `curl`:

```sh
curl -H 'Host: example.com' http://127.0.0.1:8000/.well-known/poppy.json
```

```json
{
  "protocol_version": "1.0",
  "organization": { "name": "Example", "domain": "example.com" },
  "web": {}
}
```

`web: {}` advertises ordinary signed-out web browsing. Until you configure `oauth`, `GET /.well-known/oauth-protected-resource` with the same `Host` header returns HTTP `404` JSON (`{"detail":"Not Found"}`).

To open the endpoint directly in a browser locally, set `"hosts": ["example.com", "127.0.0.1:8000"]` in your local development `POPPY` settings (`localhost` is rejected because Poppy requires a dotted domain or canonical IPv4 address).

To run the full HTTP probe suite—host isolation, `HEAD` parity, and `404` caching—against your local server (requires Node.js 22.18+), use [`poppy-conformance`](https://github.com/switchfrog/poppy-conformance):

```sh
npx poppy-conformance --url http://127.0.0.1:8000 --host example.com
```

## Advertising APIs and OAuth

```python
# settings.py
from django_poppy import PoppySettings

POPPY: PoppySettings = {
    "organization": {
        "name": "Example",
        "domain": "example.com",
        "logo_uri": "https://example.com/logo.png",
    },
    "web": {
        "browser_session_endpoint": "https://example.com/join",
    },
    "apis": [
        {
            "type": "openapi",
            "url": "https://example.com/openapi.json",
            "description": "Order history",
        },
        {
            "type": "mcp",
            "url": "https://example.com/mcp",
            "description": "Catalog search",
        },
    ],
    "oauth": {
        "issuer": "https://auth.example.com",
        "scopes_supported": ["orders:read", "poppy:browser-sign-in"],
        "scopes": {
            "orders:read": "Read your orders",
            "poppy:browser-sign-in": "Browse signed in with the permissions you approve",
        },
        "scope_hints": {
            "orders:read": {"changes": "none", "personal_data": True},
        },
    },
}
```

With `oauth` configured, the two routes emit:

```jsonc
// GET /.well-known/oauth-protected-resource -> 200
{
  "resource": "https://example.com",
  "authorization_servers": ["https://auth.example.com"],
  "scopes_supported": ["orders:read", "poppy:browser-sign-in"]
}

// GET /.well-known/poppy.json -> 200
{
  "protocol_version": "1.0",
  "organization": {
    "name": "Example",
    "domain": "example.com",
    "logo_uri": "https://example.com/logo.png"
  },
  "web": {
    "browser_session_endpoint": "https://example.com/join"
  },
  // ...apis, plus:
  "auth": {
    "issuer": "https://auth.example.com",
    "scopes": {
      "orders:read": "Read your orders",
      "poppy:browser-sign-in": "Browse signed in with the permissions you approve"
    },
    "scope_hints": {
      "orders:read": { "changes": "none", "personal_data": true }
    }
  }
}
```

`scopes_supported` is optional: omitting it or passing `[]` leaves that key out of `oauth-protected-resource` so agents read supported scopes from your OAuth issuer's server metadata instead.

In Poppy 1.0, `auth.issuer` also anchors a company's canonical identity across domains. Setting `"disabled": True` inside `oauth` keeps returning `200` with your issuer identity on both routes while adding `"disabled": true` under `auth` in `poppy.json` so agents know sign-in is paused or turned off (leave `scopes_supported` out when `disabled` is `True`).

## Settings reference

For static type checking with mypy or pyright, import `PoppySettings` from `django_poppy`:

```python
# settings.py
from django_poppy import PoppySettings

POPPY: PoppySettings = {
    "organization": {
        "name": "Example",               # required
        "domain": "example.com",         # required default host, e.g. "example.com" or "shop.example.com:8443" (omit :443)
        "logo_uri": "https://...",       # optional https:// URL
    },
    "hosts": ["example.com"],            # optional; replaces [organization.domain] as the allowed host list
    "enabled": True,                     # optional; False returns non-cacheable JSON 404s on both routes
    "manage_oauth_route": True,          # optional; False leaves /.well-known/oauth-protected-resource to your URLconf
    "cache_control": "public, max-age=3600", # optional non-empty Cache-Control string for 200 GET/HEAD responses
    "web": {                             # optional; defaults to {}
        "disabled": False,               # API/agent-only; requires apis or agent and no browser_session_endpoint
        "unscoped": False,               # browser sign-in grants full account access
        "browser_session_endpoint": "https://...", # https:// base URL; no trailing slash, query, or fragment
    },
    "apis": [                            # optional list of {"type": "openapi" | "mcp", "url": "https://...", "description": "..."}
    ],
    "oauth": {                           # optional
        "issuer": "https://...",         # https:// issuer URL; no query or fragment
        "disabled": False,
        "scopes_supported": ["..."],
        "scopes": {"...": "..."},
        "scope_hints": {"...": {"changes": "none", "personal_data": False}}, # changes: "none" | "reversible" | "irreversible"
    },
    "agent": {                           # optional conversation protocols; Poppy access: "session" (default) | "signed_in"
        "protocols": [{"type": "poppy", "endpoint": "https://...", "description": "...", "access": "session"}],
    },
    "tasks": {"endpoint": "https://..."}, # optional task-coverage endpoint
    "extensions": {                      # optional standard or domain-prefixed extensions
        "example.com/gift-wrap": [{"version": "1", "endpoint": "https://example.com/wrap"}],
    },
    "supported_versions": {              # optional single-host map of older major.minor versions to same-host https:// URLs
        "0.4": "https://example.com/poppy-0.4.json",
    },
}
```

## Reverse proxies and multi-host deployments

When one Django deployment serves multiple domains, list all of them in `POPPY["hosts"]` (such as `["example.com", "shop.example.com:8443"]`) as well as in Django's `ALLOWED_HOSTS`. Omit ports from `ALLOWED_HOSTS`, since Django strips ports before checking `ALLOWED_HOSTS`. Each response sets `organization.domain` and the OAuth `resource` to whichever host matched.

Preserve the original `Host` header at your reverse proxy. `PoppyMiddleware` checks that `request.get_host()` matches the raw `HTTP_HOST` header so `X-Forwarded-Host` cannot spoof another domain; if `USE_X_FORWARDED_HOST = True` is set in Django, your proxy must send matching `Host` and `X-Forwarded-Host` values.

Agents always look up `/.well-known/...` at the public origin root, so serve both paths without a `FORCE_SCRIPT_NAME` mount prefix or locale prefix.

### Runtime environment overrides and caching

You can override `hosts` or `enabled` at worker startup via environment variables:

```sh
export POPPY_HOSTS='["example.com","shop.example.com"]'

# or disable discovery on a staging deployment:
export POPPY_ENABLED=false
```

`POPPY_HOSTS` expects a JSON array of valid hostnames, and `POPPY_ENABLED` accepts `true` or `false` (case-insensitive). Malformed overrides log a startup warning and disable discovery so both routes return a JSON `404`.

`200` responses include `Vary: Host`. Key shared CDN caches by `Host` including any non-default port, and purge cached documents after changing domains or disabling discovery.

## License

[MIT](https://github.com/switchfrog/django-poppy/blob/main/LICENSE)
