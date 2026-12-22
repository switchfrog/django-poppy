# django-poppy

Publish [Poppy 1.0](https://personalagentprotocol.org/docs/1.0/spec.md) discovery from a Django site. Start with signed-out browsing. You don't need an OAuth server, a new URL pattern or a migration.

> **Already serving `/.well-known/oauth-protected-resource`?** If you use django-oauth-toolkit, a static file or your own view for that path, add `"manage_oauth_route": False` to `POPPY` **before enabling the middleware**. By default Poppy takes that route even without an issuer. `POPPY_ENABLED=false` returns a JSON 404 there; it does not restore your existing handler.

## Quickstart

```sh
pip install django-poppy
```

In `settings.py`, replace the example identity with your public name and host. For Django's default middleware stack:

```python
INSTALLED_APPS += ["django_poppy"]
POPPY = {"organization": {"name": "Example", "domain": "example.com"}}
MIDDLEWARE.insert(
    MIDDLEWARE.index("django.middleware.security.SecurityMiddleware") + 1,
    "django_poppy.middleware.PoppyMiddleware",
)
```

In a custom stack, put Poppy **after** `SecurityMiddleware` and, if discovery needs cross-origin access or preflight, after django-cors-headers' `CorsMiddleware`. Put it **before** `SessionMiddleware`, `GZipMiddleware`, `LocaleMiddleware`, `CommonMiddleware` and authentication. Sessions can attach cookies to public responses. Compression can change GET headers without changing those of an empty HEAD response.

Include `example.com` in `ALLOWED_HOSTS`, run `python manage.py check`, restart workers and serve the site over HTTPS. Check both URLs:

```sh
curl -i https://example.com/.well-known/poppy.json
curl -i https://example.com/.well-known/oauth-protected-resource
```

Expect `200` with `{"protocol_version":"1.0","organization":{"name":"Example","domain":"example.com"},"web":{}}` and a JSON `404` respectively. A 200 HTML fallback isn't a substitute for missing OAuth metadata.

For a local smoke test, keep `localhost` and `127.0.0.1` in your **development** `ALLOWED_HOSTS` alongside `example.com` so local pages still work. With `python manage.py runserver` running:

```sh
curl -i -H 'Host: example.com' http://127.0.0.1:8000/.well-known/poppy.json
```

Checks report invalid settings (`django_poppy.E001`), missing or late middleware (`W001`, `W002`) and shadowed OAuth views (`W003`). URL resolution also matches catch-all views, but can't detect static files. If masking an HTML fallback is intentional, add `"django_poppy.W003"` to `SILENCED_SYSTEM_CHECKS`.

## Options

For type checking, import `PoppySettings` from `django_poppy` and annotate `POPPY: PoppySettings = {...}`.

| Setting | Value |
| --- | --- |
| `organization` | Required `name` and `domain`; optional HTTPS `logo_uri` |
| `web` | Defaults to guest browsing. Optional `disabled`, `browser_session_endpoint`, `unscoped` |
| `oauth` | Existing `issuer`, optional `disabled`, `scopes_supported`, `scopes` and `scope_hints` |
| `oauth.scope_hints` | Map scope names to `changes` (`none`, `reversible`, `irreversible`) and a `personal_data` boolean |
| `apis` | List of OpenAPI documents or MCP endpoints |
| `agent.protocols` | List of conversation protocols. Poppy `access`: `session` (default) or `signed_in`. UCP Ask uses the serving host's `/.well-known/ucp` profile |
| `tasks`, `extensions` | Tasks endpoint and versioned extension declarations |
| `hosts`, `enabled`, `manage_oauth_route` | Default to the organization domain, `True`, `True` |

## Existing services

Add only services you already operate. All values published here are public. Never include secrets. The middleware doesn't implement sign-in, browser join, Session verification, API access or tracking.

```python
POPPY.update({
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
    "web": {"browser_session_endpoint": "https://example.com/join"},
    "apis": [
        {"type": "openapi", "url": "https://example.com/openapi.json", "description": "Order history"},
        {"type": "mcp", "url": "https://example.com/mcp", "description": "Catalog search"},
    ],
    "agent": {"protocols": [{
        "type": "poppy", "endpoint": "https://example.com/conversations",
        "description": "Order support", "access": "signed_in",
    }]},
    "tasks": {"endpoint": "https://example.com/tasks"},
    "extensions": {"example.com/gift-wrap": [{"version": "1", "endpoint": "https://example.com/wrap"}]},
})
```

- `oauth` publishes `auth` in discovery. The [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) document lists the HTTPS resource origin, the issuer in `authorization_servers`, and `scopes_supported` only when nonempty. Configure the issuer's `protected_resources` to list each origin without a trailing slash. `oauth.disabled: True` keeps issuer identity but rules out `signed_in` and mediated sign-in.
- Use percent-encoded HTTPS URLs without credentials, default ports or fragments. The issuer and browser join endpoint also forbid queries. `web.unscoped: True` indicates full account access on join. Set `web.disabled: True` only with an API or agent and no join endpoint. To advertise other versions, map version numbers to same-host HTTPS URLs in `supported_versions`. A conflicting host override disables discovery.
- Browser Control v1 and Operations v3 with a website endpoint require browser join. A UCP Ask conversation protocol requires `extensions.ucp`. You remain responsible for extension-specific fields and services.
- `hosts` defaults to the organization domain. A nonempty list like `["example.com", "shop.example.com:8443"]` replaces it. Use exact dotted DNS names or canonical IPv4. Include nondefault ports in Poppy, not in `ALLOWED_HOSTS`. Discovery uses the matching configured authority for `organization.domain` and the resource. Without an issuer each origin is a distinct Company.

## Deployment

`POPPY_ENABLED=true` or `false` overrides `enabled` (default `True`). `POPPY_HOSTS='["example.com"]'` replaces `hosts`. Restart workers after changes. Invalid settings raise `ImproperlyConfigured` on middleware construction. Invalid environment overrides log a warning without values and disable discovery. Disabled and denied routes return JSON 404 with `Cache-Control: no-store`. Published routes allow GET and HEAD only.

Preserve the original Host at your trusted proxy. Forwarding headers cannot grant access. If Django trusts `X-Forwarded-Host`, it must agree with Host. Serve the exact paths at the origin root, without a mount prefix, locale prefix or trailing slash. Other pages still use your normal compression, redirects and localization. An upstream HTTP-to-HTTPS redirect or host rejection can run before this middleware.

Successes include `Vary: Host` and default to `cache_control: "public, max-age=3600"`. Key shared caches by authority including the port and purge cached documents after changes.

Python 3.10+, Django 4.2 or later. Use supported, patched releases in production. [MIT license](https://github.com/switchfrog/django-poppy/blob/main/LICENSE).
