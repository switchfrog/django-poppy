import os

from django.apps import AppConfig
from django.conf import settings
from django.core import checks
from django.core.exceptions import ImproperlyConfigured
from django.urls import Resolver404, resolve

from .config import OAUTH, configure

_MIDDLEWARE = "django_poppy.middleware.PoppyMiddleware"


def check_poppy(**kwargs: object) -> list[checks.CheckMessage]:
    try:
        discovery = configure(getattr(settings, "POPPY", None), os.environ)
    except ImproperlyConfigured as error:
        return [checks.Error(str(error), id="django_poppy.E001")]

    chain = settings.MIDDLEWARE
    if _MIDDLEWARE not in chain:
        return [
            checks.Warning(
                "PoppyMiddleware is missing from MIDDLEWARE.",
                hint=f"Add {_MIDDLEWARE} after SecurityMiddleware.",
                id="django_poppy.W001",
            )
        ]

    messages: list[checks.CheckMessage] = []
    position = chain.index(_MIDDLEWARE)
    if "django.middleware.security.SecurityMiddleware" in chain[position + 1 :]:
        messages.append(
            checks.Warning(
                "SecurityMiddleware runs after PoppyMiddleware.",
                hint="Move SecurityMiddleware earlier so discovery receives your HTTPS policy.",
                id="django_poppy.W002",
            )
        )
    for earlier in chain[:position]:
        if earlier in (
            "django.contrib.sessions.middleware.SessionMiddleware",
            "django.middleware.gzip.GZipMiddleware",
            "django.middleware.locale.LocaleMiddleware",
            "django.middleware.common.CommonMiddleware",
        ):
            messages.append(
                checks.Warning(
                    f"{earlier} runs before PoppyMiddleware.",
                    hint="Move PoppyMiddleware earlier to avoid cookies, compression or redirects on public discovery.",
                    id="django_poppy.W002",
                )
            )
    if OAUTH in discovery.paths and getattr(settings, "ROOT_URLCONF", None):
        try:
            match = resolve(OAUTH)
        except Resolver404:
            pass
        else:
            messages.append(
                checks.Warning(
                    f"PoppyMiddleware shadows {match.view_name} at {OAUTH}, even when disabled.",
                    hint='Set POPPY["manage_oauth_route"] = False to keep the existing view.',
                    id="django_poppy.W003",
                )
            )
    return messages


class PoppyConfig(AppConfig):
    name = "django_poppy"
    verbose_name = "Poppy discovery"

    def ready(self) -> None:
        checks.register(check_poppy)
