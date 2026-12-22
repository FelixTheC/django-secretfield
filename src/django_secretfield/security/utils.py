from collections.abc import Sequence
from typing import Protocol

from cryptography.fernet import Fernet, MultiFernet
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.utils.module_loading import import_string


class FernetKeyProvider(Protocol):
    def get_keys(self) -> Sequence[str]:
        """Return the current Fernet key followed by keys retained for decryption.

        Returns
        -------
        Sequence[str]
        """


_UNSET = object()


class DjangoSettingsKeyProvider:
    def __init__(self):
        self._configured_value = _UNSET
        self._provider: FernetKeyProvider | None = None

    def get_keys(self) -> Sequence[str]:
        """
        Returns
        -------
        Sequence[str]

        Raises
        ------
        ImproperlyConfigured
            If not callable(getattr(provider, 'get_keys', None))
        ImproperlyConfigured
            If not isinstance(key, str)
        """
        configured_provider = getattr(settings, "SECRET_FIELD_KEY_PROVIDER", None)
        if configured_provider is None:
            key = getattr(settings, "CRYPTO_KEY", None)
            if not isinstance(key, str):
                raise ImproperlyConfigured(
                    "Set SECRET_FIELD_KEY_PROVIDER or CRYPTO_KEY in Django settings."
                )
            return [key]

        if isinstance(configured_provider, str):
            changed = configured_provider != self._configured_value
        else:
            changed = configured_provider is not self._configured_value

        if changed:
            provider = (
                import_string(configured_provider)
                if isinstance(configured_provider, str)
                else configured_provider
            )
            if isinstance(provider, type):
                provider = provider()
            if not callable(getattr(provider, "get_keys", None)):
                raise ImproperlyConfigured(
                    "SECRET_FIELD_KEY_PROVIDER must be a provider instance, class, "
                    "or dotted import path to one."
                )
            self._configured_value = configured_provider
            self._provider = provider

        return self._provider.get_keys()


class SecurityUtil:
    def __init__(self, key_provider: FernetKeyProvider | None = None):
        self.key_provider = (
            key_provider if key_provider is not None else DjangoSettingsKeyProvider()
        )

    def get_fernet(self) -> MultiFernet:
        """
        Returns
        -------
        MultiFernet
        """
        return MultiFernet(self.get_keys())

    def get_keys(self) -> list[Fernet]:
        """
        Returns
        -------
        list[Fernet]

        Raises
        ------
        ImproperlyConfigured
            If a certain condition is met.
        ImproperlyConfigured
            If any((not isinstance(key, str) for key in keys))
        ImproperlyConfigured
            If isinstance(keys, (str, bytes)) or not isinstance(keys, Sequence) or (not keys)
        """
        keys = self.key_provider.get_keys()
        if isinstance(keys, (str, bytes)) or not isinstance(keys, Sequence) or not keys:
            raise ImproperlyConfigured(
                "The Fernet key provider must return a non-empty sequence of key strings."
            )
        if any(not isinstance(key, str) for key in keys):
            raise ImproperlyConfigured(
                "The Fernet key provider must return a non-empty sequence of key strings."
            )

        try:
            return [Fernet(key.encode("ascii")) for key in keys]
        except (UnicodeEncodeError, ValueError) as error:
            raise ImproperlyConfigured(
                "The Fernet key provider returned an invalid Fernet key."
            ) from error


FERNET_UTIL = SecurityUtil()
