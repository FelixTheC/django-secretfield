from collections.abc import Iterable, Mapping
from typing import Any

from django_secretfield.models.secret_field import Secret


class SecretFormFieldMixin:
    def to_python(self, value: Secret | Any | None) -> Any | None:
        """
        Parameters
        ----------
        value : Secret | Any | None

        Returns
        -------
        Any | None
        """
        val = value.get_secret_value() if isinstance(value, Secret) else value
        return super().to_python(val)


def _user_group_names(user: Any | None) -> set[str]:
    """
    Parameters
    ----------
    user : Any | None

    Returns
    -------
    set[str]
    """
    if user is None:
        return set()

    groups = getattr(user, "groups", None)
    if groups is None:
        return set()
    return set(groups.values_list("name", flat=True))


def hidden_fields_for_user(
    user: Any | None,
    field_groups: Mapping[str, Iterable[str]],
    *,
    bypass_groups: Iterable[str] = (),
) -> set[str]:
    """
    Parameters
    ----------
    user : Any | None
    field_groups : Mapping[str | Iterable[str]]
    bypass_groups : Iterable[str]

    Returns
    -------
    set[str]
    """
    user_groups = _user_group_names(user)

    if user_groups.intersection(bypass_groups):
        return set()

    return {
        field_name
        for field_name, allowed_groups in field_groups.items()
        if allowed_groups and not user_groups.intersection(allowed_groups)
    }


class SecretFieldFormMixin:
    SECRET_FIELD_GROUPS: Mapping[str, Iterable[str]] = {}
    SECRET_FIELD_BYPASS_GROUPS: Iterable[str] = ()
    REVEAL_SECRET_FIELDS = False
    PRESERVE_EMPTY_SECRET_FIELDS = True

    def __init__(self, *args, user=None, **kwargs):
        self._secret_field_user = user
        super().__init__(*args, **kwargs)
        if not self._secret_field_user:
            self._secret_field_user = getattr(self.instance, "user_", None)

        hidden_fields = hidden_fields_for_user(
            self.get_user(),
            self.SECRET_FIELD_GROUPS,
            bypass_groups=self.SECRET_FIELD_BYPASS_GROUPS,
        )

        for field_name in self.SECRET_FIELD_GROUPS:
            if field_name not in self.fields:
                continue

            if field_name in hidden_fields:
                continue

            initial_secret = self.initial.get(field_name)
            if isinstance(initial_secret, Secret):
                if self.REVEAL_SECRET_FIELDS:
                    self.initial[field_name] = initial_secret.get_secret_value()
                else:
                    self.initial.pop(field_name, None)

            existing_secret = self._get_existing_secret(field_name)
            if existing_secret is None:
                continue

            if self.REVEAL_SECRET_FIELDS:
                self.initial[field_name] = existing_secret.get_secret_value()
            else:
                self.initial.pop(field_name, None)

            if self.PRESERVE_EMPTY_SECRET_FIELDS:
                self.fields[field_name].required = False

    def get_user(self) -> Any | None:
        """Return the user whose group memberships control this form's fields.

        Returns
        -------
        Any | None
        """
        return self._secret_field_user

    def _get_existing_secret(self, field_name: str) -> Secret | None:
        """
        Parameters
        ----------
        field_name : str

        Returns
        -------
        Secret | None
        """
        instance = getattr(self, "instance", None)
        if instance is None or getattr(instance, "pk", None) is None:
            return None

        value = getattr(instance, field_name, None)
        return value if isinstance(value, Secret) else None

    def clean(self) -> dict[str, Any] | None:
        """
        Returns
        -------
        dict[str | Any] | None
        """
        cleaned_data = super().clean()

        hidden_fields = hidden_fields_for_user(
            self.get_user(),
            self.SECRET_FIELD_GROUPS,
            bypass_groups=self.SECRET_FIELD_BYPASS_GROUPS,
        )

        for field in hidden_fields:
            cleaned_data.pop(field, None)

        if not self.PRESERVE_EMPTY_SECRET_FIELDS or not isinstance(cleaned_data, dict):
            return cleaned_data

        for field_name in self.SECRET_FIELD_GROUPS:
            if field_name not in cleaned_data or field_name not in self.fields:
                continue
            if (
                    cleaned_data[field_name] in self.fields[field_name].empty_values
                    and self._get_existing_secret(field_name) is not None
            ):
                cleaned_data.pop(field_name)
        return cleaned_data
