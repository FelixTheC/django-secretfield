import datetime as dt
import logging
from typing import Any

from cryptography import fernet
from django.core.exceptions import ValidationError
from django.db import models
from django.db.models import Model
from django.db.models.query_utils import DeferredAttribute
from strongtyping.strong_typing import match_typing

from django_secretfield.security.decrypt import fernet_decryption
from django_secretfield.security.encryption import (
    calculate_min_required_length,
    could_be_fernet,
    fernet_encrypt,
    fernet_rotated,
)

logger = logging.getLogger(__name__)


class Secret:
    value: str
    return_type: type
    return_type_format: str | None

    __slots__ = ["value", "return_type", "return_type_format"]

    def __init__(
        self, value: str, *, return_type: type = str, return_type_format: str | None = None
    ):
        self.value = value
        self.return_type = return_type
        self.return_type_format = return_type_format

    @staticmethod
    def new(value: Any, *, return_type: type = str, return_type_format: str | None = None):
        """
        Parameters
        ----------
        value : Any
        return_type : type, optional, default str
        return_type_format : str | None, optional, default None

        """
        match return_type:
            case dt.datetime | dt.date:
                try:
                    val = value.strftime(return_type_format)
                except AttributeError:
                    val = value
            case _:
                val = value
        return Secret(
            fernet_encrypt(val), return_type=return_type, return_type_format=return_type_format
        )

    def _format_response(self, txt: str) -> Any | None:
        if self.return_type is str:
            return txt
        elif self.return_type and self.return_type_format:
            match self.return_type:
                case dt.datetime:
                    return dt.datetime.strptime(txt, self.return_type_format)
                case dt.date:
                    return dt.datetime.strptime(txt, self.return_type_format).date()
        return None

    def get_secret_value(self, *, raise_error: bool = False) -> str | None:
        """
        Parameters
        ----------
        raise_error : bool, optional, default False

        Returns
        -------
        str | None
        """
        try:
            return self._format_response(fernet_decryption(self.value, raise_error))
        except fernet.InvalidToken:
            logger.exception("Failed to decode secret value")
            raise
        except AttributeError, TypeError, ValueError:
            return None

    def rotated_value(self, old_key: str):
        """
        Parameters
        ----------
        old_key : str

        """
        self.value = fernet_rotated(self.value, old_key)

    def encrypt_value(self):
        self.value = fernet_encrypt(self.value)

    def __eq__(self, other):
        if isinstance(other, Secret):
            other = other.get_secret_value()
        return self.get_secret_value() == other

    def __hash__(self):
        return hash(self.get_secret_value())

    def __str__(self):
        return "*****"

    def __repr__(self):
        return "*****"


class SecretAttribute(DeferredAttribute):
    def __set__(self, instance, value):
        instance.__dict__[self.field.attname] = self.field.to_python(value)


class SecretField:
    descriptor_class = SecretAttribute

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.plain_max_length = self.max_length
        if self.max_length is not None:
            self.max_length = calculate_min_required_length(self.max_length)

    def formfield(self, **kwargs):
        if self.plain_max_length is not None:
            kwargs.setdefault("max_length", self.plain_max_length)
        return super().formfield(**kwargs)

    def deconstruct(self):
        name, path, args, kwargs = super().deconstruct()
        if self.plain_max_length is None:
            kwargs.pop("max_length", None)
        else:
            kwargs["max_length"] = self.plain_max_length
        return name, path, args, kwargs

    def from_db_value(self, value: str | None, expression, connection) -> Secret | None:
        if value is None:
            return value
        try:
            fernet_decryption(value, raise_error=True)
        except fernet.InvalidToken:
            if could_be_fernet(value):
                return Secret(value)
            return Secret.new(value)
        return Secret(value)

    @match_typing
    def get_prep_value(self, value: str | Secret | None) -> str | None:
        """
        Parameters
        ----------
        value : str | Secret | None

        Returns
        -------
        str | None
        """
        if value is None:
            return value

        if isinstance(value, str):
            return fernet_encrypt(value)
        if isinstance(value, Secret):
            return value.value

    def to_python(self, value: Secret | str | None) -> Secret | None:
        """
        Parameters
        ----------
        value : Secret | str | None

        Returns
        -------
        Secret | None

        Raises
        ------
        ValidationError
            If self.plain_max_length is not None and len(value) > self.plain_max_length
        """
        if isinstance(value, Secret) or value is None:
            return value

        if self.plain_max_length is not None and len(value) > self.plain_max_length:
            raise ValidationError(f"Value is longer than {self.plain_max_length} characters")
        return Secret.new(value)

    def clean(self, value: Secret, model_instance: Model | None) -> Any:
        """
        Parameters
        ----------
        value : Secret
        model_instance : Model | None

        Returns
        -------
        Any
        """
        value = self.to_python(value)
        if value is not None:
            value_ = value.get_secret_value()
            self.validate(value_, model_instance)
            self.run_validators(value_)
        return value


class SecretCharField(SecretField, models.CharField):
    pass


class SecretTextField(SecretField, models.TextField):
    pass


class SecretEmailField(SecretField, models.EmailField):
    pass


class SecretDateTimeField(SecretField, models.CharField):
    DATETIME_FORMAT = "%Y-%m-%d %H:%M:%S"

    def from_db_value(self, value: str | None, expression, connection) -> Secret | None:
        if value is None:
            return value
        return Secret(value, return_type=dt.datetime, return_type_format=self.DATETIME_FORMAT)

    @match_typing
    def get_prep_value(self, value: dt.datetime | str | Secret | None) -> str | None:
        if value is None:
            return value

        if isinstance(value, dt.datetime):
            return fernet_encrypt(value.strftime(self.DATETIME_FORMAT))
        if isinstance(value, str):
            return fernet_encrypt(value)
        if isinstance(value, Secret):
            return value.value

    def to_python(self, value: Secret | str | None) -> Secret | None:
        if isinstance(value, Secret) or value is None:
            return value
        return Secret.new(value, return_type=dt.datetime, return_type_format=self.DATETIME_FORMAT)


class SecretDateField(SecretField, models.CharField):
    DATE_FORMAT = "%Y-%m-%d"

    def from_db_value(self, value: str | None, expression, connection) -> Secret | None:
        if value is None:
            return value
        return Secret(value, return_type=dt.date, return_type_format=self.DATE_FORMAT)

    @match_typing
    def get_prep_value(self, value: dt.date | str | Secret | None) -> str | None:
        if value is None:
            return value

        if isinstance(value, dt.date):
            return fernet_encrypt(value.strftime(self.DATE_FORMAT))
        if isinstance(value, str):
            return fernet_encrypt(value)
        if isinstance(value, Secret):
            return value.value

    def to_python(self, value: Secret | str | None) -> Secret | None:
        """
        Parameters
        ----------
        value : Secret | str | None

        Returns
        -------
        Secret | None
        """
        if isinstance(value, Secret) or value is None:
            return value
        return Secret.new(value, return_type=dt.date, return_type_format=self.DATE_FORMAT)

    def clean(self, value: Secret, model_instance: Model | None) -> Any:

        """
        Parameters
        ----------
        value : Secret
        model_instance : Model | None

        Returns
        -------
        Any

        Raises
        ------
        ValidationError
            If value_ is None
        """
        value = self.to_python(value)
        if value is not None:
            value_ = value.get_secret_value()
            if value_ is None:
                raise ValidationError("Value is unexpectedly None after decryption.")
            self.validate(value_, model_instance)
            self.run_validators(value_)
        return value
