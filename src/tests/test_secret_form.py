from collections.abc import Iterable, Mapping
from typing import ClassVar

from cryptography.fernet import Fernet
from django import forms
from django.db import models
from django.test import SimpleTestCase, override_settings
from django_secretfield.forms import SecretFieldFormMixin
from django_secretfield.models.secret_field import Secret, SecretCharField


class SecretFormTestModel(models.Model):
    secret = SecretCharField(max_length=100, blank=True)
    label = models.CharField(max_length=50)

    class Meta:
        app_label = "attendance_list"


class ProtectedSecretForm(SecretFieldFormMixin, forms.ModelForm):
    SECRET_FIELD_GROUPS: ClassVar[Mapping[str, Iterable[str]]] = {"secret": ("secret-editors",)}

    class Meta:
        model = SecretFormTestModel
        fields = ("secret", "label")


class RevealingSecretForm(ProtectedSecretForm):
    REVEAL_SECRET_FIELDS = True


class BypassSecretForm(ProtectedSecretForm):
    SECRET_FIELD_BYPASS_GROUPS = ("secret-admins",)


class FakeGroups:
    def __init__(self, names):
        self.names = names
        self.queries = 0

    def values_list(self, field_name, *, flat):
        self.queries += 1
        if field_name != "name" or not flat:
            raise AssertionError("Group names should be requested as a flat name list")
        return self.names


class FakeUser:
    def __init__(self, groups=()):
        self.groups = FakeGroups(groups)


@override_settings(CRYPTO_KEY=Fernet.generate_key().decode())
class TestSecretFieldFormMixin(SimpleTestCase):
    def setUp(self):
        self.instance = SecretFormTestModel(
            pk=1,
            secret="existing secret",
            label="before",
        )

    def test_unauthorized_secret_field_is_removed_and_cannot_be_submitted(self):
        form = ProtectedSecretForm(
            data={"secret": "unapproved update", "label": "after"},
            instance=self.instance,
            user=FakeUser(),
        )

        self.assertNotIn("secret", form.fields)
        self.assertTrue(form.is_valid(), form.errors)
        self.assertNotIn("secret", form.cleaned_data)
        self.assertEqual(self.instance.secret.get_secret_value(), "existing secret")

    def test_blank_existing_secret_is_not_revealed_or_overwritten(self):
        user = FakeUser(["secret-editors"])
        form = ProtectedSecretForm(
            data={"secret": "", "label": "after"},
            instance=self.instance,
            user=user,
        )

        self.assertNotIn("secret", form.initial)
        self.assertFalse(form.fields["secret"].required)
        self.assertTrue(form.is_valid(), form.errors)
        self.assertNotIn("secret", form.cleaned_data)
        self.assertEqual(self.instance.secret.get_secret_value(), "existing secret")
        self.assertEqual(user.groups.queries, 1)

    def test_authorized_secret_updates_are_converted_by_the_model_field(self):
        form = ProtectedSecretForm(
            data={"secret": "updated secret", "label": "after"},
            instance=self.instance,
            user=FakeUser(["secret-editors"]),
        )

        self.assertTrue(form.is_valid(), form.errors)
        self.assertIsInstance(self.instance.secret, Secret)
        self.assertEqual(self.instance.secret.get_secret_value(), "updated secret")

    def test_plaintext_initial_value_requires_explicit_opt_in(self):
        form = RevealingSecretForm(
            instance=self.instance,
            user=FakeUser(["secret-editors"]),
        )

        self.assertEqual(form.initial["secret"], "existing secret")

    def test_secret_initial_value_requires_explicit_opt_in(self):
        secret = Secret.new("prefilled secret")
        user = FakeUser(["secret-editors"])

        hidden_form = ProtectedSecretForm(
            initial={"secret": secret},
            user=user,
        )
        revealing_form = RevealingSecretForm(
            initial={"secret": secret},
            user=user,
        )

        self.assertNotIn("secret", hidden_form.initial)
        self.assertEqual(revealing_form.initial["secret"], "prefilled secret")

    def test_bypass_group_can_access_all_configured_secret_fields(self):
        form = BypassSecretForm(
            instance=self.instance,
            user=FakeUser(["secret-admins"]),
        )

        self.assertIn("secret", form.fields)
