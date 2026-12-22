import datetime as dt
import uuid
from unittest.mock import patch

from cryptography.fernet import Fernet, MultiFernet
from django.core.exceptions import ImproperlyConfigured
from django.db import connection, models
from django.test import TestCase, override_settings
from django_secretfield.models.secret_field import (
    Secret,
    SecretCharField,
    SecretDateField,
    SecretDateTimeField,
    SecretEmailField,
    SecretTextField,
)
from django_secretfield.security.utils import FERNET_UTIL, SecurityUtil


class ExampleModel(models.Model):
    secret_field = SecretCharField(max_length=100, null=True, blank=True)
    secret_txt = SecretTextField(null=True, blank=True)
    short_char_field = SecretCharField(max_length=10, null=True, blank=True)
    my_email = SecretEmailField(null=True, blank=True)

    class Meta:
        app_label = "attendance_list"  # any app that is in INSTALLED_APPS
        db_table = "test_secret_field_examplemodel"

    def __str__(self):
        return self.secret_field


class ExampleDateModel(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    day = SecretDateField(null=True, blank=True)
    daytime = SecretDateTimeField(null=True, blank=True)

    class Meta:
        app_label = "attendance_list"  # any app that is in INSTALLED_APPS
        db_table = "test_secret_field_exampledatemodel"

    def __str__(self):
        return self.secret_field


OLD_KEY = Fernet.generate_key().decode()
NEW_KEY = Fernet.generate_key().decode()


class StaticKeyProvider:
    def __init__(self, keys):
        self.keys = keys

    def get_keys(self):
        return self.keys


class ConfiguredKeyProvider:
    def get_keys(self):
        return [NEW_KEY, OLD_KEY]


class TestFernetKeyProvider(TestCase):
    def test_security_util_accepts_an_injected_key_provider(self):
        util = SecurityUtil(StaticKeyProvider([NEW_KEY, OLD_KEY]))
        old_ciphertext = Fernet(OLD_KEY.encode()).encrypt(b"old value")

        self.assertEqual(util.get_fernet().decrypt(old_ciphertext), b"old value")
        new_ciphertext = util.get_fernet().encrypt(b"new value")
        self.assertEqual(Fernet(NEW_KEY.encode()).decrypt(new_ciphertext), b"new value")

    def test_settings_provider_accepts_a_class_or_dotted_import_path(self):
        provider_path = f"{__name__}.ConfiguredKeyProvider"
        old_ciphertext = Fernet(OLD_KEY.encode()).encrypt(b"old value")

        for configured_provider in (ConfiguredKeyProvider, provider_path):
            with self.subTest(provider=configured_provider):
                with override_settings(SECRET_FIELD_KEY_PROVIDER=configured_provider):
                    util = SecurityUtil()

                    self.assertEqual(util.get_fernet().decrypt(old_ciphertext), b"old value")
                    new_ciphertext = util.get_fernet().encrypt(b"new value")

                self.assertEqual(Fernet(NEW_KEY.encode()).decrypt(new_ciphertext), b"new value")

    def test_injected_provider_must_return_a_non_empty_key_sequence(self):
        util = SecurityUtil(StaticKeyProvider([]))

        with self.assertRaises(ImproperlyConfigured):
            util.get_fernet()


class TestSecretField(TestCase):
    @classmethod
    def setUpClass(cls):
        # Create the table before TestCase opens its transaction
        with connection.schema_editor() as editor:
            editor.create_model(ExampleModel)
            editor.create_model(ExampleDateModel)
        super().setUpClass()

    @classmethod
    def tearDownClass(cls) -> None:
        super().tearDownClass()
        with connection.schema_editor() as editor:
            editor.delete_model(ExampleModel)

    def test_to_python(self):
        obj = SecretCharField(max_length=100).to_python("example data")

        self.assertTrue(obj.value.startswith("gAAAA"))
        self.assertNotEqual(obj.value, "example data")
        self.assertEqual(obj.get_secret_value(), "example data")

    def test_clean_accepts_plaintext_before_wrapping_it(self):
        field = SecretCharField(max_length=100)

        cleaned = field.clean("A plain-text value", None)

        self.assertIsInstance(cleaned, Secret)
        self.assertEqual(cleaned.get_secret_value(), "A plain-text value")

    def test_date_field_clean_accepts_date_values(self):
        field = SecretDateField(null=True, blank=True)
        value = dt.date(1990, 5, 10)

        cleaned = field.clean(value, None)

        self.assertIsInstance(cleaned, Secret)
        self.assertEqual(cleaned.get_secret_value(), value)

    def test_date_field_to_python_preserves_none(self):
        self.assertIsNone(SecretDateField(null=True).to_python(None))

    def test_field_cloning_does_not_increase_the_ciphertext_length_repeatedly(self):
        field = SecretCharField(max_length=100)
        expected_length = field.max_length

        for _ in range(3):
            field = field.clone()

        self.assertEqual(field.max_length, expected_length)

    def test_to_python_wraps_values_as_encrypted_secrets_on_assignment(self):
        obj = ExampleModel(secret_field="constructor value")

        self.assertIsInstance(obj.secret_field, Secret)
        self.assertTrue(obj.secret_field.value.startswith("gAAAA"))
        self.assertEqual(obj.secret_field.get_secret_value(), "constructor value")

        obj.secret_field = "assigned value"
        self.assertIsInstance(obj.secret_field, Secret)
        self.assertTrue(obj.secret_field.value.startswith("gAAAA"))
        self.assertEqual(obj.secret_field.get_secret_value(), "assigned value")

        obj.save()
        with connection.cursor() as cursor:
            cursor.execute(
                f"SELECT {ExampleModel._meta.get_field('secret_field').column} "
                f"FROM {ExampleModel._meta.db_table} WHERE id = %s",
                [obj.pk],
            )
            stored_value = cursor.fetchone()[0]

        self.assertTrue(stored_value.startswith("gAAAA"))
        self.assertNotEqual(stored_value, "assigned value")

    def test_secret_field_assignment_preserves_none(self):
        obj = ExampleModel(secret_field=None)

        self.assertIsNone(obj.secret_field)

    def test_secret_equality_compares_plaintext_and_supports_other_types(self):
        first = Secret.new("same value")
        second = Secret.new("same value")

        self.assertEqual(first, second)
        self.assertEqual(first, "same value")
        self.assertEqual(hash(first), hash("same value"))
        self.assertNotEqual(first, None)

    def test_secret_new_formats_date_values(self):
        value = dt.date(1990, 5, 10)
        string_secret = Secret.new("plain string")
        secret = Secret.new(
            value, return_type=dt.date, return_type_format=SecretDateField.DATE_FORMAT
        )

        self.assertTrue(string_secret.value.startswith("gAAAA"))
        self.assertEqual(string_secret.get_secret_value(), "plain string")
        self.assertTrue(secret.value.startswith("gAAAA"))
        self.assertEqual(secret.get_secret_value(), value)

    def test_field_deconstruct_keeps_the_plaintext_max_length(self):
        field = SecretCharField(max_length=100)

        _, _, _, kwargs = field.deconstruct()

        self.assertEqual(kwargs["max_length"], 100)

    def test_text_field_keeps_its_unlimited_max_length(self):
        field = SecretTextField()

        self.assertIsNone(field.max_length)
        self.assertNotIn("max_length", field.deconstruct()[3])

    def test_roundtrip(self):
        obj = ExampleModel.objects.create(secret_field="Secret data")
        obj.refresh_from_db()
        self.assertIsInstance(obj.secret_field, Secret)
        self.assertEqual(str(obj.secret_field), "*****")
        self.assertTrue(obj.secret_field.value.endswith("="))
        self.assertEqual(obj.secret_field.get_secret_value(), "Secret data")

    def test_text_field_roundtrip(self):
        obj = ExampleModel.objects.create(secret_txt="Secret text")
        obj.refresh_from_db()
        self.assertIsInstance(obj.secret_txt, Secret)
        self.assertEqual(str(obj.secret_txt), "*****")
        self.assertEqual(obj.secret_txt.get_secret_value(), "Secret text")

    def test_char_field_matches_char_length(self):
        obj = ExampleModel.objects.create(short_char_field="012345")
        obj.refresh_from_db()
        self.assertIsInstance(obj.short_char_field, Secret)
        self.assertEqual(str(obj.short_char_field), "*****")
        self.assertEqual(obj.short_char_field.get_secret_value(), "012345")

    def test_email_field(self):
        obj = ExampleModel.objects.create(my_email="loremipsum.dolorsamit@google.net")
        obj.refresh_from_db()
        self.assertIsInstance(obj.my_email, Secret)
        self.assertEqual(str(obj.my_email), "*****")
        self.assertEqual(obj.my_email.get_secret_value(), "loremipsum.dolorsamit@google.net")

    def test_rotate_key(self):
        with override_settings(SECRET_FIELD_KEY_PROVIDER=StaticKeyProvider([OLD_KEY])):
            obj = ExampleModel.objects.create(secret_field="Secret data")
            obj.refresh_from_db()

        with override_settings(SECRET_FIELD_KEY_PROVIDER=StaticKeyProvider([NEW_KEY, OLD_KEY])):
            obj.secret_field.rotated_value(OLD_KEY)
            self.assertEqual(obj.secret_field.get_secret_value(), "Secret data")

        with override_settings(SECRET_FIELD_KEY_PROVIDER=StaticKeyProvider([NEW_KEY, OLD_KEY])):
            self.assertEqual(obj.secret_field.get_secret_value(), "Secret data")

    def test_date_field(self):
        obj = ExampleDateModel.objects.create(day=dt.date(2020, 1, 1))
        obj.refresh_from_db()
        self.assertIsInstance(obj.day, Secret)
        self.assertEqual(str(obj.day), "*****")
        self.assertEqual(obj.day.get_secret_value(), dt.date(2020, 1, 1))

    def test_datetime_field(self):
        obj = ExampleDateModel.objects.create(daytime=dt.datetime(2020, 1, 1, 17, 25, 49))
        obj.refresh_from_db()
        self.assertIsInstance(obj.daytime, Secret)
        self.assertEqual(str(obj.daytime), "*****")
        self.assertEqual(obj.daytime.get_secret_value(), dt.datetime(2020, 1, 1, 17, 25, 49))

    def test_handle_from_db_value(self):
        field = SecretCharField()
        val = field.from_db_value("hello world", None, None)
        self.assertIsInstance(val, Secret)
        self.assertEqual(val.get_secret_value(), "hello world")

        # using an already encrypted value should not double encrypt it
        re_val = field.from_db_value(val.value, None, None)
        self.assertIsInstance(re_val, Secret)
        self.assertEqual(re_val.get_secret_value(), "hello world")

        new_key = Fernet.generate_key().decode()
        with patch.object(FERNET_UTIL, "get_fernet", return_value=MultiFernet([Fernet(new_key)])):
            re_val = field.from_db_value(val.value, None, None)

        self.assertIsInstance(re_val, Secret)
        self.assertEqual("hello world", re_val.get_secret_value())
