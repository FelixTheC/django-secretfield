from django.core.exceptions import ValidationError
from django.test import SimpleTestCase
from django_secretfield.models.secret_field import SecretDateField


class SecretFieldFindingsTest(SimpleTestCase):
    def test_invalid_date_is_reported_as_validation_error(self):
        field = SecretDateField(null=True, blank=True)
        invalid_date = field.to_python("2024-02-31")

        with self.assertRaises(ValidationError):
            field.clean(invalid_date, None)
