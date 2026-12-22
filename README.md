# django-secretfield

`django-secretfield` provides Django model fields that encrypt values with Fernet.

## Disclaimer
Feel free to use it. At the moment of creation this library is mainly for me but feel free to create issues
or add ideas to make this even better.

## Installation and requirements

This project uses `uv` for dependency management, with dependencies declared in
`pyproject.toml` and pinned in `uv.lock`. To set up a checkout for development:

```shell
uv sync --locked
```

Add or update dependencies with `uv add <package>`; use `uv add --dev <package>`
for development-only tools. Commit both `pyproject.toml` and `uv.lock` when
changing dependencies so installs remain reproducible.

Run the library's Django tests with coverage from the checkout:

```shell
PYTHONPATH=src uv run coverage run -m django test tests --settings=tests.test_settings && uv run coverage report && uv run coverage html
```

This prints a coverage summary in the terminal and creates an HTML report at
`htmlcov/index.html` for interactive inspection.

The test settings use an in-memory SQLite database and generate a temporary
Fernet key for the test process; they are not intended for application use.

In a Django project that uses the published package, add it with:

```shell
uv add django-secretfield
```

The package metadata currently requires Python 3.14 or newer and Django 6.1.4 or
newer. These are declared minimum versions, not a tested compatibility matrix;
check the project metadata for updates before choosing a production environment.

## Basic usage

Import a field from its defining module and add it to your own model; you do not
need to inherit from a model supplied by this package:

```python
from django.db import models

from django_secretfield.models.secret_field import SecretCharField


class Customer(models.Model):
    tax_id = SecretCharField(max_length=32)
```

After saving or loading a model, the attribute is a `Secret` wrapper. Retrieve its
plaintext explicitly with `get_secret_value()`:

```python
customer = Customer.objects.create(tax_id="123-45-6789")
customer.refresh_from_db()
tax_id = customer.tax_id.get_secret_value()
```

The package also provides `SecretTextField`, `SecretEmailField`, `SecretDateField`,
and `SecretDateTimeField` in the same module. Choose a field based on the plaintext
type and validation you need.

## Configure encryption

For a single-key setup, set `CRYPTO_KEY` in Django settings and load it from
deployment-managed secret configuration, not from source control:

```python
# settings.py
import os

CRYPTO_KEY = os.environ["CRYPTO_KEY"]
```

Generate a Fernet key once with the package helper, then persist it in your secret
store before deploying:

```shell
uv run python -c 'from django_secretfield.security.encryption import create_fernet_key; print(create_fernet_key())'
```

Do not generate a new key at application startup: data encrypted with a key that
is discarded cannot be decrypted. For key retrieval and rotation, use the provider
configuration below; `SECRET_FIELD_KEY_PROVIDER` takes precedence over
`CRYPTO_KEY` when both are configured.

## Fernet key providers

By default, the library reads a single key from `CRYPTO_KEY` in Django settings. To
load keys from your own secret store, configure `SECRET_FIELD_KEY_PROVIDER` with a
dotted import path to a provider class (or set it to a provider instance):

```python
# settings.py
SECRET_FIELD_KEY_PROVIDER = "myproject.secrets.SecretFieldKeys"
```

The provider is instantiated without arguments and implements `get_keys()`. Return
the current key first, followed by previous keys that are still needed to decrypt
existing values:

```python
# myproject/secrets.py
class SecretFieldKeys:
    def get_keys(self) -> list[str]:
        return [
            secret_store.read("django-secretfield/current-key"),
            secret_store.read("django-secretfield/previous-key"),
        ]
```

Encryption uses the first key; decryption tries the keys in order. Keep old keys in
the ring until all values encrypted with them have been rotated. The provider
instance is cached after its first resolution, while `get_keys()` is called for
each encryption/decryption operation. A provider can implement its own caching if
reading from the secret store on every operation is too costly.

The provider returns raw Fernet key material to the Django process. For code that
uses the security utility directly, it can also be injected:

```python
from django_secretfield.security.utils import SecurityUtil

security = SecurityUtil(key_provider=SecretFieldKeys())
```

Keys can be generated with `create_fernet_key()` from
`django_secretfield.security.encryption`; persist generated keys in the deployment's
secret store rather than generating a new key at application startup.

## Rotating stored values

Key rotation is application-specific because the library does not know which of
your models and fields contain encrypted data. Add a management command to your
Django app, list the fields to rotate explicitly, and configure the provider with
the new key first followed by every old key that may have encrypted existing
values. The example below reads keys from the same provider used by the library;
it does not expose a key in command-line arguments:

```python
# myapp/management/commands/rotate_secretfield_keys.py
from cryptography.fernet import Fernet, InvalidToken
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from django_secretfield.models.secret_field import Secret
from myapp.models import Member
from myproject.secrets import SecretFieldKeys

ROTATION_TARGETS = ((Member, ("email", "phone")),)


class Command(BaseCommand):
    help = "Re-encrypt selected django-secretfield values with the current key."

    def handle(self, *args, **options):
        keys = list(SecretFieldKeys().get_keys())
        if not keys:
            raise CommandError("The key provider returned no keys.")

        fernets = [Fernet(key.encode("ascii")) for key in keys]
        rotated_count = 0

        for model, field_names in ROTATION_TARGETS:
            for obj in model.objects.all().iterator():
                changed_fields = []
                for field_name in field_names:
                    secret = getattr(obj, field_name)
                    if secret is None:
                        continue
                    if not isinstance(secret, Secret):
                        raise CommandError(f"{model.__name__}.{field_name} is not a Secret value.")

                    token = secret.value.encode("ascii")
                    for index, fernet in enumerate(fernets):
                        try:
                            fernet.decrypt(token)
                        except InvalidToken:
                            continue

                        if index:
                            secret.rotated_value(keys[index])
                            changed_fields.append(field_name)
                        break
                    else:
                        raise CommandError(
                            f"Cannot decrypt {model.__name__} object {obj.pk} "
                            f"field {field_name} with any configured key."
                        )

                if changed_fields:
                    with transaction.atomic():
                        obj.save(update_fields=changed_fields)
                    rotated_count += len(changed_fields)

        self.stdout.write(self.style.SUCCESS(f"Rotated {rotated_count} values."))
```

Adapt `ROTATION_TARGETS` and imports to your project. Run the command after all
application processes are configured with the same key ring; keep the old keys
available until rotation completes and take a verified database backup first.
The command saves each object as it goes, so if it stops, it can be run again:
values already encrypted with the current key are skipped. It fails on values
that none of the configured keys can decrypt rather than silently ignoring them.
This example rotates Fernet ciphertext only; legacy plaintext data needs a
separate migration before removing the old key.

## Behavior and limitations

Fernet encryption uses a random nonce, so encrypting the same plaintext twice
produces different ciphertext. Consequently, ordinary plaintext lookups such as
`Customer.objects.filter(tax_id="123-45-6789")` do not work; uniqueness constraints
on encrypted values cannot enforce plaintext uniqueness, and ordering or indexing
the ciphertext does not provide meaningful plaintext ordering or search. Fetch
records by non-secret fields and decrypt in application code where appropriate.

## Optional forms integration

The opt-in `SecretFieldFormMixin` provides reusable group-based form field
visibility and safe handling of existing secret values. Configure each protected
form field with the groups allowed to edit it, and pass the current user when
constructing the form:

```python
from django import forms

from django_secretfield.forms import SecretFieldFormMixin
from myapp.models import Customer


class CustomerForm(SecretFieldFormMixin, forms.ModelForm):
    SECRET_FIELD_GROUPS = {"tax_id": ("finance",)}
    SECRET_FIELD_BYPASS_GROUPS = ("secret-admins",)

    class Meta:
        model = Customer
        fields = ("tax_id", "name")


form = CustomerForm(request.POST or None, instance=customer, user=request.user)
```

The user must belong to at least one group listed for a field, or to a group in
`SECRET_FIELD_BYPASS_GROUPS`, to see that field. Otherwise the field is removed
from the form, so submitted values for it are ignored. If no user is supplied,
the mixin treats the user as having no groups. For an authorized user, existing
secret values are blank by default; leaving a field blank preserves its current
value. Set `REVEAL_SECRET_FIELDS = True` on the form only if displaying plaintext
in the page is acceptable. Set `PRESERVE_EMPTY_SECRET_FIELDS = False` to disable
blank-as-unchanged behavior; make the corresponding form field optional if users
should be able to clear a required value. Subclasses can override `get_user()`
when they obtain the user from a source other than the `user=` form argument.

This is form behavior, not a complete authorization boundary: enforce the same
policy in views or service code for every other write path. The mixin expects a
Django-compatible user `groups` relation and can be used with custom user models
that provide that relation. The underlying secret model fields continue to handle
plaintext-to-`Secret` conversion during model-form validation.

The fields implement `deconstruct()` and preserve options such as the plaintext
`max_length`, so Django can serialize them into migrations. Create and apply
migrations normally, and keep the import path used by existing migrations
available if you later move or rename the field classes. Changing encryption keys
does not itself alter the schema; use the rotation guidance above to re-encrypt
stored values.