from cryptography.fernet import Fernet

SECRET_KEY = "django-secretfield-tests"
CRYPTO_KEY = Fernet.generate_key().decode("ascii")

INSTALLED_APPS = []
DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}}


DEFAULT_AUTO_FIELD = "django.db.models.AutoField"
