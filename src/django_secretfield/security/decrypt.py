from cryptography.fernet import InvalidToken

from django_secretfield.security.utils import FERNET_UTIL


def fernet_decryption(val: str, raise_error: bool = False) -> str:
    """
    Decrypts a value using the current Fernet key.

    Parameters
    ----------
    val : str
    raise_error : bool, optional, default False

    Returns
    -------
    str
    """
    if not val:
        return val

    fernet = FERNET_UTIL.get_fernet()
    try:
        return fernet.decrypt(val.encode()).decode()
    except InvalidToken:
        if raise_error:
            raise
        return val
