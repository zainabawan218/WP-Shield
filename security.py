
import secrets
import hmac
from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)


def hash_password(password):
    return generate_password_hash(password)


def verify_password(password_hash, password):
    return check_password_hash(password_hash, password)


def generate_csrf_token():
    return secrets.token_urlsafe(32)


def verify_csrf_token(session_token, form_token):
    if not session_token or not form_token:
        return False

    return hmac.compare_digest(session_token, form_token)
