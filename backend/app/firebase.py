"""Firebase Admin SDK initialization and Firestore client provider for SENTINEL X."""

import logging
import os

from app.config import settings

logger = logging.getLogger("sentinel.firebase")

try:
    import firebase_admin  # type: ignore[import-not-found]
    import firebase_admin as firebase_admin_
    from firebase_admin import credentials as firebase_credentials
except ImportError:  # pragma: no cover - optional dependency in local/dev environments
    firebase_admin = None
    firebase_admin_ = None
    firebase_credentials = None

# Global instances
_firebase_app = None
_firestore_client = None


def initialize_firebase():
    """Initialize the configured Firebase project."""
    global _firebase_app, _firestore_client

    if _firebase_app is not None:
        return _firebase_app

    if not settings.FIREBASE_PROJECT_ID:
        raise RuntimeError("FIREBASE_PROJECT_ID must be set before Firebase can be initialized.")

    # If emulator is configured
    if settings.FIREBASE_USE_EMULATOR:
        os.environ["FIRESTORE_EMULATOR_HOST"] = settings.FIRESTORE_EMULATOR_HOST
        os.environ["FIREBASE_AUTH_EMULATOR_HOST"] = settings.FIREBASE_AUTH_EMULATOR_HOST
        logger.info("Configured Firebase for local emulator host: %s", settings.FIRESTORE_EMULATOR_HOST)

    cred_path = settings.FIREBASE_CREDENTIALS_PATH
    try:
        import firebase_admin
        from firebase_admin import credentials, firestore

        if cred_path:
            if not os.path.isfile(cred_path):
                raise FileNotFoundError(
                    f"Firebase service-account file was not found at {cred_path!r}."
                )
            cred = credentials.Certificate(cred_path)
            _firebase_app = firebase_admin.initialize_app(cred, {"projectId": settings.FIREBASE_PROJECT_ID})
        else:
            _firebase_app = firebase_admin.initialize_app(options={"projectId": settings.FIREBASE_PROJECT_ID})
        _firestore_client = firestore.client(app=_firebase_app)
    except ImportError as exc:
        raise RuntimeError(
            "Firebase Admin SDK is required to initialize Firebase."
        ) from exc
    except Exception:
        logger.exception("Firebase Admin SDK initialization failed.")
        raise

    return _firebase_app


def get_firestore_client():
    """Retrieve the active Firestore client."""
    global _firestore_client  # noqa: PLW0602
    if _firestore_client is None:
        initialize_firebase()
    return _firestore_client


def verify_firebase_token(id_token: str, check_revoked: bool = True) -> dict:
    """
    Verify a Firebase ID token.
    Returns decoded token dictionary with 'uid', 'email', etc.
    Raises ValueError on invalid/expired tokens.
    """
    if not id_token or not isinstance(id_token, str):
        raise ValueError("Missing or invalid token format")

    # Strict structural check: Valid Firebase ID token is a 3-part JWT
    jwt_parts = id_token.split(".")
    if len(jwt_parts) != 3:
        raise ValueError("Invalid ID token structure: must be a valid 3-part JWT")

    try:
        if firebase_admin_ is None:
            raise RuntimeError("Firebase Admin SDK is not installed")
        decoded_token = firebase_admin_.auth.verify_id_token(id_token, check_revoked=check_revoked)
        return decoded_token
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"Token verification failed: {exc!s}")