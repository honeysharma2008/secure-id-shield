"""Security utilities, rate limiting, and audit logging for SENTINEL X."""

import inspect
import logging
import time
import uuid
from datetime import UTC, datetime
from urllib.parse import urlparse

import fastapi

from app.config import settings
from app.firebase import get_firestore_client

logger = logging.getLogger("sentinel.security")


class Details(dict):
    """Structured, JSON-safe detail payload for security events.

    This gives audit entries a consistent shape while allowing callers to pass
    either a plain mapping or an existing Details instance.
    """

    def __init__(self, *args, **kwargs):
        super().__init__()
        self.merge(*args, **kwargs)

    @staticmethod
    def _normalize_mapping(value):
        if value is None:
            return {}
        if isinstance(value, Details):
            return dict(value)
        if isinstance(value, dict):
            return dict(value)
        if hasattr(value, "model_dump"):
            dump = value.model_dump()
            return dump if isinstance(dump, dict) else {}
        if hasattr(value, "dict"):
            dump = value.dict()
            return dump if isinstance(dump, dict) else {}
        if hasattr(value, "__iter__") and not isinstance(value, (str, bytes, bytearray)):
            try:
                return dict(value)
            except (TypeError, ValueError):
                pass
        raise TypeError("Details value must be a mapping or JSON-serializable object")

    def merge(self, *args, **kwargs):
        """Merge mappings into this object and return self for chaining."""
        for item in args:
            if item is None:
                continue
            self.update(self._normalize_mapping(item))
        if kwargs:
            self.update(self._normalize_mapping(kwargs))
        return self

    def to_dict(self) -> dict:
        return dict(self)

    def copy(self):
        return Details(self)


class InMemoryRateLimiter:
    """
    Sliding window in-memory rate limiter per IP address.
    Suitable for single-worker or prototype instances.
    Production multi-worker deployments should configure Redis or API Gateway.
    """
    def __init__(self, requests_per_minute: int = 60):
        self.rate_limit = max(1, int(requests_per_minute))
        self.window_seconds = 60
        self.requests: dict[str, list[float]] = {}

    def is_rate_limited(self, client_ip: str) -> bool:
        now = time.time()
        cutoff = now - self.window_seconds
        client_history = self.requests.get(client_ip, [])

        # Filter out timestamps older than the window and keep the current state.
        client_history = [timestamp for timestamp in client_history if timestamp > cutoff]

        if len(client_history) >= self.rate_limit:
            self.requests[client_ip] = client_history
            return True

        client_history.append(now)
        self.requests[client_ip] = client_history
        return False

    def reset(self):
        """Reset all rate limit counters (for testing)."""
        self.requests.clear()


rate_limiter = InMemoryRateLimiter(requests_per_minute=settings.RATE_LIMIT_PER_MINUTE)


def check_rate_limit(request: fastapi.Request):
    """Dependency that checks if client IP has exceeded the allowed rate limit."""
    client_ip = request.client.host if request.client else "127.0.0.1"
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        client_ip = forwarded.split(",")[0].strip() or client_ip

    real_ip = request.headers.get("X-Real-IP")
    if real_ip:
        client_ip = real_ip.split(",")[0].strip() or client_ip

    if rate_limiter.is_rate_limited(client_ip):
        logger.warning("Rate limit exceeded for IP: %s", client_ip)
        raise fastapi.HTTPException(
            status_code=fastapi.status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please wait before making more requests.",
            headers={"Retry-After": "60"},
        )


async def record_audit_log(
    action: str,
    user_id: str | None = None,
    ip_address: str | None = None,
    severity: str = "Low",
    details: dict | None = None,
):
    """
    Record an immutable security event into Firestore audit_logs collection.
    """
    try:
        db = get_firestore_client()
        audit_ref = db.collection("audit_logs")
        event_id = str(uuid.uuid4())
        now_iso = datetime.now(UTC).isoformat()

        normalized_details = Details(details).to_dict() if details is not None else {}

        log_entry = {
            "id": event_id,
            "action": action,
            "user_id": user_id or "system",
            "ip_address": ip_address or "unknown",
            "severity": severity,
            "details": normalized_details,
            "timestamp": now_iso,
        }

        document_ref = audit_ref.document(event_id)
        set_method = document_ref.set

        if inspect.iscoroutinefunction(set_method):
            await set_method(log_entry)
        else:
            result = set_method(log_entry)
            if hasattr(result, "__await__"):
                await result

        logger.info("Audit log recorded: action=%s user=%s severity=%s", action, user_id, severity)
    except (AttributeError, TypeError, ValueError, RuntimeError, OSError) as exc:
        logger.error("Failed to record audit log: %s", exc)


def is_safe_url(url: str) -> bool:
    """
    Ensure URL is syntactically valid and uses safe HTTP/HTTPS schemes.
    Explicitly rejects dangerous schemes (javascript:, data:, file:, etc.).
    """
    if not url or len(url) > 2048:
        return False

    candidate = url.strip()
    if not candidate:
        return False

    lower = candidate.lower()
    dangerous_schemes = ("javascript:", "data:", "file:", "vbscript:", "about:", "blob:")
    if any(lower.startswith(s) for s in dangerous_schemes):
        return False

    try:
        parsed = urlparse(candidate)
        if parsed.scheme:
            return parsed.scheme.lower() in ("http", "https") and bool(parsed.hostname)

        # If no scheme was provided, verify with http:// prefix.
        parsed_with_scheme = urlparse("http://" + candidate)
        return parsed_with_scheme.scheme.lower() in ("http", "https") and bool(parsed_with_scheme.hostname)
    except (AttributeError, TypeError, ValueError):
        return False
