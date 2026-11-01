"""Test fixtures and configurations for SENTINEL X."""

import os
import uuid

import fastapi.testclient
import pytest

# Ensure test settings before importing app
os.environ["ENVIRONMENT"] = "testing"
os.environ["FIREBASE_USE_EMULATOR"] = "false"
os.environ["SENTINEL_MASTER_KEY"] = "k8qY3mR1wH2bV9tL7oP5xJ0nU4zF6gC8eD1sA3vK5yI="
os.environ["ALLOWED_ORIGINS"] = "http://localhost:3000,http://127.0.0.1:5500"

from app.core.security import rate_limiter
from app import firebase
from app.main import app


class MockDocumentSnapshot:
    def __init__(self, doc_id, data):
        self.id = doc_id
        self._data = data

    @property
    def exists(self):
        return self._data is not None

    def to_dict(self):
        return dict(self._data) if self._data is not None else None


class MockDocumentReference:
    def __init__(self, collection, doc_id, store):
        self.collection = collection
        self.id = doc_id
        self._store = store

    def get(self):
        return MockDocumentSnapshot(self.id, self._store.setdefault(self.collection, {}).get(self.id))

    def set(self, data, merge=False):
        docs = self._store.setdefault(self.collection, {})
        if merge and self.id in docs:
            docs[self.id].update(data)
        else:
            docs[self.id] = dict(data)

    def update(self, data):
        if self.id not in self._store.setdefault(self.collection, {}):
            raise KeyError(f"Document {self.id} not found in {self.collection}")
        self._store[self.collection][self.id].update(data)


class MockQuery:
    def __init__(self, collection, store, filters=(), order_by=None, limit=None):
        self.collection = collection
        self._store = store
        self._filters = list(filters)
        self._order_by = order_by
        self._limit = limit

    def where(self, field, operator, value):
        self._filters.append((field, operator, value))
        return self

    def order_by(self, field, direction=None):
        self._order_by = (field, direction)
        return self

    def limit(self, count):
        self._limit = count
        return self

    def stream(self):
        docs = self._store.setdefault(self.collection, {})
        matching = [
            (doc_id, data)
            for doc_id, data in docs.items()
            if all(operator == "==" and data.get(field) == value for field, operator, value in self._filters)
        ]
        if self._order_by:
            field, direction = self._order_by
            matching.sort(
                key=lambda item: item[1].get(field, ""),
                reverse=str(direction or "DESCENDING").upper() in {"DESC", "DESCENDING"},
            )
        if self._limit is not None:
            matching = matching[:self._limit]
        return [MockDocumentSnapshot(doc_id, data) for doc_id, data in matching]


class MockCollectionReference(MockQuery):
    def document(self, doc_id=None):
        return MockDocumentReference(self.collection, doc_id or str(uuid.uuid4()), self._store)


class MockFirestoreClient:
    def __init__(self):
        self.reset()

    def collection(self, name):
        return MockCollectionReference(name, self._store)

    def reset(self):
        self._store = {}


_mock_firestore = MockFirestoreClient()


def _verify_test_token(token, check_revoked=True):
    parts = token.split(":")
    if len(parts) != 3 or parts[0] != "sentinel-test-token":
        raise ValueError("Invalid test token")
    uid, role = parts[1:]
    return {"uid": uid, "email": f"{uid}@test.invalid", "role": role}


@pytest.fixture(autouse=True)
def reset_mock_state(monkeypatch):
    """Reset in-memory storage and rate limiter state before each test."""
    _mock_firestore.reset()
    monkeypatch.setattr(firebase, "_firestore_client", _mock_firestore)
    monkeypatch.setattr("app.main.initialize_firebase", lambda: None)
    monkeypatch.setattr("app.core.auth.verify_firebase_token", _verify_test_token)
    rate_limiter.reset()
    yield


@pytest.fixture
def client():
    """FastAPI TestClient fixture."""
    with fastapi.testclient.TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def admin_headers():
    """Auth headers for an Administrator."""
    return {"Authorization": "Bearer sentinel-test-token:admin-user:Admin"}


@pytest.fixture
def analyst_headers():
    """Auth headers for a Security Analyst."""
    return {"Authorization": "Bearer sentinel-test-token:analyst-user:Security Analyst"}


@pytest.fixture
def user_headers():
    """Auth headers for a regular User."""
    return {"Authorization": "Bearer sentinel-test-token:regular-user:User"}
