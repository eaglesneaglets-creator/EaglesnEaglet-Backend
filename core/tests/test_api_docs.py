"""The API docs must stay complete, correct and viewable.

``conftest.py`` also compares every successful answer in the whole test suite
with ``core/api_docs/endpoints.py``.
"""
import re

import pytest
from django.contrib.staticfiles import finders
from drf_spectacular.drainage import GENERATOR_STATS
from drf_spectacular.generators import SchemaGenerator
from drf_spectacular.validation import validate_schema
from rest_framework.schemas.generators import EndpointEnumerator

from core.api_docs.endpoints import ENDPOINTS, HIDDEN
from core.api_docs.schema import PREFIX, route_name
from core.api_docs.shapes import Either, Nullable, mismatch


def all_routes():
    return {
        route_name(method, path)
        for path, method, _ in EndpointEnumerator().get_api_endpoints()
        if path.startswith(PREFIX)
    }


def test_every_route_is_documented():
    missing = all_routes() - set(ENDPOINTS) - HIDDEN
    assert not missing, f"Add these to core/api_docs/endpoints.py: {sorted(missing)}"


def test_docs_describe_no_route_that_is_gone():
    gone = (set(ENDPOINTS) | HIDDEN) - all_routes()
    assert not gone, f"Remove these from core/api_docs/endpoints.py: {sorted(gone)}"


@pytest.fixture(scope="module")
def schema():
    GENERATOR_STATS.reset()
    document = SchemaGenerator().get_schema(request=None, public=True)
    problems = [*GENERATOR_STATS._error_cache, *GENERATOR_STATS._warn_cache]
    assert not problems, "\n".join(problems)
    return document


def test_document_is_valid_and_has_no_gaps(schema):
    validate_schema(schema)
    operations = {
        f"{method.upper()} {path}": operation
        for path, methods in schema["paths"].items()
        for method, operation in methods.items()
    }
    assert len(operations) == len(ENDPOINTS)
    for name, operation in operations.items():
        assert operation["summary"], name
        done = next(answer for status, answer in operation["responses"].items() if status != "default")
        assert "content" in done or "204" in operation["responses"], name


def test_document_says_how_to_sign_in(schema):
    assert set(schema["components"]["securitySchemes"]) == {"cookieAuth", "bearerAuth"}


def test_docs_page_works_under_the_content_security_policy(admin_client):
    response = admin_client.get("/api/docs/")
    policy = next(part for part in response["Content-Security-Policy"].split(";") if "script-src" in part)
    assert "unsafe-inline" not in policy

    page = response.content.decode()
    scripts = re.findall(r"<script([^>]*)>(.*?)</script>", page, re.DOTALL)
    assert scripts
    assert not any(code.strip() for _, code in scripts)
    files = re.findall(r'(?:src|href)="([^"]+)"', page)
    assert files
    assert not [url for url in files if url.startswith(("http", "//"))]
    static = [url for url in files if url.startswith("/static/")]
    assert len(static) >= 3
    assert all(finders.find(url.removeprefix("/static/")) for url in static)

    script = admin_client.get("/api/docs/?script=")
    assert "SwaggerUIBundle" in script.content.decode()


@pytest.mark.parametrize(("shape", "value"), [
    ({"a": int}, {}),
    ({"a": int}, {"a": 1, "b": 2}),
    ({"a": int}, {"a": "1"}),
    ({"a": int}, {"a": None}),
    ([{"a": str}], [{"a": "x"}, {}]),
    (Either({"a": int}, {"b": int}), {"c": 1}),
])
def test_answers_that_differ_from_the_docs_are_noticed(shape, value):
    assert mismatch(shape, value)


@pytest.mark.parametrize(("shape", "value"), [
    ({"a?": int}, {}),
    ({"a": Nullable(int)}, {"a": None}),
    (Either({"a": int}, {"b": int}), {"b": 1}),
])
def test_answers_that_match_the_docs_are_accepted(shape, value):
    assert mismatch(shape, value) is None
