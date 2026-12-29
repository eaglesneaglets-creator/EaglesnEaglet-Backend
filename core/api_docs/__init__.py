"""
API documentation, served to admins at /api/docs/.

``endpoints.py`` says what every action receives and returns; ``schema.py``
turns that into the OpenAPI document. A new route must be added to
``endpoints.py``: ``core/tests/test_api_docs.py`` fails until it is.
"""
