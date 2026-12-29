"""Builds the OpenAPI document from ``endpoints.py``."""

import inspect

from drf_spectacular.extensions import OpenApiAuthenticationExtension
from drf_spectacular.openapi import AutoSchema
from drf_spectacular.plumbing import ResolvedComponent, build_parameter_type
from drf_spectacular.utils import OpenApiParameter
from rest_framework.views import APIView
from uritemplate import variables

from .shapes import TYPES, Choice, to_schema

PREFIX = '/api/v1'

ERROR = {
    'type': 'object',
    'description': 'Every failed request answers in this form.',
    'properties': {
        'success': {'type': 'boolean', 'enum': [False]},
        'error': {
            'type': 'object',
            'properties': {
                'code': {'type': 'integer', 'description': 'HTTP status'},
                'type': {'type': 'string'},
                'message': {'type': 'string', 'description': 'Can be shown to the user.'},
                'details': {
                    'type': 'object', 'nullable': True, 'additionalProperties': True,
                    'description': 'The message for each wrong field.',
                },
                'error_code': {'type': 'string', 'description': 'Fixed name of the error, for code to check.'},
                'request_id': {'type': 'string'},
            },
            'required': ['message'],
        },
    },
    'required': ['success', 'error'],
}
PAGE_META = {'pagination': {
    'count': int, 'page': int, 'page_size': int, 'total_pages': int, 'next': str, 'previous': str,
}}
PATH_TYPES = {
    'slug': str, 'token': str, 'slot_id': int, 'step_number': int,
    'action': Choice('approve', 'reject'),
}


class CookieJWTScheme(OpenApiAuthenticationExtension):
    target_class = 'core.authentication.CookieJWTAuthentication'
    name = ['cookieAuth', 'bearerAuth']

    def get_security_definition(self, auto_schema):
        return [
            {
                'type': 'apiKey', 'in': 'cookie', 'name': 'access_token',
                'description': (
                    'Set by signing in on the website. Requests that change something also need the '
                    '`X-CSRFToken` header; get its value from `GET /auth/csrf/`.'
                ),
            },
            {
                'type': 'http', 'scheme': 'bearer', 'bearerFormat': 'JWT',
                'description': 'The `access` value returned by `POST /auth/login/`. It lasts 15 minutes.',
            },
        ]

    def get_security_requirement(self, auto_schema):
        return [{'cookieAuth': []}, {'bearerAuth': []}]


def route_name(method, path):
    """The key of a route in ``endpoints.py``."""
    return f'{method.upper()} {path.removeprefix(PREFIX)}'.replace('{pk}', '{id}')


def find(method, path):
    """The entry in ``endpoints.py`` for a route, or None."""
    from .endpoints import ENDPOINTS

    return ENDPOINTS.get(route_name(method, path))


def drop_hidden(endpoints, **kwargs):
    """Leave out routes that exist only as a side effect of the URL patterns."""
    from .endpoints import HIDDEN

    return [entry for entry in endpoints if route_name(entry[2], entry[0]) not in HIDDEN]


class DocumentedSchema(AutoSchema):
    @property
    def _doc(self):
        return find(self.method, self.path) if self.path.startswith(PREFIX) else None

    def get_operation(self, path, path_regex, path_prefix, method, registry):
        self.registry = registry
        self.path, self.method = path, method.upper()
        return super().get_operation(path, path_regex, path_prefix, method, registry)

    def get_summary(self):
        return self._doc.summary if self._doc else super().get_summary()

    def get_description(self):
        """The method's own docstring, or the class one when the class is a single endpoint."""
        action = getattr(self.view, getattr(self.view, 'action', None) or self.method.lower(), None)
        own = inspect.getdoc(action) if action and action.__doc__ else ''
        single = len(set(self.view.allowed_methods) - {'OPTIONS'}) == 1
        if not own and single and type(self.view).__bases__ == (APIView,) and type(self.view).__doc__:
            own = inspect.getdoc(type(self.view))
        return own or ''

    def _is_list_view(self, serializer=None):
        return self._doc.summary.startswith('List ') if self._doc else super()._is_list_view(serializer)

    def _get_paginator(self):
        return None if self._doc else super()._get_paginator()

    def get_filter_backends(self):
        return [] if self._doc else super().get_filter_backends()

    def _resolve_path_parameters(self, names):
        if not self._doc:
            return super()._resolve_path_parameters(names)
        return [
            build_parameter_type(
                name=name, location=OpenApiParameter.PATH,
                schema=to_schema(PATH_TYPES.get(name, 'uuid'), None),
            )
            for name in variables(self.path)
        ]

    def get_override_parameters(self):
        if not self._doc:
            return super().get_override_parameters()
        query = dict(self._doc.query)
        if self._doc.paged:
            query |= {'page': int, 'page_size': int}
        return [
            OpenApiParameter(
                name, type=to_schema(shape, None) if shape not in TYPES else shape,
                location=OpenApiParameter.QUERY, required=False,
            )
            for name, shape in query.items()
        ]

    def _reference(self, direction):
        def resolve(serializer):
            return self.resolve_serializer(serializer(), direction).ref
        return resolve

    def _get_request_body(self, direction='request'):
        if not self._doc:
            return super()._get_request_body(direction)
        if self._doc.body is None:
            return None
        if self.method == 'PATCH':
            def resolve(serializer):
                return self.resolve_serializer(serializer(partial=True), direction).ref
        else:
            resolve = self._reference(direction)
        schema = to_schema(self._doc.body, resolve)
        kinds = ['multipart/form-data'] if self._doc.upload else ['application/json']
        return {'content': {kind: {'schema': schema} for kind in kinds}, 'required': True}

    def _get_response_bodies(self, direction='response'):
        if not self._doc:
            return super()._get_response_bodies(direction)
        error = ResolvedComponent(
            name='Error', type=ResolvedComponent.SCHEMA, object='Error', schema=ERROR,
        )
        self.registry.register_on_missing(error)
        answer = self._doc.response()
        done = {'description': 'Done.'}
        if answer is not None:
            done['content'] = {
                'application/json': {'schema': to_schema(answer, self._reference(direction))},
            }
        repeat = self._doc.repeat_status
        return {
            str(self._doc.status): done,
            **({str(repeat): {**done, 'description': 'Already done by an earlier request.'}} if repeat else {}),
            'default': {
                'description': 'The request failed.',
                'content': {'application/json': {'schema': error.ref}},
            },
        }

