"""Short notation for the JSON an action receives or returns.

A shape is one of: a serializer class, a Python type (``str``, ``int``,
``float``, ``bool``), one of the markers below, ``[shape]`` for a list, or a
``{name: shape}`` dict. A name ending in ``?`` is optional.
"""

from rest_framework.serializers import BaseSerializer

UUID, DATETIME, DATE, URL, EMAIL, FILE = 'uuid', 'date-time', 'date', 'uri', 'email', 'binary'
ANY = 'any'


class Nullable:
    def __init__(self, shape):
        self.shape = shape


class Map:
    """An object whose keys are not known in advance."""

    def __init__(self, shape):
        self.shape = shape


class Either:
    def __init__(self, *shapes):
        self.shapes = shapes


class With:
    """A serializer's output with extra fields added by the view."""

    def __init__(self, serializer, **extra):
        self.serializer, self.extra = serializer, extra


class Choice:
    def __init__(self, *values):
        self.values = values


TYPES = {str: 'string', int: 'integer', float: 'number', bool: 'boolean'}


def is_serializer(shape):
    return isinstance(shape, type) and issubclass(shape, BaseSerializer)


def to_schema(shape, resolve):
    """OpenAPI schema of a shape; ``resolve`` turns a serializer class into a reference."""
    def inner(part):
        return to_schema(part, resolve)

    if shape is ANY:
        return {}
    if isinstance(shape, str):
        return {'type': 'string', 'format': shape}
    if isinstance(shape, type) and shape in TYPES:
        return {'type': TYPES[shape]}
    if is_serializer(shape):
        return resolve(shape)
    if isinstance(shape, Nullable):
        schema = inner(shape.shape)
        return {'allOf': [schema], 'nullable': True} if '$ref' in schema else {**schema, 'nullable': True}
    if isinstance(shape, Map):
        return {'type': 'object', 'additionalProperties': inner(shape.shape)}
    if isinstance(shape, Either):
        return {'oneOf': [inner(part) for part in shape.shapes]}
    if isinstance(shape, With):
        return {'allOf': [inner(shape.serializer), inner(shape.extra)]}
    if isinstance(shape, Choice):
        return {'type': 'string', 'enum': list(shape.values)}
    if isinstance(shape, list):
        return {'type': 'array', 'items': inner(shape[0])}
    if isinstance(shape, dict):
        required = [name for name in shape if not name.endswith('?')]
        return {
            'type': 'object',
            'properties': {name.rstrip('?'): inner(part) for name, part in shape.items()},
            **({'required': required} if required else {}),
        }
    raise TypeError(f'Unknown shape: {shape!r}')


def mismatch(shape, value, where='response'):
    """Why a real value does not fit a shape, or None. Used by the tests."""
    if shape is ANY:
        return None
    if isinstance(shape, Nullable):
        return None if value is None else mismatch(shape.shape, value, where)
    if isinstance(shape, Either):
        reasons = [mismatch(part, value, where) for part in shape.shapes]
        return None if None in reasons else reasons[0]
    if isinstance(shape, With):
        missing = [name for name in shape.extra if not name.endswith('?') and name not in value]
        return f'{where} lacks {missing}' if missing else None
    if is_serializer(shape):
        used = getattr(value, 'serializer', None)
        if used is None:
            return None if isinstance(value, dict) else f'{where} is not an object'
        return None if type(used) is shape else f'{where} is {type(used).__name__}, not {shape.__name__}'
    if isinstance(shape, list):
        if not isinstance(value, (list, tuple)):
            return f'{where} is not a list'
        child = getattr(getattr(value, 'serializer', None), 'child', None)
        if child is not None and is_serializer(shape[0]):
            fits = type(child) is shape[0]
            return None if fits else f'{where} lists {type(child).__name__}, not {shape[0].__name__}'
        return next(filter(None, (mismatch(shape[0], item, f'{where}[]') for item in value)), None)
    if isinstance(shape, Map):
        if not isinstance(value, dict):
            return f'{where} is not an object'
        return next(filter(None, (mismatch(shape.shape, v, f'{where}.{k}') for k, v in value.items())), None)
    if isinstance(shape, dict):
        if not isinstance(value, dict):
            return f'{where} is not an object'
        names = {name.rstrip('?') for name in shape}
        missing = [name for name in shape if not name.endswith('?') and name not in value]
        extra = [name for name in value if name not in names]
        if missing or extra:
            return f'{where} lacks {missing}, has undocumented {extra}'
        return next(filter(None, (
            mismatch(part, value[name.rstrip('?')], f'{where}.{name}')
            for name, part in shape.items() if name.rstrip('?') in value
        )), None)
    if isinstance(shape, Choice):
        return None if value in shape.values else f'{where} is {value!r}'
    if value is None:
        return f'{where} is empty'
    if shape in (int, bool) and type(value) is not shape:
        return f'{where} is {type(value).__name__}, not {shape.__name__}'
    if shape is str and not isinstance(value, str):
        return f'{where} is {type(value).__name__}, not text'
    return None
