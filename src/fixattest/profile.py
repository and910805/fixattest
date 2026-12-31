"""Parse evidence as received. Canonicalize reports only."""

import json
import re
from typing import NoReturn

import rfc8785


MAX_BYTES = 1 << 20
MAX_DEPTH = 24
MAX_NODES = 20_000
MAX_INT = (1 << 53) - 1


class Invalid(ValueError):
    """A value violates the profile, or a report cannot be serialized."""


class Limit(Invalid):
    """An input document exceeds its resource budget."""


def check(value: str) -> None:
    """Validate an unescaped string or key without normalizing it."""
    if type(value) is not str:
        raise Invalid("expected string")
    if value.isascii():
        return
    for char in value:
        point = ord(char)
        if 0xD800 <= point <= 0xDFFF or 0xFDD0 <= point <= 0xFDEF or (point & 0xFFFF) >= 0xFFFE:
            raise Invalid("invalid Unicode scalar or noncharacter")


def _budget(text: str) -> None:
    """Bound allocation *before* json.loads. Syntax belongs to the decoder.

    Depth counts open containers, starting at 1 for the root. Each JSON value
    is a node. A nonempty container adds one child plus one per comma, whether
    it is a list or an object (member names are not additional values).
    """
    depth = 0
    nodes = 1
    quoted = escaped = after_open = False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
            continue
        if char in " \r\n\t":
            continue
        if char == "," or (after_open and char not in "]}"):
            nodes += 1
            if nodes > MAX_NODES:
                raise Limit("JSON node limit")
        after_open = char in "[{"
        if after_open:
            depth += 1
            if depth > MAX_DEPTH:
                raise Limit("JSON depth limit")
        elif char in "]}":
            depth -= 1
            if depth < 0:
                raise Invalid("unexpected closing delimiter")
        elif char == '"':
            quoted = True


def _integer(token: str) -> int:
    # Bound work before conversion, including for arbitrarily long tokens.
    if len(token) > 17 or not re.fullmatch(r"0|-?[1-9][0-9]*", token):
        raise Invalid("invalid integer token")
    return int(token)


def _reject_number(token: str) -> NoReturn:
    raise Invalid("fraction, exponent or nonfinite number")


def _object(pairs: list) -> dict:
    result = {}
    for key, item in pairs:
        if key in result:
            raise Invalid("duplicate member name")
        result[key] = item
    return result


def _validate(value: object) -> None:
    """Check the common data model, including unused nested extensions."""
    kind = type(value)
    if value is None or kind is bool:
        return
    if kind is int:
        if not -MAX_INT <= value <= MAX_INT:
            raise Invalid("integer outside interoperable range")
    elif kind is str:
        check(value)
    elif kind is list:
        for item in value:
            _validate(item)
    elif kind is dict:
        for key, item in value.items():
            check(key)
            _validate(item)
    else:
        raise Invalid("unsupported JSON type")


def loads(raw: bytes) -> dict:
    """Decode one bounded UTF-8 object. The caller retains the original bytes."""
    if type(raw) is not bytes:
        raise Invalid("expected bytes")
    if len(raw) > MAX_BYTES:
        raise Limit("JSON byte limit")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise Invalid("unexpected BOM")
    try:
        text = raw.decode("utf-8")
        _budget(text)
        obj = json.loads(
            text,
            object_pairs_hook=_object,
            parse_int=_integer,
            parse_float=_reject_number,
            parse_constant=_reject_number,
        )
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise Invalid("invalid UTF-8 or JSON syntax") from None
    if type(obj) is not dict:
        raise Invalid("expected root object")
    _validate(obj)
    return obj


def equal(a: object, b: object) -> bool:
    """Compare validated JSON values, keeping booleans distinct from integers."""
    if type(a) is not type(b):
        return False
    if type(a) is dict:
        return a.keys() == b.keys() and all(equal(a[k], b[k]) for k in a)
    if type(a) is list:
        return len(a) == len(b) and all(equal(x, y) for x, y in zip(a, b))
    return (a is None or type(a) in (bool, int, str)) and a == b


def canonical(obj: dict) -> bytes:
    """Serialize an output model only. Any failure here is an output error."""
    if type(obj) is not dict:
        raise Invalid("expected report object")
    try:
        _validate(obj)
    except RecursionError:
        raise Invalid("invalid report structure") from None
    try:
        return rfc8785.dumps(obj)
    except Exception:
        # The caller must never fall back to ordinary JSON or a partial report.
        raise Invalid("JCS serialization failed") from None
