"""Compatibility reads for optional, statically declared public protocol members.

Callers pass an explicit field expression, not a string member name or a
reflection function. The helper does not resolve names or access an object's
internals, grant permissions, or suppress non-AttributeError failures. It only
preserves the optional-field convention for legacy SDK and test DTOs.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import TypeVar

_T = TypeVar("_T")
_U = TypeVar("_U")
_D = TypeVar("_D")


def read_optional_member(receiver: _T, read: Callable[[_T], _U], default: _D) -> _U | _D:
    """Read the caller's statically named member once; default only if absent."""
    try:
        return read(receiver)
    except AttributeError:
        return default


def has_optional_member(receiver: _T, read: Callable[[_T], object]) -> bool:
    """Distinguish an absent member from a present None or other falsy value."""
    try:
        read(receiver)
    except AttributeError:
        return False
    return True
