"""Guest tags a test is parametrized with need markers of the same name."""

import os
import pytest
from enum import Enum
from tests.utils.connection import ConnectionTag
from tests.utils.connection.docker_connection import (
    DOCKER_SERVICE_IDS,
    DOCKER_VM_SERVICE_IDS,
)
from typing import Dict, Iterator, List, Optional, Sequence, Set

# mirrors natlab's lab.yml; the playwright runner depends_on openwrt-gw-01
CAPABILITY_BY_KEYWORD = {
    "windows": "windows",
    "mac": "mac",
    "android": "android",
    "nlx": "nlx",
    "fullcone": "fullcone",
    "openwrt": "openwrt",
    "playwright": "openwrt",
}

_MAX_DEPTH = 6
_SKIP_ENV = "NATLAB_SKIP_MARKER_CHECK"


def capability_of(tag: ConnectionTag) -> Optional[str]:
    """The capability this guest belongs to, if any.

    Derived from the service the tag names, falling back to the tag's own name: the
    fullcone, openwrt and nlx VM gateways have no service mapping.
    """
    service = DOCKER_SERVICE_IDS.get(tag) or DOCKER_VM_SERVICE_IDS.get(tag) or ""
    words = set(service.split("-")) | set(tag.name.lower().split("_"))
    for keyword, capability in CAPABILITY_BY_KEYWORD.items():
        if keyword in words:
            return capability
    return None


def _tags_in(value: object, depth: int = 0) -> Iterator[ConnectionTag]:
    if depth > _MAX_DEPTH:
        return
    # exact type: a Mock(spec=ConnectionTag.X) passes isinstance
    if type(value) is ConnectionTag:  # pylint: disable=unidiomatic-typecheck
        yield value
    elif isinstance(value, (Enum, type)):
        return
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            yield from _tags_in(item, depth + 1)
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _tags_in(key, depth + 1)
            yield from _tags_in(item, depth + 1)
    else:
        for name, attribute in getattr(value, "__dict__", {}).items():
            if not name.startswith("__"):
                yield from _tags_in(attribute, depth + 1)


def required_capabilities(item: object) -> Set[str]:
    params: Dict[str, object] = (
        getattr(getattr(item, "callspec", None), "params", {}) or {}
    )
    tags = {tag for value in params.values() for tag in _tags_in(value)}
    return {c for c in (capability_of(tag) for tag in tags) if c}


def unmarked_guests(items: Sequence) -> List[str]:
    """One line per test parametrized with a guest it did not declare."""
    problems = []
    for item in items:
        marks = {mark.name for mark in item.iter_markers()}
        missing = sorted(required_capabilities(item) - marks)
        if missing:
            problems.append(
                f"{item.nodeid} uses {', '.join(missing)} but is not marked: "
                f"add @pytest.mark.{missing[0]}"
            )
    return problems


def check_marked_guests(items: Sequence) -> None:
    if os.environ.get(_SKIP_ENV):
        return
    problems = unmarked_guests(items)
    if problems:
        # anything else raised from a collection hook becomes an INTERNALERROR
        raise pytest.UsageError(
            "these tests need a guest their markers do not declare, so a shard that "
            "skipped that guest would run them anyway:\n  "
            + "\n  ".join(problems)
            + f"\n(set {_SKIP_ENV}=1 to run regardless)"
        )
