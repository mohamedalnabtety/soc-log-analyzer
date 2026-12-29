"""Guards for reading untrusted log files.

Log content is data. Nothing in this package evaluates, executes or interpolates
it; files are opened read-only, size capped, and XML documents that declare
entities are refused before a parser sees them.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import TextIO

DEFAULT_MAX_FILE_MB = 100

_PROLOG_BYTES = 65536
_FORBIDDEN_XML = (b"<!DOCTYPE", b"<!ENTITY")
_FIRST_ELEMENT = re.compile(rb"<[^?!]")


class UnsafeInput(ValueError):
    """Raised when an input file cannot be read safely."""


def file_size_mb(path: Path) -> float:
    return path.stat().st_size / (1024 * 1024)


def check_file(path: Path, max_file_mb: int = DEFAULT_MAX_FILE_MB) -> None:
    if not path.is_file():
        raise UnsafeInput(f"not a regular file: {path}")
    size = file_size_mb(path)
    if size > max_file_mb:
        raise UnsafeInput(
            f"{path} is {size:.1f} MB, above the {max_file_mb} MB limit "
            "(raise it with --max-file-mb)"
        )


def open_text(path: Path) -> TextIO:
    return open(path, "r", encoding="utf-8", errors="replace", newline="")


def reject_xml_entities(path: Path) -> None:
    """Refuse XML that declares a doctype or entities.

    A declaration has to come before the first element, so the scan stops at the
    first start tag instead of reading the whole document.
    """
    overlap = max(len(marker) for marker in _FORBIDDEN_XML) - 1
    tail = b""
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(_PROLOG_BYTES)
            if not chunk:
                return
            window = (tail + chunk).upper()
            for marker in _FORBIDDEN_XML:
                if marker in window:
                    raise UnsafeInput(f"{path} declares XML entities, which are not accepted")
            if _FIRST_ELEMENT.search(window):
                return
            tail = window[-overlap:]
