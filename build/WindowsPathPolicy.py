#!/usr/bin/env python3
"""Shared Win32/NTFS path contract for DefenderOS runtime composition.

The universal runtime is composed on a case-sensitive ext4 filesystem and then
crosses a Windows/NTFS build boundary.  This module models the portable Win32
namespace before export so invalid characters, DOS device names, trailing dots
or spaces, Unicode aliases, and overlong components cannot reach the Windows
side of the build.
"""
from __future__ import annotations

import hashlib
import unicodedata
from pathlib import PurePosixPath
from typing import Iterable

WINDOWS_COMPONENT_ESCAPE_MARKER = "~"
WINDOWS_MAX_COMPONENT_UTF16_UNITS = 240
WINDOWS_MAX_RELATIVE_UTF16_UNITS = 30000
WINDOWS_INVALID_COMPONENT_CHARACTERS = frozenset('<>:"/\\|?*')
WINDOWS_RESERVED_DEVICE_STEMS = frozenset({
    "con", "prn", "aux", "nul", "clock$", "conin$", "conout$",
    *(f"com{index}" for index in range(1, 10)),
    *(f"lpt{index}" for index in range(1, 10)),
    "com¹", "com²", "com³", "lpt¹", "lpt²", "lpt³",
})


def utf16_units(value: str) -> int:
    return len(value.encode("utf-16-le", errors="strict")) // 2


def normalize_windows_component(value: str) -> str:
    return unicodedata.normalize("NFC", value)


def windows_component_key(value: str) -> str:
    """Return the Win32 comparison key for one already-safe component."""
    return normalize_windows_component(value).rstrip(" .").casefold()


def windows_relative_key(value: PurePosixPath | str) -> str:
    text = str(value).replace("\\", "/")
    path = PurePosixPath(text)
    return "/".join(windows_component_key(part) for part in path.parts)


def windows_reserved_device_component(value: str) -> bool:
    normalized = normalize_windows_component(value).rstrip(" .")
    if not normalized:
        return False
    stem = normalized.split(".", 1)[0].casefold()
    return stem in WINDOWS_RESERVED_DEVICE_STEMS


def windows_component_defects(value: str) -> tuple[str, ...]:
    normalized = normalize_windows_component(value)
    defects: list[str] = []
    if normalized in {"", ".", ".."}:
        defects.append("empty-or-navigation-component")
    if any(ord(character) < 32 or ord(character) == 127 for character in normalized):
        defects.append("control-character")
    if any(character in WINDOWS_INVALID_COMPONENT_CHARACTERS for character in normalized):
        defects.append("win32-forbidden-character")
    if normalized.endswith((" ", ".")):
        defects.append("trailing-dot-or-space")
    if windows_reserved_device_component(normalized):
        defects.append("reserved-dos-device-name")
    if utf16_units(normalized) > WINDOWS_MAX_COMPONENT_UTF16_UNITS:
        defects.append("component-too-long")
    return tuple(dict.fromkeys(defects))


def windows_source_component_defects(value: str) -> tuple[str, ...]:
    defects = list(windows_component_defects(value))
    if WINDOWS_COMPONENT_ESCAPE_MARKER in normalize_windows_component(value):
        defects.append("escape-marker-reserved")
    return tuple(dict.fromkeys(defects))


def _escape_character(character: str) -> str:
    return "".join(f"{WINDOWS_COMPONENT_ESCAPE_MARKER}{byte:02X}" for byte in character.encode("utf-8"))


def encode_windows_component(value: str) -> str:
    """Create a deterministic, Win32-safe spelling while retaining readability.

    Forbidden characters and the escape marker itself are represented as UTF-8
    byte escapes.  For example, ``App::Cpan.3pm`` becomes
    ``App~3A~3ACpan.3pm``.  DOS device stems are disarmed by escaping their first
    character.  Extremely long components use a content-addressed spelling and
    rely on the emitted provenance map for reverse lookup.
    """
    normalized = normalize_windows_component(value)
    trailing_start = len(normalized.rstrip(" ."))
    output: list[str] = []
    for index, character in enumerate(normalized):
        forbidden = (
            character == WINDOWS_COMPONENT_ESCAPE_MARKER
            or character in WINDOWS_INVALID_COMPONENT_CHARACTERS
            or ord(character) < 32
            or ord(character) == 127
            or (index >= trailing_start and character in {" ", "."})
        )
        output.append(_escape_character(character) if forbidden else character)
    candidate = "".join(output)
    if windows_reserved_device_component(candidate):
        candidate = _escape_character(candidate[0]) + candidate[1:]
    if not candidate or utf16_units(candidate) > WINDOWS_MAX_COMPONENT_UTF16_UNITS:
        digest = hashlib.sha256(normalized.encode("utf-8", errors="strict")).hexdigest()
        suffix = PurePosixPath(normalized).suffix
        if suffix and not windows_component_defects("x" + suffix) and utf16_units(suffix) <= 24:
            candidate = f"~defender-sha256-{digest}{suffix}"
        else:
            candidate = f"~defender-sha256-{digest}"
    defects = windows_component_defects(candidate)
    if defects:
        raise ValueError(
            f"Windows component encoding produced an unsafe result {candidate!r}: {', '.join(defects)}"
        )
    return candidate


def windows_relative_path_defects(value: PurePosixPath | str) -> tuple[str, ...]:
    text = str(value).replace("\\", "/")
    path = PurePosixPath(text)
    defects: list[str] = []
    if path.is_absolute():
        defects.append("absolute-path")
    if not path.parts:
        defects.append("empty-path")
    for component in path.parts:
        for defect in windows_component_defects(component):
            defects.append(f"{component!r}:{defect}")
    if utf16_units(text) > WINDOWS_MAX_RELATIVE_UTF16_UNITS:
        defects.append("relative-path-too-long")
    return tuple(dict.fromkeys(defects))


def windows_absolute_path_defects(value: str) -> tuple[str, ...]:
    path = PurePosixPath(value)
    defects: list[str] = []
    if not path.is_absolute():
        defects.append("non-absolute-path")
    components = path.parts[1:] if path.is_absolute() else path.parts
    for component in components:
        for defect in windows_component_defects(component):
            defects.append(f"{component!r}:{defect}")
    relative = "/".join(components)
    if utf16_units(relative) > WINDOWS_MAX_RELATIVE_UTF16_UNITS:
        defects.append("relative-path-too-long")
    return tuple(dict.fromkeys(defects))


def first_windows_path_defects(paths: Iterable[str]) -> list[tuple[str, tuple[str, ...]]]:
    return [
        (path, defects)
        for path in paths
        if (defects := windows_absolute_path_defects(path))
    ]
