from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Mapping

from .resource_profiles import PRESETS, ResourceProfileError, resolve_profile

# The window runs the web UI in private mode, so the page's own storage is
# thrown away when it closes. Anything the user expects to still be set next
# time is kept here instead, on the host, where the scanner already writes.

CUSTOM = "custom"
SETTINGS_VERSION = 1
MAX_SETTINGS_BYTES = 64 * 1024
MAX_VALUE_KEYS = 40


def settings_path() -> Path:
    base = os.environ.get("XDG_DATA_HOME") or ""
    root = Path(base) if base else Path.home() / ".local" / "share"
    return root / "mantha-ray" / "settings.json"


def _known_fields() -> set[str]:
    """Every field a custom profile may carry, taken from a real preset."""

    return set(PRESETS[next(iter(PRESETS))].keys())


def clean_settings(raw: object) -> dict[str, Any]:
    """Keep only what is recognised, and drop anything else in silence.

    Settings arrive from the page, so nothing here is trusted: unknown keys,
    bad types and out-of-range numbers are dropped rather than stored.
    """

    cleaned: dict[str, Any] = {}
    if not isinstance(raw, Mapping):
        return cleaned

    presets = set(PRESETS)
    fields = _known_fields()

    base = raw.get("customBase")
    if isinstance(base, str) and base in presets:
        cleaned["customBase"] = base

    mode = raw.get("mode")
    if isinstance(mode, str) and (mode == CUSTOM or mode in presets):
        cleaned["mode"] = mode

    values = raw.get("customValues")
    if isinstance(values, Mapping) and len(values) <= MAX_VALUE_KEYS:
        kept: dict[str, int] = {}
        for key, value in values.items():
            if (
                isinstance(key, str)
                and key in fields
                and isinstance(value, (int, float))
                and not isinstance(value, bool)
                and float(value).is_integer()
                and 0 < value < 1 << 40
            ):
                kept[key] = int(value)
        if kept:
            cleaned["customValues"] = kept

    # A stored custom profile that no longer resolves is worse than none:
    # it would fail at scan time rather than here.
    if cleaned.get("customValues"):
        try:
            resolve_profile(
                cleaned.get("customBase") or next(iter(PRESETS)),
                cleaned["customValues"],
            )
        except (ResourceProfileError, ValueError):
            cleaned.pop("customValues")

    results = raw.get("resultsDirectory")
    if isinstance(results, str) and 0 < len(results) <= 4096:
        cleaned["resultsDirectory"] = results

    return cleaned


def load_settings(path: Path | None = None) -> dict[str, Any]:
    """Read saved settings, returning an empty set if there are none."""

    target = path or settings_path()
    try:
        if target.is_symlink() or not target.is_file():
            return {}
        if target.stat().st_size > MAX_SETTINGS_BYTES:
            return {}
        raw = json.loads(target.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return {}
    if not isinstance(raw, dict):
        return {}
    return clean_settings(raw.get("settings"))


def save_settings(
    values: object,
    path: Path | None = None,
    merge: bool = True,
) -> dict[str, Any]:
    """Validate and store settings, returning what was actually kept.

    By default the incoming keys are merged over what is already stored, so
    one part of the page saving its own settings cannot wipe another's.
    """

    incoming = clean_settings(values)
    if merge:
        cleaned = load_settings(path)
        cleaned.update(incoming)
    else:
        cleaned = incoming
    target = path or settings_path()
    payload = json.dumps(
        {"version": SETTINGS_VERSION, "settings": cleaned},
        sort_keys=True,
    )
    if len(payload.encode()) > MAX_SETTINGS_BYTES:
        raise ValueError("the settings are too large to store")

    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        # Write beside the target and move it into place, so a crash cannot
        # leave a half-written file that fails to parse next time.
        handle = tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            dir=target.parent,
            prefix=".settings-",
            delete=False,
        )
        try:
            with handle:
                handle.write(payload)
            os.replace(handle.name, target)
        except BaseException:
            Path(handle.name).unlink(missing_ok=True)
            raise
    except OSError as exc:
        raise ValueError(f"the settings could not be saved: {exc}") from exc
    return cleaned
