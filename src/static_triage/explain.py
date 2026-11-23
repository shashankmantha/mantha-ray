from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Iterable

from .capa_risk import (
    RISK_POLICY_VERSION,
    capability_groups,
    find_combinations,
    is_routine,
)
from .case_summary import clean, find_case, load_report
from .file_progress import format_size
from .selection import Selection

# Why a case or a file came out the way it did, in enough detail to argue
# with. The summary says what happened; this says why, and names the exact
# capa rules behind a verdict so a false alarm can be told from a real one.

MAX_CAPABILITIES = 60
MAX_STRINGS = 25
MAX_MATCHES = 20
MAX_FILES_LISTED = 40
INVENTORY_SCAN_LIMIT = 400_000


def _block(container: object, key: str) -> dict[str, Any]:
    """A nested object, or an empty one: reports can be malformed."""

    if isinstance(container, dict):
        value = container.get(key)
        if isinstance(value, dict):
            return value
    return {}


def _items(container: object, key: str) -> list[Any]:
    """A nested list, or an empty one."""

    if isinstance(container, dict):
        value = container.get(key)
        if isinstance(value, list):
            return value
    return []


def _text(value: object, limit: int = 110) -> str:
    return clean(value, limit)


def _results_by_path(block: object) -> dict[str, dict[str, Any]]:
    """Index an analyzer's results by path, following reused_for."""

    found: dict[str, dict[str, Any]] = {}
    for result in _items(block, "results"):
        if not isinstance(result, dict):
            continue
        paths = [result.get("relative_path")]
        paths.extend(_items(result, "reused_for"))
        for path in paths:
            if isinstance(path, str) and path not in found:
                found[path] = result
    return found


def _inventory(case: Path, wanted: set[str]) -> dict[str, dict[str, Any]]:
    """Look up a few files in the inventory without loading all of it."""

    path = case / "files.jsonl"
    found: dict[str, dict[str, Any]] = {}
    if not wanted or path.is_symlink() or not path.is_file():
        return found
    try:
        with path.open(encoding="utf-8", errors="replace") as handle:
            for count, line in enumerate(handle):
                if count > INVENTORY_SCAN_LIMIT or len(found) == len(wanted):
                    break
                if not line.strip():
                    continue
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                name = entry.get("relative_path") if isinstance(entry, dict) else None
                if isinstance(name, str) and name in wanted:
                    found[name] = entry
    except OSError:
        return found
    return found


def _capability_line(capability: dict[str, Any]) -> str:
    name = str(capability.get("name") or "?")
    namespace = capability.get("namespace")
    score = capability.get("risk", {}).get("score")
    groups = capability_groups(
        name, namespace if isinstance(namespace, str) else None,
        capability.get("attack_ids") or (),
    )
    if is_routine(name):
        note = "routine"
    elif groups:
        note = ", ".join(sorted(groups))
    else:
        note = "ungrouped"
    attack = " ".join(str(a) for a in (capability.get("attack_ids") or [])[:3])
    line = f"  {str(score or 0):>3}  {_text(name, 58):<58}  [{note}]"
    if attack:
        line += f"  {_text(attack, 30)}"
    return line


def explain_file(
    report: dict[str, Any],
    case: Path,
    path: str,
    inventory: dict[str, dict[str, Any]],
) -> list[str]:
    analyzers = _block(report, "analyzers")
    lines = ["", "=" * 78, _text(path, 78), "=" * 78]

    entry = inventory.get(path)
    if entry:
        size = entry.get("size_bytes")
        bits = []
        if isinstance(size, int):
            bits.append(format_size(size))
        routing = entry.get("routing_class")
        if routing:
            bits.append(_text(routing, 24))
        digest = entry.get("sha256")
        if isinstance(digest, str):
            bits.append(f"sha256 {digest[:16]}…")
        if bits:
            lines.append("  " + " · ".join(bits))

    # What was and was not finished on this file.
    gaps = [
        gap
        for gap in _items(_block(report, "coverage"), "gaps")
        if isinstance(gap, dict) and gap.get("relative_path") == path
    ]
    if gaps:
        lines.append("")
        lines.append("Not fully checked:")
        for gap in gaps[:8]:
            lines.append(
                f"  {str(gap.get('analyzer') or '?'):8} "
                f"{_text(gap.get('reason') or gap.get('status') or '', 64)}"
            )

    # Signature.
    signatures = _signature_for(report, path)
    if signatures is not None:
        lines.extend(["", "Signature:"])
        if not signatures.get("signed"):
            lines.append("  not signed" + _why(signatures))
        else:
            publisher = signatures.get("publisher")
            lines.append(f"  claims {_text(publisher or 'an unnamed publisher', 60)}")
            covers = signatures.get("covers_file")
            if covers is True:
                lines.append("  the signature was made over this file's bytes")
            elif covers is False:
                lines.append(
                    "  *** the signature was NOT made over this file's bytes: "
                    "copied from elsewhere, or modified after signing ***"
                )
            else:
                lines.append("  could not tell whether it covers the file" + _why(signatures))
            lines.append("  the certificate chain is not checked, so this is claimed, not proven")

    # ClamAV.
    hits = [
        finding
        for finding in _items(_block(analyzers, "clamav"), "findings")
        if isinstance(finding, dict) and finding.get("relative_path") == path
    ]
    if hits:
        lines.extend(["", "ClamAV:"])
        for hit in hits[:MAX_MATCHES]:
            lines.append(f"  *** {_text(hit.get('signature'), 70)} ***")

    # YARA.
    yara = _results_by_path(analyzers.get("yara")).get(path)
    if yara and yara.get("matches"):
        lines.extend(["", "YARA-X:"])
        for match in _items(yara, "matches")[:MAX_MATCHES]:
            if not isinstance(match, dict):
                continue
            severity = str(match.get("severity") or "?")
            mark = "***" if severity == "threat" else "  "
            lines.append(
                f"  {mark} {severity:10} {_text(match.get('rule'), 44):<44} "
                f"{_text(match.get('pack'), 18)}"
            )

    # capa, which is usually the interesting part.
    capa = _results_by_path(analyzers.get("capa")).get(path)
    if capa:
        capabilities = [c for c in _items(capa, "capabilities") if isinstance(c, dict)]
        lines.extend([
            "",
            f"capa: {len(capabilities)} capabilities (risk policy {RISK_POLICY_VERSION})",
        ])
        if capa.get("cached_from"):
            lines.append("  (reused from an earlier scan of an identical file)")
        ranked = sorted(
            capabilities,
            key=lambda c: -int(c.get("risk", {}).get("score") or 0),
        )
        lines.extend(_capability_line(c) for c in ranked[:MAX_CAPABILITIES])
        if len(ranked) > MAX_CAPABILITIES:
            lines.append(f"  … and {len(ranked) - MAX_CAPABILITIES} more")

        combinations = find_combinations(
            (
                str(c.get("name") or ""),
                c.get("namespace") if isinstance(c.get("namespace"), str) else None,
                c.get("attack_ids") or (),
            )
            for c in capabilities
        )
        if combinations:
            lines.extend(["", "  Why this file was raised:"])
            for combination in combinations:
                lines.append(f"    *** {_text(combination.description, 100)}")
                for name in combination.capabilities:
                    lines.append(f"        - {_text(name, 66)}")
            lines.append(
                "    A combination is what raises a file, not any single "
                "capability above."
            )
        else:
            lines.append("")
            lines.append("  No suspicious combination: nothing raised this file.")

    # FLOSS.
    floss = _results_by_path(analyzers.get("floss")).get(path)
    if floss:
        strings = [s for s in _items(floss, "strings") if isinstance(s, dict)]
        mode = floss.get("mode") or "emulation"
        lines.extend(["", f"FLOSS ({_text(mode, 20)}): {len(strings)} strings"])
        if floss.get("fully_scanned") is False:
            lines.append("  (the file was not read to the end)")
        # Categorised strings first, then the rest while there is room: on a
        # file with few strings every one of them is worth seeing.
        notable = [s for s in strings if s.get("category")]
        if len(notable) < MAX_STRINGS:
            notable += [s for s in strings if not s.get("category")]
        for item in notable[:MAX_STRINGS]:
            label = str(item.get("category") or item.get("kind") or "string")
            lines.append(f"  {label:18} {_text(item.get('value'), 56)}")
        if len(notable) > MAX_STRINGS:
            lines.append(f"  … and {len(notable) - MAX_STRINGS} more")

    # Anything the inventory itself flagged.
    evidence = [
        item
        for item in _items(report, "review_items")
        if isinstance(item, dict)
        and item.get("relative_path") == path
        and item.get("evidence")
    ]
    if evidence:
        lines.extend(["", "Flagged in the inventory:"])
        for item in evidence:
            for note in _items(item, "evidence")[:8]:
                lines.append(f"  - {_text(note, 72)}")

    if len(lines) <= 4:
        lines.append("")
        lines.append("  Nothing recorded for this file.")
    return lines


def _why(signature: dict[str, Any]) -> str:
    error = signature.get("error")
    return f" ({_text(error, 60)})" if error else ""


def _signature_for(report: dict[str, Any], path: str) -> dict[str, Any] | None:
    block = report.get("signatures")
    if not isinstance(block, dict):
        return None
    for result in _items(block, "results"):
        if isinstance(result, dict) and result.get("relative_path") == path:
            return result
    return None


def explain_case(report: dict[str, Any]) -> list[str]:
    """What drove the case's verdict, and which files are worth opening."""

    analyzers = _block(report, "analyzers")
    status = str(report.get("status") or "unknown") if isinstance(report, dict) else "unknown"
    lines = [f"Verdict  {status.replace('_', ' ')}", ""]

    drivers: list[str] = []

    clamav = [
        f for f in _items(_block(analyzers, "clamav"), "findings")
        if isinstance(f, dict)
    ]
    if clamav:
        drivers.append(f"ClamAV matched {len(clamav)} file(s) against known malware")

    severities = _block(_block(analyzers, "yara"), "severity_counts")
    if severities.get("threat"):
        drivers.append(f"YARA-X matched {severities['threat']} threat rule(s)")
    elif severities.get("suspicious"):
        drivers.append(f"YARA-X matched {severities['suspicious']} suspicious rule(s)")

    risk = _block(_block(analyzers, "capa"), "risk")
    combinations = [c for c in _items(risk, "combinations") if isinstance(c, dict)]
    if combinations:
        drivers.append(
            f"capa found a suspicious combination in {len(combinations)} file(s)"
        )

    tampered = [
        t for t in _items(_block(report, "signatures"), "tampered")
        if isinstance(t, dict)
    ]
    if tampered:
        drivers.append(
            f"{len(tampered)} file(s) carry a signature that does not cover them"
        )

    if drivers:
        lines.append("What drove it:")
        lines.extend(f"  - {driver}" for driver in drivers)
    else:
        lines.append("Nothing raised this case.")

    if combinations:
        lines.extend(["", "Suspicious combinations:"])
        for combination in combinations[:MAX_FILES_LISTED]:
            lines.append(f"  {_text(combination.get('relative_path'), 70)}")
            lines.append(f"    {_text(combination.get('description'), 100)}")
            for name in _items(combination, "capabilities")[:6]:
                lines.append(f"      - {_text(name, 66)}")
        lines.append("")
        lines.append(
            f"  Risk policy {_text(risk.get('policy_version') or RISK_POLICY_VERSION, 8)}."
            " Open a file below to see every rule behind this."
        )

    if tampered:
        lines.extend(["", "Signatures that do not match their file:"])
        for item in tampered[:MAX_FILES_LISTED]:
            lines.append(
                f"  {_text(item.get('relative_path'), 56):<56} "
                f"claims {_text(item.get('publisher') or 'unnamed', 40)}"
            )

    worth = _worth_opening(report, combinations, tampered, clamav)
    if worth:
        lines.extend(["", "Worth opening:"])
        lines.extend(f"  ./scripts/explain.sh {_text(path, 70)}" for path in worth)

    return lines


def _worth_opening(
    report: dict[str, Any],
    combinations: list[dict[str, Any]],
    tampered: list[dict[str, Any]],
    clamav: list[dict[str, Any]],
) -> list[str]:
    paths: list[str] = []
    for source in (combinations, tampered, clamav):
        for item in source:
            path = item.get("relative_path")
            if isinstance(path, str) and path not in paths:
                paths.append(path)
    for item in _items(report, "review_items")[:MAX_FILES_LISTED]:
        if not isinstance(item, dict) or not item.get("evidence"):
            continue
        path = item.get("relative_path")
        if isinstance(path, str) and path not in paths:
            paths.append(path)
    return paths[:MAX_FILES_LISTED]


def explain(case: Path, patterns: tuple[str, ...]) -> str:
    report = load_report(case)
    if not isinstance(report, dict):
        report = {}
    selection = Selection.of(patterns)
    if selection is None:
        return "\n".join(explain_case(report))

    paths = _matching_paths(report, selection)
    if not paths:
        return (
            f"Nothing in this case matches {_text(', '.join(patterns), 70)}.\n"
            "Paths are written as the report writes them, for example "
            "bin/steam_api.dll."
        )
    inventory = _inventory(case, set(paths))
    lines: list[str] = []
    for path in paths[:MAX_FILES_LISTED]:
        lines.extend(explain_file(report, case, path, inventory))
    if len(paths) > MAX_FILES_LISTED:
        lines.append("")
        lines.append(f"… and {len(paths) - MAX_FILES_LISTED} more files matched.")
    return "\n".join(lines)


def _matching_paths(report: dict[str, Any], selection: Selection) -> list[str]:
    """Every path the case knows about that the patterns name."""

    known: list[str] = []
    seen: set[str] = set()

    def offer(value: object) -> None:
        if isinstance(value, str) and value not in seen:
            seen.add(value)
            known.append(value)

    analyzers = _block(report, "analyzers")
    for name in ("capa", "floss", "yara"):
        for path in _results_by_path(analyzers.get(name)):
            offer(path)
    for finding in _items(_block(analyzers, "clamav"), "findings"):
        if isinstance(finding, dict):
            offer(finding.get("relative_path"))
    for result in _items(_block(report, "signatures"), "results"):
        if isinstance(result, dict):
            offer(result.get("relative_path"))
    for item in _items(report, "review_items"):
        if isinstance(item, dict):
            offer(item.get("relative_path"))
    for gap in _items(_block(report, "coverage"), "gaps"):
        if isinstance(gap, dict):
            offer(gap.get("relative_path"))

    return sorted(path for path in known if selection.matches(path))


def main(argv: Iterable[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    target = Path.cwd()
    patterns: list[str] = []
    for argument in arguments:
        if not patterns and (
            Path(argument).expanduser().is_dir()
            and (
                (Path(argument).expanduser() / "report.json").is_file()
                or argument.rstrip("/").endswith("results")
            )
        ):
            target = Path(argument)
        else:
            patterns.append(argument)
    try:
        case = find_case(target)
    except SystemExit as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(explain(case, tuple(patterns)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
