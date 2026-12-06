"""Prepare reversible PATCH bodies and complete PUT replacement documents.

Generated/example values select fields, but never become ordinary business
values sent to the server. Nested containers and arrays are copied in full.
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Sequence, Tuple

from granttrace.models import json_values_equal


def path_parts(path: Any) -> Tuple[Any, ...]:
    if isinstance(path, (list, tuple)):
        parts = tuple(path)
        if not parts or any(not isinstance(p, (str, int)) or isinstance(p, bool) for p in parts):
            raise ValueError("invalid field path")
        if any(isinstance(p, int) and p < 0 for p in parts):
            raise ValueError("negative array indexes are unsupported")
        return parts
    if not isinstance(path, str) or not path:
        raise ValueError("field path must be non-empty")
    result = []
    offset = 0
    for match in re.finditer(r"(?:^|\.)([^.\[\]]+)|\[(\d+)\]", path):
        if match.start() != offset:
            raise ValueError("invalid dot/bracket field path")
        result.append(int(match.group(2)) if match.group(2) is not None else match.group(1))
        offset = match.end()
    if offset != len(path) or not result:
        raise ValueError("invalid dot/bracket field path")
    return tuple(result)


def paths_collide(path_a: Sequence[Any], path_b: Sequence[Any]) -> bool:
    """Return True if path_a is equal to, a parent of, or a child of path_b."""
    if not path_a or not path_b:
        return False
    min_len = min(len(path_a), len(path_b))
    return tuple(path_a[:min_len]) == tuple(path_b[:min_len])


def get_path(value: Any, path: Any) -> Tuple[bool, Any]:
    current = value
    for part in path_parts(path):
        if isinstance(part, str) and isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(part, int) and isinstance(current, list) and 0 <= part < len(current):
            current = current[part]
        else:
            return False, None
    return True, current


def replace_path(value: Dict[str, Any], path: Any, replacement: Any) -> None:
    """Replace an existing leaf. Never invent partial arrays or containers."""
    parts = path_parts(path)
    current: Any = value
    for index, part in enumerate(parts):
        found, child = get_path(current, (part,))
        if not found:
            raise ValueError("mutation path is absent in the full snapshot")
        if index == len(parts) - 1:
            current[part] = copy.deepcopy(replacement)
        else:
            current = child


@dataclass
class PatchSnapshot:
    mutation: Dict[str, Any]
    restore: Dict[str, Any]
    guards: List[Tuple[Tuple[Any, ...], Any]]
    read_path: Tuple[Any, ...]
    original: Any
    target: Any
    document: Dict[str, Any]
    ignored_paths: List[Tuple[Any, ...]]

    def _comparison_document(self, document: Dict[str, Any]) -> Dict[str, Any]:
        result = copy.deepcopy(document)
        for path in self.ignored_paths:
            exists, parent = get_path(result, path[:-1]) if len(path) > 1 else (True, result)
            if not exists:
                continue
            leaf = path[-1]
            if isinstance(parent, dict) and isinstance(leaf, str):
                parent.pop(leaf, None)
            elif isinstance(parent, list) and isinstance(leaf, int) and leaf < len(parent):
                parent[leaf] = "[EXPLICITLY_IGNORED_VOLATILE_VALUE]"
        return result

    def matches(self, document: Any) -> bool:
        """Compare values only; callers must independently establish state authority."""
        if not isinstance(document, dict):
            return False
        return (all(get_path(document, path) == (True, value) for path, value in self.guards)
                and json_values_equal(self._comparison_document(document),
                                      self._comparison_document(self.document)))

    def covers_document(self, document: Any) -> bool:
        """Reject known missing business structure before claiming persistence.

        The selected field may legitimately change shape, but its full target
        value is separately compared by the detector. Other observed fields and
        array records must still be represented; ignored volatile paths are exempt.
        This is only a structure comparison, not an authority/freshness proof.
        It cannot discover fields hidden by the initial readback itself.
        """
        if not isinstance(document, dict):
            return False

        def covers(reference: Any, value: Any, path: Tuple[Any, ...]) -> bool:
            if path == self.read_path:
                return True
            if isinstance(reference, dict):
                return isinstance(value, dict) and all(
                    key in value and covers(child, value[key], path + (key,))
                    for key, child in reference.items()
                )
            if isinstance(reference, list):
                return isinstance(value, list) and len(reference) == len(value) and all(
                    covers(child, value[index], path + (index,))
                    for index, child in enumerate(reference)
                )
            return not isinstance(value, (dict, list))

        return covers(self._comparison_document(self.document), self._comparison_document(document), ())


def ensure_reversible_merge_patch(snapshot: PatchSnapshot) -> None:
    """Reject probes whose existing restore body cannot undo RFC 7396 merging."""
    def merge_patch(target: Any, patch: Any) -> Any:
        if not isinstance(patch, dict):
            return copy.deepcopy(patch)
        result = copy.deepcopy(target) if isinstance(target, dict) else {}
        for key, value in patch.items():
            if value is None:
                result.pop(key, None)
            else:
                result[key] = merge_patch(result.get(key), value)
        return result

    # Omitted object members survive a merge: copying the old object alone
    # cannot remove a new privilege member introduced by an object probe.
    mutated = merge_patch(snapshot.restore, snapshot.mutation)
    restored = merge_patch(mutated, snapshot.restore)
    if not json_values_equal(restored, snapshot.restore):
        raise ValueError("Merge Patch probe cannot be reversed by the original snapshot")


def prepare_patch(before: Dict[str, Any], case: Dict[str, Any], mapping: Dict[str, Any], method: str = "PATCH") -> PatchSnapshot:
    if not isinstance(before, dict) or not json_values_equal(before, before):
        raise ValueError("original snapshot must be a finite, JSON-serializable object")
    mutation_path = path_parts(case.get("path", case["field_path"]))
    read_path = path_parts(mapping["field_map"][case["field_path"]])
    found, original = get_path(before, read_path)
    if not found:
        raise ValueError("probe field has no original value to restore")
    target = copy.deepcopy(case["value"])
    if json_values_equal(target, original):
        raise ValueError("probe equals the original value; a distinct probe is required")
    if str(method).upper() == "PUT":
        # Replacement semantics require the exact complete root document. A
        # projection, envelope or renamed field mapping cannot establish the
        # request representation, even when its HTTP values match a readback.
        # Callers must still independently establish authoritative actual state.
        if mapping.get("snapshot_path"):
            raise ValueError("PUT requires the complete root snapshot, not an envelope")
        if (not isinstance(mapping.get("ignore_readback_paths", []), list)
                or mapping.get("ignore_readback_paths")):
            raise ValueError("PUT cannot ignore any replacement-document field")
        if mapping.get("baseline_payload", {}) != {}:
            raise ValueError("PUT does not accept baseline payload overrides")
        if (mutation_path != read_path or mutation_path != path_parts(case["field_path"])
                or not isinstance(mutation_path[0], str)):
            raise ValueError("PUT requires identical request and readback field paths")
        field_map = mapping.get("field_map", {})
        if not isinstance(field_map, dict) or any(
            path_parts(field) != path_parts(source) for field, source in field_map.items()
        ):
            raise ValueError("PUT requires one-to-one root field mappings")
        container_map = mapping.get("snapshot_field_map", {})
        if not isinstance(container_map, dict) or any(
            not isinstance(key, str) or key not in before or path_parts(source) != (key,)
            for key, source in container_map.items()
        ):
            raise ValueError("PUT cannot remap replacement-document containers")
        if any(not isinstance(key, str) for key in before):
            raise ValueError("PUT replacement-document keys must be strings")
        put_restore = copy.deepcopy(before)
        put_mutation = copy.deepcopy(before)
        replace_path(put_mutation, mutation_path, target)
        put_guards = [((key,), copy.deepcopy(value)) for key, value in before.items()]
        put_snapshot = PatchSnapshot(put_mutation, put_restore, put_guards, read_path, copy.deepcopy(original), target,
                                     copy.deepcopy(before), [])
        if not put_snapshot.matches(before) or not json_values_equal(put_mutation, put_mutation):
            raise ValueError("PUT snapshot and replacement payload must be verifiable finite JSON")
        return put_snapshot
    template = copy.deepcopy(case.get("payload") or {})
    baseline = mapping.get("baseline_payload", {})
    if not isinstance(template, dict) or not isinstance(baseline, dict):
        raise ValueError("PATCH baseline must be an object")
    template.update(baseline)
    root = mutation_path[0]
    if not isinstance(root, str):
        raise ValueError("only object PATCH bodies are supported")
    template.setdefault(root, None)
    container_map = mapping.get("snapshot_field_map", {})
    if not isinstance(container_map, dict):
        raise ValueError("snapshot_field_map must be an object")
    prefix = path_parts(mapping["snapshot_path"]) if mapping.get("snapshot_path") else ()
    restore: Dict[str, Any] = {}
    guards: List[Tuple[Tuple[Any, ...], Any]] = []
    for key in template:
        if key in container_map:
            source_path = path_parts(container_map[key])
        elif key == root:
            tail = mutation_path[1:]
            if tail and read_path[-len(tail):] != tail:
                raise ValueError("nested field mapping requires an explicit snapshot_field_map")
            source_path = read_path[:-len(tail)] if tail else read_path
            if not source_path:
                raise ValueError("cannot map PATCH container to a readback container")
        else:
            source_path = prefix + (key,)
        exists, value = get_path(before, source_path)
        if not exists:
            raise ValueError("a field in the PATCH body has no recoverable snapshot: " + str(key))
        restore[key] = copy.deepcopy(value)
        guards.append((source_path, copy.deepcopy(value)))
    request_exists, request_original = get_path(restore, mutation_path)
    if not request_exists or not json_values_equal(request_original, original):
        raise ValueError("request and readback field mappings disagree")
    mutation = copy.deepcopy(restore)
    replace_path(mutation, mutation_path, target)
    ignored = mapping.get("ignore_readback_paths", [])
    if not isinstance(ignored, list):
        raise ValueError("ignore_readback_paths must be a list")
    ignored_paths = [path_parts(path) for path in ignored]
    for ignored_path in ignored_paths:
        if paths_collide(mutation_path, ignored_path) or any(
            paths_collide(source, ignored_path) for source, _ in guards
        ):
            raise ValueError("cannot ignore any part of a written field/container snapshot")
    snapshot = PatchSnapshot(mutation, restore, guards, read_path, copy.deepcopy(original), target,
                             copy.deepcopy(before), ignored_paths)
    if (not snapshot.matches(before) or not json_values_equal(mutation, mutation)
            or not json_values_equal(restore, restore)):
        raise ValueError("PATCH snapshot and request payloads must be verifiable finite JSON")
    return snapshot
