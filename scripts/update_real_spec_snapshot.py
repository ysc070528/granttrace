"""Keep the read-classification snapshot of real OpenAPI specifications up to date.

tests/data/real_specs holds the GET and HEAD operations of a few public specifications (method,
path, operationId, summary and description: the fields the read-only policy reads) and
expected.json, the class (READ, UNKNOWN or WRITE) granttrace.scan_safety.read_decision gives each one.
tests/test_real_spec_snapshot.py fails when a change moves any operation to another class, so a
rule change shows its effect on real APIs before it is merged.

    python scripts/update_real_spec_snapshot.py            # after an intended rule change: rewrite
                                                           # expected.json and print what moved
    python scripts/update_real_spec_snapshot.py --check    # exit 1 if expected.json is out of date
    python scripts/update_real_spec_snapshot.py --import NAME SPEC_FILE --source URL \\
        --license SPDX --copyright TEXT                    # add or refresh one specification
        [--fields-only]                                    # for a specification granttrace.parser refuses
                                                           # (Azure: $refs outside its directory)

Review every moved operation before committing the rewritten snapshot: a WRITE that becomes
READ or UNKNOWN is a weaker safety decision, and the test reports it separately.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from granttrace.parser import OpenAPIParser  # noqa: E402
from granttrace.scan_safety import read_decision  # noqa: E402

DATA_DIR = ROOT / "tests" / "data" / "real_specs"
EXPECTED = DATA_DIR / "expected.json"
FIELDS = ("method", "path", "operation_id", "summary", "description")
CLASSES = ("READ", "UNKNOWN", "WRITE")
UPDATE_COMMAND = "python scripts/update_real_spec_snapshot.py"


def operation_key(operation: Dict[str, Any]) -> str:
    return f"{operation['method']} {operation['path']}"


def fixture_names() -> List[str]:
    return sorted(path.stem for path in DATA_DIR.glob("*.json") if path.name != EXPECTED.name)


def load_fixture(name: str) -> Dict[str, Any]:
    with (DATA_DIR / f"{name}.json").open(encoding="utf-8") as handle:
        return json.load(handle)


def classify(operations: List[Dict[str, Any]]) -> Dict[str, str]:
    """The default read_decision class of every operation, by ``METHOD /path``."""
    return {operation_key(op): read_decision(dict(op))["risk_class"] for op in operations}


def snapshot_entry(classes: Dict[str, str]) -> Dict[str, Any]:
    counts = Counter(classes.values())
    return {"counts": {name: counts.get(name, 0) for name in CLASSES},
            "operations": dict(sorted(classes.items()))}


def load_expected() -> Dict[str, Any]:
    with EXPECTED.open(encoding="utf-8") as handle:
        return json.load(handle)


def current_snapshot() -> Dict[str, Any]:
    return {"specs": {name: snapshot_entry(classify(load_fixture(name)["operations"]))
                      for name in fixture_names()}}


def changes(expected: Dict[str, str], actual: Dict[str, str]) -> List[Tuple[str, str, str]]:
    """(operation, expected class, actual class) for every difference; "-" marks a missing side."""
    keys = sorted(set(expected) | set(actual))
    return [(key, expected.get(key, "-"), actual.get(key, "-")) for key in keys
            if expected.get(key, "-") != actual.get(key, "-")]


def write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


FIELDS_ONLY_NOTE = ("read from the document's paths without granttrace.parser, which refuses this specification "
                    "($refs that leave its directory, $ref siblings in Swagger 2.0); the fields and their "
                    "defaults are those OpenAPIParser.get_endpoints gives")


def _fields_only_operations(document: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The GET and HEAD operations of ``document`` with the fields and defaults of OpenAPIParser.get_endpoints."""
    operations = []
    paths = document.get("paths")
    for path, item in (paths.items() if isinstance(paths, dict) else ()):
        if not isinstance(item, dict) or "$ref" in item:
            continue
        for method in ("get", "head"):
            operation = item.get(method)
            if isinstance(operation, dict):
                operations.append({"method": method.upper(), "path": path,
                                   "operation_id": operation.get("operationId", f"{method}_{path}"),
                                   "summary": operation.get("summary", ""),
                                   "description": operation.get("description", "")})
    return operations


def import_spec(name: str, spec_file: str, source: str, license_id: str, copyright_text: str,
                fields_only: bool = False) -> None:
    original = Path(spec_file).read_bytes()
    if fields_only:
        document = json.loads(original)
        operations = _fields_only_operations(document)
        info = document.get("info") if isinstance(document.get("info"), dict) else {}
    else:
        parser = OpenAPIParser(spec_file, offline=True)
        operations = [{field: endpoint.get(field) for field in FIELDS}
                      for endpoint in parser.get_endpoints() if endpoint.get("method") in ("GET", "HEAD")]
        info = parser.raw_spec.get("info", {}) if isinstance(parser.raw_spec.get("info"), dict) else {}
    operations.sort(key=lambda op: (op["path"], op["method"]))
    source_block: Dict[str, Any] = {
        "url": source,
        "sha256": hashlib.sha256(original).hexdigest(),
        "retrieved": datetime.date.today().isoformat(),
        "title": info.get("title"),
        "version": info.get("version"),
        "license": license_id,
        "copyright": copyright_text,
        "extracted": "GET and HEAD operations only; fields: " + ", ".join(FIELDS),
    }
    if fields_only:
        source_block["extraction"] = FIELDS_ONLY_NOTE
    fixture = {"source": source_block, "operations": operations}
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    write_json(DATA_DIR / f"{name}.json", fixture)
    print(f"{name}: {len(operations)} GET/HEAD operations written")


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="exit 1 if expected.json is out of date")
    parser.add_argument("--import", dest="import_spec", nargs=2, metavar=("NAME", "SPEC_FILE"))
    parser.add_argument("--source", help="where SPEC_FILE was downloaded from")
    parser.add_argument("--license", dest="license_id", help="SPDX identifier of the specification's license")
    parser.add_argument("--copyright", dest="copyright_text", help="the specification's copyright line")
    parser.add_argument("--fields-only", action="store_true",
                        help="read the fields of a JSON SPEC_FILE that granttrace.parser refuses straight from its paths")
    args = parser.parse_args(argv)

    if args.import_spec:
        if not (args.source and args.license_id and args.copyright_text):
            parser.error("--import needs --source, --license and --copyright")
        import_spec(args.import_spec[0], args.import_spec[1], args.source, args.license_id, args.copyright_text,
                    fields_only=args.fields_only)

    snapshot = current_snapshot()
    previous = load_expected()["specs"] if EXPECTED.exists() else {}
    moved = 0
    for name in sorted(set(previous) | set(snapshot["specs"])):
        before = previous.get(name, {}).get("operations", {})
        after = snapshot["specs"].get(name, {}).get("operations", {})
        diff = changes(before, after)
        moved += len(diff)
        transitions = Counter(f"{old} -> {new}" for _, old, new in diff)
        counts = snapshot["specs"].get(name, {}).get("counts", {})
        print(f"{name}: {counts} " + (", ".join(f"{k}: {v}" for k, v in sorted(transitions.items()))
                                      if diff else "unchanged"))
        for key, old, new in diff:
            if old == "WRITE":
                print(f"  WEAKER  {key}: {old} -> {new}")
    if args.check:
        return 1 if moved else 0
    write_json(EXPECTED, snapshot)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
