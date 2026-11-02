from __future__ import annotations
import json
from decimal import Decimal
from pathlib import Path
from typing import Any, Iterator


def _json_default(value: Any):
    if isinstance(value, Decimal):
        return float(value)
    raise TypeError(f"Unsupported JSON value: {type(value).__name__}")


def read_records(path: str | Path) -> Iterator[dict]:
    """Read a JSON array or JSONL file. Records are yielded one at a time."""
    path = Path(path)
    with path.open("r", encoding="utf-8") as f:
        # Current input is a JSON array. For large arrays, ijson is optional.
        first = ""
        while not first:
            char = f.read(1)
            if not char:
                return
            if not char.isspace():
                first = char
        f.seek(0)
        if first == "[":
            try:
                import ijson  # type: ignore
                yield from ijson.items(f, "item")
                return
            except ImportError:
                # Keep a convenience fallback for small local fixtures only. Large uploads
                # must use ijson so the entire JSON array is never materialized in memory.
                if path.stat().st_size > 10 * 1024 * 1024:
                    raise RuntimeError("ijson is required to stream JSON arrays larger than 10 MiB; install requirements.txt")
                data = json.load(f, parse_float=Decimal)
                if not isinstance(data, list):
                    raise ValueError("Expected a JSON array")
                yield from data
        else:
            for line_no, line in enumerate(f, 1):
                if line.strip():
                    try:
                        yield json.loads(line, parse_float=Decimal)
                    except json.JSONDecodeError as exc:
                        raise ValueError(f"Invalid JSON on line {line_no}: {exc}") from exc


def write_json(path: str | Path, payload: Any) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with Path(path).open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False, default=_json_default)
