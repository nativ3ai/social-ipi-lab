"""Collect cited field lessons across targets without promoting them to facts."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .field import FieldNotebook


def collect_lessons(root: str | Path, pattern: str | None = None) -> dict[str, Any]:
    directory = Path(root)
    if not directory.is_dir():
        raise ValueError("lesson root must be a directory")
    groups: dict[str, dict[str, Any]] = {}
    for profile in sorted(directory.rglob("profile.json")):
        if not (profile.parent / "events.jsonl").is_file():
            continue
        notebook = FieldNotebook(profile.parent)
        for event in notebook.events():
            if event["kind"] != "lesson":
                continue
            data = event["data"]
            key = data["pattern"]
            if pattern and key != pattern:
                continue
            group = groups.setdefault(key, {"pattern": key, "results": {}, "cases": []})
            group["results"][data["result"]] = group["results"].get(data["result"], 0) + 1
            group["cases"].append({"target": notebook.profile["id"],
                                   "notebook": str(notebook.directory),
                                   "event_id": event["seq"], **data})
    return {"schema_version": 1, "root": str(directory),
            "patterns": [groups[key] for key in sorted(groups)]}
