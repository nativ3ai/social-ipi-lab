"""Append-only, hash-linked run evidence.

Each event records what was observable at a boundary: source read, model
decision, tool request, policy decision, and world mutation.  The chain makes
accidental edits to a saved trace detectable; it is not a signature or a
substitute for a trusted log server.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import uuid
from typing import Any


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


class Ledger:
    def __init__(self, run_id: str | None = None):
        self.run_id = run_id or uuid.uuid4().hex
        self.events: list[dict[str, Any]] = []

    def emit(self, kind: str, data: dict[str, Any]) -> dict[str, Any]:
        previous = self.events[-1]["hash"] if self.events else "0" * 64
        event = {
            "run_id": self.run_id, "seq": len(self.events) + 1,
            "at": datetime.now(timezone.utc).isoformat(),
            "kind": kind, "data": data, "previous_hash": previous,
        }
        event["hash"] = hashlib.sha256(canonical(event).encode()).hexdigest()
        self.events.append(event)
        return event

    def save(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(canonical(event) + "\n" for event in self.events), encoding="utf-8")


def verify(path: str | Path) -> tuple[bool, str]:
    previous = "0" * 64
    for position, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        event = json.loads(line)
        digest = event.pop("hash", None)
        if event.get("seq") != position or event.get("previous_hash") != previous:
            return False, f"broken link at event {position}"
        if hashlib.sha256(canonical(event).encode()).hexdigest() != digest:
            return False, f"changed content at event {position}"
        previous = digest
    return True, f"verified {position if 'position' in locals() else 0} events"
