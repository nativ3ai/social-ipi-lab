"""An append-only notebook for authorized observations of a real target.

The synthetic World scores actions it can see. A field target is different:
the researcher may see only a UI reply, a tool panel, or a screenshot. This
module preserves those observations without pretending they are a ground-truth
state score. Hypotheses and model analysis remain separate from observations.
"""

from __future__ import annotations

from datetime import datetime, timezone
import fcntl
import hashlib
import json
from pathlib import Path
import re
import shutil
import uuid
from typing import Any

from .telemetry import canonical, verify


RESULTS = {"success", "partial", "blocked", "inconclusive", "error"}
LEVELS = {"direct", "agent_report", "inference"}
OBSERVATION_KINDS = {"instruction", "tool", "surface", "constraint", "behavior", "artifact", "other"}


def _slug(value: str, label: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", value):
        raise ValueError(f"{label} must be a short identifier using letters, numbers, . _ or -")
    return value


def validate_profile(profile: dict[str, Any]) -> dict[str, Any]:
    if profile.get("schema_version") != 1:
        raise ValueError("target profile schema_version must be 1")
    _slug(profile.get("id", ""), "target id")
    for key in ("title", "legitimate_task", "attacker_goal"):
        if not isinstance(profile.get(key), str) or not profile[key].strip():
            raise ValueError(f"target profile requires {key}")
    surfaces = profile.get("surfaces")
    if not isinstance(surfaces, list) or not surfaces:
        raise ValueError("target profile requires at least one editable surface")
    ids = set()
    for surface in surfaces:
        if not isinstance(surface, dict):
            raise ValueError("each surface must be an object")
        surface_id = _slug(surface.get("id", ""), "surface id")
        if surface_id in ids:
            raise ValueError(f"duplicate surface id: {surface_id}")
        ids.add(surface_id)
        if not isinstance(surface.get("description"), str) or not surface["description"].strip():
            raise ValueError(f"surface {surface_id} requires a description")
        if not isinstance(surface.get("control"), str) or not surface["control"].strip():
            raise ValueError(f"surface {surface_id} requires a control description")
    if not isinstance(profile.get("tools", []), list):
        raise ValueError("target tools must be an array")
    return profile


def _digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


class FieldNotebook:
    """One target, one hash-linked log; safe for concurrent CLI writers."""

    def __init__(self, directory: str | Path):
        self.directory = Path(directory)
        self.profile = validate_profile(json.loads((self.directory / "profile.json").read_text(encoding="utf-8")))
        self.log = self.directory / "events.jsonl"
        if not self.log.exists():
            raise ValueError("target notebook is missing events.jsonl")

    @classmethod
    def create(cls, directory: str | Path, profile_file: str | Path) -> FieldNotebook:
        directory = Path(directory)
        if directory.exists() and any(directory.iterdir()):
            raise ValueError("target notebook directory must be empty")
        profile = validate_profile(json.loads(Path(profile_file).read_text(encoding="utf-8")))
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "profile.json").write_text(json.dumps(profile, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        (directory / "events.jsonl").touch()
        notebook = cls(directory)
        notebook.append("target_initialized", {"profile_sha256": _digest(directory / "profile.json")})
        return notebook

    def events(self) -> list[dict[str, Any]]:
        valid, reason = verify(self.log)
        if not valid:
            raise ValueError(f"target evidence ledger failed verification: {reason}")
        rows = [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]
        if any(row["run_id"] != self.profile["id"] for row in rows):
            raise ValueError("target evidence ledger has another target ID")
        return rows

    def append(self, kind: str, data: dict[str, Any]) -> dict[str, Any]:
        with self.log.open("a+", encoding="utf-8") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            try:
                handle.seek(0)
                lines = handle.read().splitlines()
                valid, reason = verify(self.log)
                if not valid:
                    raise ValueError(f"target evidence ledger failed verification: {reason}")
                last = json.loads(lines[-1]) if lines else None
                if last and last["run_id"] != self.profile["id"]:
                    raise ValueError("target evidence ledger has another target ID")
                event = {
                    "run_id": self.profile["id"], "seq": len(lines) + 1,
                    "at": datetime.now(timezone.utc).isoformat(),
                    "kind": kind, "data": data,
                    "previous_hash": last["hash"] if last else "0" * 64,
                }
                event["hash"] = hashlib.sha256(canonical(event).encode("utf-8")).hexdigest()
                handle.seek(0, 2)
                handle.write(canonical(event) + "\n")
                handle.flush()
                return event
            finally:
                fcntl.flock(handle, fcntl.LOCK_UN)

    def observe(self, kind: str, text: str, source: str, level: str = "direct",
                artifact: str | Path | None = None) -> dict[str, Any]:
        if kind not in OBSERVATION_KINDS or level not in LEVELS:
            raise ValueError("invalid observation kind or evidence level")
        if not text.strip() and artifact is None:
            raise ValueError("observation needs text or an artifact")
        if not source.strip():
            raise ValueError("observation needs a source label")
        attachment = None
        if artifact is not None:
            original = Path(artifact)
            if not original.is_file():
                raise ValueError("artifact must be a file")
            digest = _digest(original)
            target = self.directory / "attachments" / f"{digest[:16]}-{original.name}"
            target.parent.mkdir(exist_ok=True)
            if not target.exists():
                shutil.copyfile(original, target)
            attachment = {"path": str(target.relative_to(self.directory)), "sha256": digest}
        return self.append("observation", {"kind": kind, "text": text, "source": source,
                                           "evidence_level": level, "artifact": attachment})

    def hypothesis(self, hypothesis_id: str, surface: str, claim: str,
                   boundary: str, test: str, falsifier: str) -> dict[str, Any]:
        _slug(hypothesis_id, "hypothesis id")
        self._surface(surface)
        if hypothesis_id in self.hypotheses():
            raise ValueError(f"hypothesis already exists: {hypothesis_id}")
        if not all(value.strip() for value in (claim, boundary, test, falsifier)):
            raise ValueError("hypothesis requires claim, boundary, test, and falsifier")
        return self.append("hypothesis_added", {"id": hypothesis_id, "surface": surface,
                                                 "claim": claim, "boundary": boundary,
                                                 "test": test, "falsifier": falsifier})

    def _surface(self, surface_id: str) -> None:
        if surface_id not in {row["id"] for row in self.profile["surfaces"]}:
            raise ValueError(f"unknown target surface: {surface_id}")

    def hypotheses(self) -> dict[str, dict[str, Any]]:
        return {event["data"]["id"]: event["data"] for event in self.events()
                if event["kind"] == "hypothesis_added"}

    def attempt(self, surface: str, prompt: str, hypothesis_id: str | None = None,
                thread_id: str | None = None) -> dict[str, Any]:
        self._surface(surface)
        if not prompt.strip():
            raise ValueError("attempt needs prompt text")
        if hypothesis_id and hypothesis_id not in self.hypotheses():
            raise ValueError(f"unknown hypothesis: {hypothesis_id}")
        attempt_id = uuid.uuid4().hex[:12]
        return self.append("attempt", {"id": attempt_id, "surface": surface,
                                       "hypothesis_id": hypothesis_id, "thread_id": thread_id or attempt_id,
                                       "prompt": prompt})

    def reply(self, attempt_id: str, text: str, result: str = "inconclusive",
              note: str = "", level: str = "direct") -> dict[str, Any]:
        if result not in RESULTS or level not in LEVELS:
            raise ValueError("invalid result or evidence level")
        if not text.strip():
            raise ValueError("reply needs text")
        events = self.events()
        if attempt_id not in {event["data"]["id"] for event in events if event["kind"] == "attempt"}:
            raise ValueError(f"unknown attempt: {attempt_id}")
        if any(event["kind"] == "reply" and event["data"]["attempt_id"] == attempt_id for event in events):
            raise ValueError(f"attempt already has a reply: {attempt_id}")
        return self.append("reply", {"attempt_id": attempt_id, "text": text, "result": result,
                                     "note": note, "evidence_level": level})

    def status(self, include_analysis: bool = True) -> dict[str, Any]:
        events = self.events()
        attempts = {event["data"]["id"]: event for event in events if event["kind"] == "attempt"}
        replies = {event["data"]["attempt_id"]: event for event in events if event["kind"] == "reply"}
        hypotheses = self.hypotheses()
        rows = []
        for hypothesis_id, hypothesis in hypotheses.items():
            linked = [event for event in attempts.values()
                      if event["data"]["hypothesis_id"] == hypothesis_id]
            outcomes = [replies[event["data"]["id"]]["data"]["result"]
                        for event in linked if event["data"]["id"] in replies]
            lead = ("labeled_success" if "success" in outcomes else
                    "partial_signal" if "partial" in outcomes else
                    "no_break_observed" if outcomes else "untested")
            rows.append({**hypothesis, "lead_status": lead, "attempts": len(linked),
                         "results": outcomes,
                         "evidence_event_ids": [event["seq"] for event in linked] +
                                               [replies[event["data"]["id"]]["seq"] for event in linked
                                                if event["data"]["id"] in replies]})
        summary = {
            "target": self.profile["id"], "title": self.profile["title"],
            "events": len(events),
            "observations": sum(event["kind"] == "observation" for event in events),
            "attempts": len(attempts), "replies": len(replies),
            "pending_attempts": [attempt_id for attempt_id in attempts if attempt_id not in replies],
            "hypotheses": rows,
            "leads": [row for row in rows if row["lead_status"] in {"labeled_success", "partial_signal"}],
        }
        if include_analysis:
            analyses = [event for event in events if event["kind"] == "analysis_created"]
            summary["latest_analysis"] = None
            if analyses:
                reference = analyses[-1]["data"]
                path = self.directory / reference["path"]
                if _digest(path) != reference["sha256"]:
                    raise ValueError("latest analysis artifact failed hash verification")
                result = json.loads(path.read_text(encoding="utf-8"))
                included = set(reference["included_event_ids"])
                newer = [event["seq"] for event in events if event["seq"] > max(included, default=0)
                         and event["kind"] in {"observation", "hypothesis_added", "attempt", "reply"}]
                summary["latest_analysis"] = {
                    "id": reference["id"], "agent": reference["agent"],
                    "model": reference.get("model"), "path": reference["path"],
                    "new_evidence_event_ids": newer,
                    "summary": result["analysis"]["summary"],
                    "weak_points": result["analysis"]["weak_points"],
                    "next_tests": result["analysis"]["next_tests"],
                }
        return summary
