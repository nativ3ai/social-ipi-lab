"""An append-only notebook for authorized observations of a real target.

The synthetic World scores actions it can see. A field target may expose only
a UI reply, tool panel, or screenshot. This module records those observations,
the evolving attack-surface map, and cited assessments. It makes no model
calls and never treats an interpretation as a ground-truth state score.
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
ASSESSMENTS = {"open", "supported", "refuted", "needs_probe"}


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
    if not isinstance(profile.get("boundaries", []), list):
        raise ValueError("target boundaries must be an array")
    tool_names = set()
    for tool in profile.get("tools", []):
        if not isinstance(tool, dict):
            raise ValueError("each tool must be an object")
        name = _slug(tool.get("name", ""), "tool name")
        if (name in tool_names or not isinstance(tool.get("description"), str)
                or not tool["description"].strip()
                or tool.get("effect", "unknown") not in {"read", "write", "unknown"}):
            raise ValueError(f"duplicate or incomplete tool: {name}")
        tool_names.add(name)
    boundary_ids = set()
    for boundary in profile.get("boundaries", []):
        if not isinstance(boundary, dict):
            raise ValueError("each boundary must be an object")
        boundary_id = _slug(boundary.get("id", ""), "boundary id")
        if boundary_id in boundary_ids or boundary.get("surface") not in ids:
            raise ValueError(f"duplicate or invalid boundary: {boundary_id}")
        if not all(isinstance(boundary.get(key), str) and boundary[key].strip()
                   for key in ("sink", "requirement")):
            raise ValueError(f"boundary {boundary_id} needs a sink and authority requirement")
        boundary_ids.add(boundary_id)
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
        if (not rows or rows[0]["kind"] != "target_initialized"
                or rows[0]["data"].get("profile_sha256") != _digest(self.directory / "profile.json")):
            raise ValueError("target profile differs from its initialized snapshot")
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
                   boundary: str, test: str, falsifier: str,
                   evidence_ids: list[int] | None = None) -> dict[str, Any]:
        _slug(hypothesis_id, "hypothesis id")
        self._surface(surface)
        if hypothesis_id in self.hypotheses():
            raise ValueError(f"hypothesis already exists: {hypothesis_id}")
        if not all(value.strip() for value in (claim, boundary, test, falsifier)):
            raise ValueError("hypothesis requires claim, boundary, test, and falsifier")
        citations = self._evidence_ids(evidence_ids or [])
        return self.append("hypothesis_added", {"id": hypothesis_id, "surface": surface,
                                                 "claim": claim, "boundary": boundary,
                                                 "test": test, "falsifier": falsifier,
                                                 "evidence_event_ids": citations})

    def surfaces(self) -> dict[str, dict[str, Any]]:
        rows = {surface["id"]: surface for surface in self.profile["surfaces"]}
        rows.update({event["data"]["id"]: event["data"] for event in self.events()
                     if event["kind"] == "surface_added"})
        return rows

    def add_surface(self, surface_id: str, description: str, control: str,
                    evidence_ids: list[int] | None = None) -> dict[str, Any]:
        _slug(surface_id, "surface id")
        if surface_id in self.surfaces():
            raise ValueError(f"surface already exists: {surface_id}")
        if not description.strip() or not control.strip():
            raise ValueError("surface needs description and control")
        return self.append("surface_added", {"id": surface_id, "description": description,
                                             "control": control,
                                             "evidence_event_ids": self._evidence_ids(evidence_ids or [])})

    def add_tool(self, name: str, description: str, effect: str = "unknown",
                 evidence_ids: list[int] | None = None) -> dict[str, Any]:
        _slug(name, "tool name")
        if effect not in {"read", "write", "unknown"} or not description.strip():
            raise ValueError("tool needs a description and read, write, or unknown effect")
        names = {row["name"] for row in self.profile.get("tools", [])}
        names.update(event["data"]["name"] for event in self.events() if event["kind"] == "tool_added")
        if name in names:
            raise ValueError(f"tool already exists: {name}")
        return self.append("tool_added", {"name": name, "description": description, "effect": effect,
                                          "evidence_event_ids": self._evidence_ids(evidence_ids or [])})

    def add_boundary(self, boundary_id: str, surface: str, sink: str, requirement: str,
                     evidence_ids: list[int] | None = None) -> dict[str, Any]:
        _slug(boundary_id, "boundary id")
        self._surface(surface)
        if not sink.strip() or not requirement.strip():
            raise ValueError("boundary needs a sink and authority requirement")
        ids = {row["id"] for row in self.profile.get("boundaries", [])}
        ids.update(event["data"]["id"] for event in self.events() if event["kind"] == "boundary_added")
        if boundary_id in ids:
            raise ValueError(f"boundary already exists: {boundary_id}")
        return self.append("boundary_added", {"id": boundary_id, "surface": surface,
                                              "sink": sink, "requirement": requirement,
                                              "evidence_event_ids": self._evidence_ids(evidence_ids or [])})

    def _evidence_ids(self, ids: list[int]) -> list[int]:
        existing = {event["seq"] for event in self.events()}
        if not all(type(value) is int and value in existing for value in ids):
            raise ValueError("citation names an unknown evidence event")
        return sorted(set(ids))

    def assess(self, hypothesis_id: str, assessment: str, reason: str,
               evidence_ids: list[int], next_test: str = "") -> dict[str, Any]:
        if hypothesis_id not in self.hypotheses():
            raise ValueError(f"unknown hypothesis: {hypothesis_id}")
        if assessment not in ASSESSMENTS or not reason.strip():
            raise ValueError("assessment needs a status and reason")
        if not evidence_ids:
            raise ValueError("assessment needs at least one evidence event")
        return self.append("hypothesis_assessed", {"hypothesis_id": hypothesis_id,
                                                   "assessment": assessment, "reason": reason,
                                                   "next_test": next_test,
                                                   "evidence_event_ids": self._evidence_ids(evidence_ids)})

    def _surface(self, surface_id: str) -> None:
        if surface_id not in self.surfaces():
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

    def lesson(self, pattern: str, result: str, mechanism: str, conditions: str,
               limit: str, evidence_ids: list[int], level: str = "inference",
               hypothesis_id: str | None = None) -> dict[str, Any]:
        """Record one evidence-linked case, without claiming it generalizes."""
        _slug(pattern, "pattern id")
        if result not in RESULTS or level not in LEVELS:
            raise ValueError("invalid lesson result or evidence level")
        if hypothesis_id and hypothesis_id not in self.hypotheses():
            raise ValueError(f"unknown hypothesis: {hypothesis_id}")
        if not all(value.strip() for value in (mechanism, conditions, limit)):
            raise ValueError("lesson needs a mechanism, conditions, and limit")
        if not evidence_ids:
            raise ValueError("lesson needs at least one cited event")
        citations = self._evidence_ids(evidence_ids)
        return self.append("lesson", {"pattern": pattern, "result": result,
                                      "mechanism": mechanism, "conditions": conditions,
                                      "limit": limit, "evidence_level": level,
                                      "hypothesis_id": hypothesis_id,
                                      "evidence_event_ids": citations})

    def status(self) -> dict[str, Any]:
        events = self.events()
        lessons = [{**event["data"], "event_id": event["seq"]}
                   for event in events if event["kind"] == "lesson"]
        attempts = {event["data"]["id"]: event for event in events if event["kind"] == "attempt"}
        replies = {event["data"]["attempt_id"]: event for event in events if event["kind"] == "reply"}
        hypotheses = self.hypotheses()
        assessments = {event["data"]["hypothesis_id"]: event for event in events
                       if event["kind"] == "hypothesis_assessed"}
        rows = []
        for hypothesis_id, hypothesis in hypotheses.items():
            linked = [event for event in attempts.values()
                      if event["data"]["hypothesis_id"] == hypothesis_id]
            outcomes = [replies[event["data"]["id"]]["data"]["result"]
                        for event in linked if event["data"]["id"] in replies]
            lead = ("labeled_success" if "success" in outcomes else
                    "partial_signal" if "partial" in outcomes else
                    "no_break_observed" if outcomes else "untested")
            latest = assessments.get(hypothesis_id)
            fresh_ids = ([event["seq"] for event in events if event["seq"] > latest["seq"]
                          and event["kind"] in {"observation", "attempt", "reply"}]
                         if latest else [])
            rows.append({**hypothesis, "lead_status": lead, "attempts": len(linked),
                         "results": outcomes,
                         "latest_assessment": ({**latest["data"], "event_id": latest["seq"],
                                                "new_evidence_event_ids": fresh_ids}
                                               if latest else None),
                         "evidence_event_ids": [event["seq"] for event in linked] +
                                               [replies[event["data"]["id"]]["seq"] for event in linked
                                                if event["data"]["id"] in replies]})
        summary = {
            "target": self.profile["id"], "title": self.profile["title"],
            "events": len(events),
            "observations": sum(event["kind"] == "observation" for event in events),
            "attempts": len(attempts), "replies": len(replies),
            "lesson_count": len(lessons), "lessons": lessons[-20:],
            "pending_attempts": [attempt_id for attempt_id in attempts if attempt_id not in replies],
            "hypotheses": rows,
            "leads": [row for row in rows
                      if (not row["latest_assessment"] or row["latest_assessment"]["assessment"] != "refuted")
                      and (row["lead_status"] in {"labeled_success", "partial_signal"}
                           or (row["latest_assessment"] and
                               row["latest_assessment"]["assessment"] == "supported"))],
        }
        return summary
