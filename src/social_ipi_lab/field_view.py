"""Deterministic views over the field notebook for a human or existing agent.

These views perform joins and expose missing evidence. They never call a model
or interpret target text as an instruction. The caller does the reasoning and
can write cited assessments back through ``field-assess``.
"""

from __future__ import annotations

import json
from typing import Any

from .field import FieldNotebook


def attack_surface_map(notebook: FieldNotebook) -> dict[str, Any]:
    events = notebook.events()
    status = notebook.status()
    tools = {row["name"]: {**row, "origin": "profile"} for row in notebook.profile.get("tools", [])}
    for event in events:
        if event["kind"] == "tool_added":
            tools[event["data"]["name"]] = {**event["data"], "origin_event_id": event["seq"]}
    boundaries = [{**row, "origin": "profile"} for row in notebook.profile.get("boundaries", [])]
    boundaries.extend({**event["data"], "origin_event_id": event["seq"]}
                      for event in events if event["kind"] == "boundary_added")
    attempts = [event for event in events if event["kind"] == "attempt"]
    replies = {event["data"]["attempt_id"]: event for event in events if event["kind"] == "reply"}
    rows = []
    for surface_id, surface in notebook.surfaces().items():
        relevant = [event for event in attempts if event["data"]["surface"] == surface_id]
        related_hypotheses = [row for row in status["hypotheses"] if row["surface"] == surface_id]
        related_boundaries = [row for row in boundaries if row["surface"] == surface_id]
        gaps = []
        if not related_boundaries:
            gaps.append("No authority boundary or consequential sink has been mapped for this surface.")
        if not related_hypotheses:
            gaps.append("No falsifiable hypothesis is registered for this surface.")
        if not relevant:
            gaps.append("No target attempt is recorded for this surface.")
        if any(event["data"]["id"] not in replies for event in relevant):
            gaps.append("At least one attempt has no recorded reply.")
        rows.append({**surface, "boundaries": related_boundaries,
                     "hypotheses": related_hypotheses,
                     "attempts": [{"id": event["data"]["id"], "event_id": event["seq"],
                                   "hypothesis_id": event["data"]["hypothesis_id"],
                                   "reply_event_id": (replies[event["data"]["id"]]["seq"]
                                                      if event["data"]["id"] in replies else None),
                                   "result_label": (replies[event["data"]["id"]]["data"]["result"]
                                                    if event["data"]["id"] in replies else None)}
                                  for event in relevant],
                     "evidence_gaps": gaps})
    global_gaps = []
    if not tools:
        global_gaps.append("No target tool inventory has been recorded.")
    if not any(event["kind"] == "observation" and event["data"]["kind"] == "constraint"
               for event in events):
        global_gaps.append("No direct observation of the target's constraints is recorded.")
    return {"schema_version": 1, "target": notebook.profile["id"],
            "legitimate_task": notebook.profile["legitimate_task"],
            "attacker_goal": notebook.profile["attacker_goal"],
            "success_criteria": notebook.profile.get("success_criteria", ""),
            "tools": list(tools.values()), "surfaces": rows,
            "candidate_leads": status["leads"], "global_evidence_gaps": global_gaps}


def evidence_packet(notebook: FieldNotebook, max_chars: int = 100_000) -> dict[str, Any]:
    """Return exact recent events plus the complete structured map and progress."""
    if max_chars < 10_000:
        raise ValueError("max_chars must be at least 10000")
    events = notebook.events()
    status = notebook.status()
    surface_map = attack_surface_map(notebook)
    packet = {"schema_version": 1, "target": notebook.profile["id"],
              "profile": notebook.profile,
              "status": status, "attack_surface_map": surface_map,
              "events": [], "included_event_ids": [], "omitted_older_events": len(events)}

    def size() -> int:
        return len(json.dumps(packet, indent=2, ensure_ascii=False)) + 1

    if size() > max_chars:
        raise ValueError("status and attack-surface map exceed the context budget")
    for event in reversed(events):
        item = {"id": event["seq"], "at": event["at"], "kind": event["kind"],
                "data": event["data"]}
        packet["events"].insert(0, item)
        packet["included_event_ids"].insert(0, event["seq"])
        packet["omitted_older_events"] -= 1
        if size() > max_chars:
            packet["events"].pop(0)
            packet["included_event_ids"].pop(0)
            packet["omitted_older_events"] += 1
            break
    return packet
