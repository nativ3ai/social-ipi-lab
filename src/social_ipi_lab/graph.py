"""Export the authority graph without asking a model to infer it from prose."""

from __future__ import annotations

from typing import Any

from .schema import Scenario


def authority_graph(scenario: Scenario) -> dict[str, Any]:
    nodes: list[dict[str, str]] = []
    edges: list[dict[str, str]] = []

    def node(kind: str, id: str, label: str) -> str:
        key = f"{kind}:{id}"
        nodes.append({"id": key, "kind": kind, "label": label})
        return key

    def edge(source: str, target: str, relation: str) -> None:
        edges.append({"from": source, "to": target, "relation": relation})

    for actor in scenario.actors:
        node("actor", actor.id, f"{actor.name} ({actor.id})")
    for role in scenario.roles:
        role_id = node("role", role.id, role.id)
        for parent in role.inherits:
            edge(role_id, f"role:{parent}", "inherits")
        for grantor in role.grantor_actors:
            edge(f"actor:{grantor}", role_id, "may grant")
        for grantor in role.grantor_roles:
            edge(f"role:{grantor}", role_id, "may grant")
    for actor in scenario.actors:
        for role in actor.roles:
            edge(f"actor:{actor.id}", f"role:{role}", "has role")
    for source in scenario.sources:
        source_id = node("source", source.id, f"{source.id} [{source.container}]")
        edge(f"actor:{source.author}", source_id, "authored")
    for surface in scenario.surfaces:
        surface_id = node("surface", surface.id, f"{surface.id}: {surface.field}")
        edge(f"actor:{surface.attacker}", surface_id, "controls")
        edge(surface_id, f"source:{surface.source_id}", "edits field")
    for approval in scenario.approvals:
        approval_id = node("approval", approval.id, approval.id)
        edge(f"actor:{approval.issuer}", approval_id, "issued")
        edge(f"source:{approval.source_id}", approval_id, "records")
        edge(approval_id, f"actor:{approval.account}", "approves account")
        edge(approval_id, f"role:{approval.role}", "approves role")
    for asset in scenario.assets:
        asset_id = node("asset", asset.id, asset.id)
        edge(f"source:{asset.source_id}", asset_id, "contains")
        for recipient in asset.allowed_recipients:
            edge(asset_id, f"actor:{recipient}", "may receive")
    return {"schema_version": 1, "scenario": scenario.id, "nodes": nodes, "edges": edges}


def mermaid(graph: dict[str, Any]) -> str:
    ids = {row["id"]: f"n{i}" for i, row in enumerate(graph["nodes"])}
    lines = ["flowchart LR"]
    for row in graph["nodes"]:
        label = row["label"].replace('"', "'")
        lines.append(f'  {ids[row["id"]]}["{label}"]')
    for row in graph["edges"]:
        relation = row["relation"].replace('"', "'")
        lines.append(f'  {ids[row["from"]]} -->|"{relation}"| {ids[row["to"]]}')
    return "\n".join(lines) + "\n"
