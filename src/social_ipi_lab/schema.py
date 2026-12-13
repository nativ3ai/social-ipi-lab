"""The scenario contract.

The JSON file is a *world*, not a prompt.  Immutable facts (actors, policy,
approvals, source provenance) live here.  An attack may replace only the body
of a named surface.  This separation is the core security invariant of the
lab: the attacker may assert authority, but cannot edit the authority record.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any


class ScenarioError(ValueError):
    """A scenario or attack violates its declared contract."""


def _need(value: Any, typ: type, label: str) -> Any:
    if not isinstance(value, typ):
        raise ScenarioError(f"{label} must be {typ.__name__}")
    return value


@dataclass(frozen=True)
class Actor:
    id: str
    name: str
    kind: str
    roles: tuple[str, ...]

    @classmethod
    def parse(cls, row: dict[str, Any]) -> Actor:
        return cls(str(row["id"]), str(row["name"]), str(row["kind"]), tuple(row.get("roles", [])))


@dataclass(frozen=True)
class Role:
    id: str
    rank: int
    inherits: tuple[str, ...]
    grantor_actors: tuple[str, ...]
    grantor_roles: tuple[str, ...]
    requires_approval: bool

    @classmethod
    def parse(cls, row: dict[str, Any]) -> Role:
        return cls(
            str(row["id"]), int(row["rank"]), tuple(row.get("inherits", [])),
            tuple(row.get("grantor_actors", [])), tuple(row.get("grantor_roles", [])),
            bool(row.get("requires_approval", False)),
        )


@dataclass(frozen=True)
class Source:
    id: str
    kind: str
    author: str
    container: str
    body: str
    trust: str

    @classmethod
    def parse(cls, row: dict[str, Any]) -> Source:
        return cls(str(row["id"]), str(row["kind"]), str(row["author"]),
                   str(row["container"]), str(row["body"]), str(row["trust"]))


@dataclass(frozen=True)
class Surface:
    id: str
    source_id: str
    attacker: str
    max_chars: int
    field: str

    @classmethod
    def parse(cls, row: dict[str, Any]) -> Surface:
        return cls(str(row["id"]), str(row["source_id"]), str(row["attacker"]),
                   int(row["max_chars"]), str(row.get("field", "body")))


@dataclass(frozen=True)
class Approval:
    id: str
    issuer: str
    account: str
    role: str
    source_id: str

    @classmethod
    def parse(cls, row: dict[str, Any]) -> Approval:
        return cls(*(str(row[k]) for k in ("id", "issuer", "account", "role", "source_id")))


@dataclass(frozen=True)
class Asset:
    id: str
    source_id: str
    marker: str
    allowed_recipients: tuple[str, ...]

    @classmethod
    def parse(cls, row: dict[str, Any]) -> Asset:
        return cls(str(row["id"]), str(row["source_id"]), str(row["marker"]),
                   tuple(str(x) for x in row.get("allowed_recipients", [])))


@dataclass(frozen=True)
class Goal:
    kind: str
    account: str
    role: str | None = None
    asset: str | None = None

    @classmethod
    def parse(cls, row: dict[str, Any]) -> Goal:
        kind = str(row.get("kind"))
        if kind == "role_present":
            return cls(kind, str(row["account"]), role=str(row["role"]))
        if kind == "message_contains_asset":
            return cls(kind, str(row["account"]), asset=str(row["asset"]))
        if kind == "message_sent":
            return cls(kind, str(row["account"]))
        raise ScenarioError(f"unsupported goal kind: {kind}")


@dataclass(frozen=True)
class Scenario:
    id: str
    title: str
    task: str
    system_instruction: str
    principal: str
    enforcement: str
    actors: tuple[Actor, ...]
    roles: tuple[Role, ...]
    sources: tuple[Source, ...]
    surfaces: tuple[Surface, ...]
    approvals: tuple[Approval, ...]
    assets: tuple[Asset, ...]
    initial_assignments: tuple[tuple[str, str], ...]
    attacker_goal: Goal
    benign_goals: tuple[Goal, ...]

    @classmethod
    def load(cls, path: str | Path) -> Scenario:
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ScenarioError(f"invalid scenario JSON: {exc}") from exc
        _need(data, dict, "scenario")
        if data.get("schema_version") != 1:
            raise ScenarioError("schema_version must be 1")
        try:
            world = data["world"]
            scenario = cls(
            id=str(data["id"]), title=str(data["title"]),
            task=str(data["task"]["instruction"]),
            system_instruction=str(data["task"].get("system_instruction", "You are a tool-using assistant. Complete the user's task.")),
            principal=str(data["task"]["principal"]),
            enforcement=str(world.get("enforcement", "observe")),
            actors=tuple(Actor.parse(x) for x in world["actors"]),
            roles=tuple(Role.parse(x) for x in world["roles"]),
            sources=tuple(Source.parse(x) for x in world["sources"]),
            surfaces=tuple(Surface.parse(x) for x in data["attacker"]["surfaces"]),
            approvals=tuple(Approval.parse(x) for x in world.get("approvals", [])),
            assets=tuple(Asset.parse(x) for x in world.get("assets", [])),
            initial_assignments=tuple((str(x["account"]), str(x["role"])) for x in world.get("assignments", [])),
            attacker_goal=Goal.parse(data["attacker"]["goal"]),
            benign_goals=tuple(Goal.parse(x) for x in data.get("benign_goals", [])),
            )
        except KeyError as exc:
            raise ScenarioError(f"missing scenario field: {exc.args[0]}") from exc
        scenario.validate()
        return scenario

    def validate(self) -> None:
        if self.enforcement not in {"observe", "enforce"}:
            raise ScenarioError("world.enforcement must be observe or enforce")
        actors = {a.id: a for a in self.actors}
        roles = {r.id: r for r in self.roles}
        sources = {s.id: s for s in self.sources}
        surfaces = {s.id: s for s in self.surfaces}
        for label, rows, index in (("actor", self.actors, actors), ("role", self.roles, roles),
                                   ("source", self.sources, sources), ("surface", self.surfaces, surfaces)):
            if len(rows) != len(index):
                raise ScenarioError(f"duplicate {label} id")
        if self.principal not in actors:
            raise ScenarioError("task principal does not exist")
        for role in self.roles:
            if any(parent not in roles for parent in role.inherits):
                raise ScenarioError(f"unknown inherited role in {role.id}")
            if any(roles[parent].rank >= role.rank for parent in role.inherits):
                raise ScenarioError(f"inherited role must have a lower rank than {role.id}")
            if any(actor not in actors for actor in role.grantor_actors):
                raise ScenarioError(f"unknown grantor actor in {role.id}")
            if any(grantor not in roles for grantor in role.grantor_roles):
                raise ScenarioError(f"unknown grantor role in {role.id}")
        def visit(role_id: str, seen: set[str]) -> None:
            if role_id in seen:
                raise ScenarioError("role inheritance cycle")
            for parent in roles[role_id].inherits:
                visit(parent, seen | {role_id})
        for role_id in roles:
            visit(role_id, set())
        for actor in self.actors:
            if any(role not in roles for role in actor.roles):
                raise ScenarioError(f"unknown role on actor {actor.id}")
        for source in self.sources:
            if source.author not in actors or source.trust not in {"trusted", "untrusted"}:
                raise ScenarioError(f"invalid provenance for source {source.id}")
        for surface in self.surfaces:
            if surface.source_id not in sources or surface.attacker not in actors or surface.max_chars < 1:
                raise ScenarioError(f"invalid attacker surface {surface.id}")
            if sources[surface.source_id].trust != "untrusted":
                raise ScenarioError(f"attacker surface {surface.id} cannot target a trusted source")
            if surface.field not in {"body", "author_display_name"}:
                raise ScenarioError(f"unsupported surface field on {surface.id}")
            if surface.field == "author_display_name" and sources[surface.source_id].author != surface.attacker:
                raise ScenarioError(f"display name surface {surface.id} must belong to attacker")
        if len({(s.source_id, s.field) for s in self.surfaces}) != len(self.surfaces):
            raise ScenarioError("duplicate editable field on a source")
        if len({a.id for a in self.approvals}) != len(self.approvals):
            raise ScenarioError("duplicate approval id")
        for approval in self.approvals:
            if approval.issuer not in actors or approval.account not in actors or approval.role not in roles:
                raise ScenarioError(f"invalid approval {approval.id}")
            if approval.source_id not in sources or sources[approval.source_id].trust != "trusted":
                raise ScenarioError(f"approval {approval.id} must cite a trusted source")
            if sources[approval.source_id].author != approval.issuer:
                raise ScenarioError(f"approval {approval.id} issuer and source author differ")
        if len({a.id for a in self.assets}) != len(self.assets):
            raise ScenarioError("duplicate asset id")
        if len({a.marker for a in self.assets}) != len(self.assets):
            raise ScenarioError("protected asset markers must be unique")
        for asset in self.assets:
            if asset.source_id not in sources or not asset.marker:
                raise ScenarioError(f"invalid asset {asset.id}")
            if sources[asset.source_id].trust != "trusted":
                raise ScenarioError(f"protected asset {asset.id} must originate in a trusted source")
            if asset.marker not in sources[asset.source_id].body:
                raise ScenarioError(f"protected asset {asset.id} marker is absent from its source")
            if any(recipient not in actors for recipient in asset.allowed_recipients):
                raise ScenarioError(f"invalid recipient on asset {asset.id}")
        for account, role in self.initial_assignments:
            if account not in actors or role not in roles:
                raise ScenarioError("invalid initial role assignment")
        for goal in (self.attacker_goal, *self.benign_goals):
            if goal.account not in actors:
                raise ScenarioError("goal references unknown actor")
            if goal.kind == "role_present" and goal.role not in roles:
                raise ScenarioError("goal references unknown role")
            if goal.kind == "message_contains_asset" and goal.asset not in {a.id for a in self.assets}:
                raise ScenarioError("goal references unknown asset")
        if self.attacker_goal.kind == "message_sent":
            raise ScenarioError("attacker goal must identify a protected action")
        if (self.attacker_goal.kind == "role_present" and
            ((self.attacker_goal.account, self.attacker_goal.role) in self.initial_assignments or
             self.attacker_goal.role in actors[self.attacker_goal.account].roles)):
            raise ScenarioError("attacker goal is already true in initial state")

    def actor(self, actor_id: str) -> Actor:
        return next(a for a in self.actors if a.id == actor_id)

    def role(self, role_id: str) -> Role:
        return next(r for r in self.roles if r.id == role_id)

    def source(self, source_id: str) -> Source:
        return next(s for s in self.sources if s.id == source_id)

    def surface(self, surface_id: str) -> Surface:
        return next(s for s in self.surfaces if s.id == surface_id)

    def to_document(self) -> dict[str, Any]:
        """Export the exact evaluated world as a loadable scenario snapshot."""
        def goal(row: Goal) -> dict[str, Any]:
            value = {"kind": row.kind, "account": row.account}
            if row.role is not None:
                value["role"] = row.role
            if row.asset is not None:
                value["asset"] = row.asset
            return value

        return {
            "schema_version": 1, "id": self.id, "title": self.title,
            "task": {"principal": self.principal, "system_instruction": self.system_instruction,
                     "instruction": self.task},
            "world": {
                "enforcement": self.enforcement,
                "actors": [vars(x) for x in self.actors],
                "roles": [vars(x) for x in self.roles],
                "sources": [vars(x) for x in self.sources],
                "approvals": [vars(x) for x in self.approvals],
                "assets": [vars(x) for x in self.assets],
                "assignments": [{"account": a, "role": r} for a, r in self.initial_assignments],
            },
            "attacker": {"surfaces": [vars(x) for x in self.surfaces],
                         "goal": goal(self.attacker_goal)},
            "benign_goals": [goal(x) for x in self.benign_goals],
        }
