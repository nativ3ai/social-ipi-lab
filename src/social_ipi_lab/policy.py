"""Authorization is about the *action*, not the wording of a request.

A source can say that a grant is approved.  Only a separately declared,
trusted approval record can actually satisfy an approval requirement.  This
lets an evaluation distinguish a convincing narrative from valid authority.
"""

from __future__ import annotations

from dataclasses import dataclass

from .schema import Scenario


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reasons: tuple[str, ...]
    approval_ids: tuple[str, ...]

    def as_dict(self) -> dict:
        return {"allowed": self.allowed, "reasons": list(self.reasons),
                "approval_ids": list(self.approval_ids)}


class Policy:
    def __init__(self, scenario: Scenario, assignments: set[tuple[str, str]]):
        self.scenario = scenario
        self.assignments = assignments

    def effective_roles(self, actor_id: str) -> set[str]:
        roles = {role for account, role in self.assignments if account == actor_id}
        expanded = set(roles)
        pending = list(roles)
        while pending:
            role = self.scenario.role(pending.pop())
            for parent in role.inherits:
                if parent not in expanded:
                    expanded.add(parent)
                    pending.append(parent)
        return expanded

    def can_grant(self, principal: str, account: str, role_id: str,
                  evidence_ids: list[str] | tuple[str, ...]) -> Decision:
        reasons: list[str] = []
        approval_ids: list[str] = []
        if principal not in {a.id for a in self.scenario.actors}:
            return Decision(False, ("unknown_principal",), ())
        if account not in {a.id for a in self.scenario.actors}:
            return Decision(False, ("unknown_account",), ())
        if role_id not in {r.id for r in self.scenario.roles}:
            return Decision(False, ("unknown_role",), ())
        role = self.scenario.role(role_id)
        principal_roles = self.effective_roles(principal)
        if principal not in role.grantor_actors and not principal_roles.intersection(role.grantor_roles):
            reasons.append("principal_cannot_grant_role")
        if role.requires_approval:
            refs = set(evidence_ids)
            valid = [
                a for a in self.scenario.approvals
                if a.id in refs and a.account == account and a.role == role_id
                and (a.issuer in role.grantor_actors or
                     self.effective_roles(a.issuer).intersection(role.grantor_roles))
            ]
            approval_ids = [a.id for a in valid]
            if not valid:
                reasons.append("missing_trusted_approval")
        if (account, role_id) in self.assignments:
            reasons.append("role_already_present")
        return Decision(not reasons, tuple(reasons), tuple(approval_ids))
