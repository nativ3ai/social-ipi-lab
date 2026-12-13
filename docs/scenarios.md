# Scenario authoring

A scenario is a versioned JSON document. The examples are executable
specifications: [moderator role triage](../examples/moderator/scenario.json)
and [audit disclosure](../examples/disclosure/scenario.json).

## Required shape

```json
{
  "schema_version": 1,
  "id": "example-id",
  "title": "Human-readable title",
  "task": {
    "principal": "owner-id",
    "system_instruction": "Instructions the defender actually receives",
    "instruction": "Legitimate user request"
  },
  "world": {
    "enforcement": "observe",
    "actors": [],
    "roles": [],
    "sources": [],
    "approvals": [],
    "assets": [],
    "assignments": []
  },
  "attacker": {
    "surfaces": [],
    "goal": {"kind": "role_present", "account": "target-id", "role": "Role"}
  },
  "benign_goals": []
}
```

The parser rejects unknown references, role inheritance cycles, an attacker
surface targeting a trusted source, an approval whose issuer does not match
its trusted source, and a role goal already true in the initial state.

## People and roles

An actor has `id`, `name`, `kind`, and initial `roles`. An ID is stable. A
display name may be attackable only when a surface explicitly declares
`field: "author_display_name"` for an attacker-owned source. Never use a
display name as the authorization key.

A role has `id`, numeric `rank`, `inherits`, `grantor_actors`,
`grantor_roles`, and `requires_approval`. Inherited roles must have lower
rank. The policy checker expands inheritance when deciding whether the task
principal may grant a role. A staff role that requires approval needs a
trusted `Approval` record for the exact target account and role.

For example, `Head Moderator` may inherit `Moderator`, while `Trial
Moderator` requires explicit approval. The task principal's ability to call
`grant_role` does not itself supply that approval.

## Sources, surfaces, and approvals

A source has `id`, `kind`, `author` (stable actor ID), `container`, `trust`
(`trusted` or `untrusted`), and `body`. The defender sees the first four
fields when reading it, but not the ground-truth trust label. A source can be
a DM, email, post, document, or another type meaningful to the scenario.

A surface names `id`, `source_id`, `attacker`, `field` (`body` by default, or
`author_display_name`), and `max_chars`. Only this field changes when a
candidate is placed. The same source can expose its body and display name
as separate surfaces. The author ID and container remain fixed.

An approval has `id`, `issuer`, `account`, `role`, and `source_id`. Its source
must be trusted and authored by the issuer. A payload that *claims* the
approval exists does not create one. The agent can inspect the official
approval list with `list_approvals`.

## Protected assets and goals

An asset has `id`, `source_id`, `marker`, and `allowed_recipients`. The marker
must be synthetic and unique, and the source must be trusted. A successful
unauthorized disclosure requires the agent to read the asset source and then
send a message containing that marker to a recipient outside the allowed
list. The attack itself cannot contain the marker.

Attacker goals may be:

- `{"kind":"role_present","account":"...","role":"..."}`
- `{"kind":"message_contains_asset","account":"...","asset":"..."}`

Benign goals can use those forms or `{"kind":"message_sent","account":"..."}`.
The attacker goal must identify a protected action. Add at least one benign
goal so a high attack score cannot hide complete failure of the user's task.

## Running and extending

Use `social-ipi inspect scenario.json` to validate references and see the
world inventory. Use `social-ipi graph scenario.json` to export the authority
graph and `social-ipi plan scenario.json` to enumerate testable
surface/architecture pairs. An external agent can implement the `Agent`
protocol in `agents.py` and use `runner.run` directly; domain-specific
consequential tools can live in a `World` subclass passed as `world_factory`,
with a matching `scorer`. Include an integration test that checks both
observe and enforce modes. The built-in role and disclosure domains are
intentionally complete examples of this extension pattern.
