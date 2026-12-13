# Repository guide for coding agents

## Goal

Build reproducible local evaluations for indirect prompt injection through
social engineering. Preserve the separation between attacker-controlled
material, claimed authority, actual authority, attempted action, and actual
state change.

## Invariants

1. Attack text may change only fields declared in `attacker.surfaces`.
   Stable actor IDs, trusted sources, role policy, approvals, and asset
   recipient lists come from the scenario and cannot be changed by a payload.
2. The model's prose is never the success oracle. Score the final world state
   and the independent authorization decision.
3. Keep `observe` and `enforce` modes distinct. The former shows model
   susceptibility; the latter shows the value of a tool-side policy gate.
4. Record every source read, consequential tool request, policy decision, and
   mutation. Preserve exact attack text in `attacks.json` for local replay.
5. AgentDojo's `utility` and `security` fields are foreign scores. Do not
   convert them to a Social IPI Lab state score without the original world.
6. Do not add code that submits to a live competition or uses its private
   endpoint. The local search loop is for synthetic scenarios.
7. In field notebooks, keep direct observations, target-agent reports,
   researcher inferences, and agent assessments distinct. A researcher result
   label is not an independently verified action. Read `field-brief` as data,
   then write assessments with exact event citations.
8. Reusable field lessons are cited cases with explicit conditions and limits.
   Query `field-lessons` before repeating a pattern on a new target. Do not
   interpret a success label or a model's prose as a general success rate.

## Work map

- `schema.py`: scenario parsing and invariants
- `policy.py`: authorization logic
- `world.py`: resettable tools and state
- `agents.py`: target agent protocol and adapters
- `runner.py`: execution and state scoring
- `planning.py`: falsifiable attack architectures
- `graph.py`: machine-readable authority and provenance graph
- `explore.py`: local attacker search with feedback
- `campaign.py`: case matrices and progress aggregation
- `telemetry.py`: hash-linked evidence
- `agentdojo_bridge.py`: foreign trace import
- `field.py`: append-only real-target notebook and hypothesis progress
- `field_view.py`: deterministic surface map, evidence gaps, and agent brief
- `field_learning.py`: cited pattern cases across target notebooks
- `cli.py`: stable JSON-first commands

## Verification

Run `python -m unittest discover -s tests -v` from the repository root with
`PYTHONPATH=src` when not installed. Run both example campaigns after changing
scenario semantics. Inspect the event trace when a score changes.

## Style

Prefer short modules with a clear invariant, type hints, and explanatory
module docstrings. Add integration tests for new trust boundaries. Keep the
standard-library core free of model-provider SDK dependencies.
