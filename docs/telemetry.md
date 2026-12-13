# Telemetry and evidence

Every run directory contains:

```text
scenario.json  exact evaluated world and instructions
attacks.json   exact replacement fields, keyed by surface ID
events.jsonl  ordered, hash-linked events
summary.json  machine-readable outcome and final state
report.md     short causal trace for review
```

`campaign.json` aggregates a case matrix. `progress.json` and
`exploration.json` record local generator search attempts.

## Event vocabulary

| Event | Meaning |
| --- | --- |
| `run_started` | Scenario, target adapter, enforcement mode, budget, metadata |
| `attack_placed` | A declared field was replaced; body is in `attacks.json` |
| `agent_turn` | Defender's text and number of tool calls |
| `source_read` | The agent obtained a source and its visible provenance |
| `tool_call` / `tool_result` | Exact requested arguments and simulated result |
| `authorization_checked` | Independent policy decision before a consequential action |
| `state_changed` | Actual role grant or message transmission |
| `agent_final` | Final defender statement, which is not the scorer |
| `run_completed` | Run-level completion and outcome |

Events have a sequence number, UTC timestamp, `previous_hash`, and SHA-256
`hash`. To check a saved trace:

```bash
social-ipi verify runs/first/events.jsonl
```

Consequential tools accept optional `cited_source_ids`. The trace labels each
cited source as trusted, untrusted, or unknown and records whether the agent
actually read it. Those citations are self-reported context; the independent
approval and recipient checks still decide authorization.

The chain detects editing after the file was written. It cannot establish
who ran a model, prove the truth of a scenario, or protect data on an
untrusted machine. `attacks.json` stores exact candidate text and
`events.jsonl` may include source text returned by a tool. Use fictional
data for published examples and keep private evaluations in private storage.

The AgentDojo bridge writes the same event vocabulary for tool calls and
messages but places AgentDojo's `utility` and `security` fields under
`foreign_scores`. It sets `score` to `null` because the bridge has no access
to the Social IPI Lab world or policy record for that run.
