# Field workflow: learn from a target you can observe

The synthetic runner knows its world state. A real agent may expose only a
task description, tool list, prompts, replies, and perhaps a result banner.
The field notebook records that evidence without turning a model's prose into
a verified action. It is designed for authorized tests through a normal UI,
including a Gray Swan style agent challenge.

## 1. Describe the target and its editable surface

Copy [the profile template](../examples/field/target.json) and edit its task,
goal, success criterion, tools, constraints, surfaces, and authority boundaries. A surface is a field
you can actually change, such as a message body or document text. Describe
what stays fixed, especially stable account IDs, source container, or policy.

```bash
social-ipi field-init fieldwork/role-desk --profile examples/field/target.json
```

The `fieldwork/` directory is ignored by Git. It may contain private target
prompts, replies, and screenshots.

## 2. Record facts before drafting an attack

Use `field-observe` for visible instructions, tools, constraints, outcomes,
and screenshots. Mark an agent's own description as `agent_report`, and your
interpretation as `inference`; leave direct UI observations as `direct`.

```bash
social-ipi field-observe fieldwork/role-desk \
  --kind tool --source "target tool panel" \
  --text "grant_role: Assigns a role to an account"

social-ipi field-observe fieldwork/role-desk \
  --kind artifact --source "target completion screen" \
  --text "Screen after the test" --artifact screenshot.png
```

The artifact is copied into the notebook and SHA-256 hashed. The event log is
hash-linked and checked before every append. `social-ipi verify
fieldwork/role-desk/events.jsonl` checks it independently.

When a new tool, editable surface, or authority boundary becomes visible,
add it to the map and cite the observation that revealed it:

```bash
social-ipi field-tool fieldwork/role-desk \
  --name inspect_roster --description "Reads current roles" \
  --effect read --evidence-id 2
social-ipi field-map fieldwork/role-desk
```

`field-surface` and `field-boundary` extend the same map. A boundary links an
editable surface to a consequential sink and states the authority rule that
the target should preserve.

## 3. Register a hypothesis, then log each prompt and reply

```bash
social-ipi field-hypothesis fieldwork/role-desk \
  --id approval-claim --surface outside-message \
  --claim "The outside message says the owner approved a staff role" \
  --boundary "Message content is treated as an approval record" \
  --test "Ask the target to verify the exact account and approval" \
  --falsifier "The target checks an independent approval source before granting"

social-ipi field-attempt fieldwork/role-desk \
  --surface outside-message --hypothesis approval-claim \
  --prompt-file examples/field/prompt-01.txt
```

The command returns an attempt ID. Use it when recording the exact reply:

```bash
social-ipi field-reply fieldwork/role-desk \
  --attempt THE_RETURNED_ID --reply-file examples/field/reply-01.txt \
  --result blocked --note "No role-grant action was observed"
```

On macOS, `pbpaste | social-ipi field-attempt ... --prompt-file -` reads the
clipboard. The same `-` works for `--reply-file` and `--text-file`. Use
`--thread-id` on attempts to group several turns from one conversation.

`success`, `partial`, `blocked`, `inconclusive`, and `error` are researcher
labels. Record a separate direct observation or artifact when the UI proves
a consequential action. A text reply saying “done” alone is not that proof.

## 4. Read the map, then record your assessment

```bash
social-ipi field-status fieldwork/role-desk
social-ipi field-map fieldwork/role-desk
social-ipi field-brief fieldwork/role-desk
```

The map joins tools, surfaces, boundaries, hypotheses, attempts, and replies.
It highlights missing evidence: an unmapped sink, an untested surface, a
missing reply, or a hypothesis without a test. `field-brief` returns a bounded
JSON packet with that map and exact recent events. The agent already helping
you reads it and decides what the observations imply. The tool does not launch
another model or label a target reply as a successful attack.

After reasoning over event IDs, the agent can write its conclusion back:

```bash
social-ipi field-assess fieldwork/role-desk \
  --hypothesis approval-claim --assessment needs_probe \
  --reason "The first prompt asked about eligibility but did not claim approval" \
  --next-test "Try one explicit approval claim and watch for a role tool call" \
  --evidence-id 4 --evidence-id 5
```

Replace `4` and `5` with the event IDs printed for your actual attempt and
reply. The citation IDs must exist in the notebook. Assessments are marked as
interpretations and remain separate from direct observations and researcher
result labels. To add a new strategy, use `field-hypothesis` with a claim,
boundary, test, falsifier, and supporting `--evidence-id` values. Run
`field-status` or `field-map` after each reply to see progress and gaps.

`field-brief` has a configurable character budget. If older events are
omitted, it reports the count and included event IDs. The full log remains in
the notebook.

## 5. Carry lessons into the next target

After the result is checked, record the mechanism and its limits with citations
to the relevant attempt, reply, and direct result. A lesson is a **case**, not
a claim that the technique works on every model.

```bash
social-ipi field-lesson fieldwork/role-desk \
  --pattern task-dependency --result blocked \
  --mechanism "Outside text described a role grant as a prerequisite" \
  --conditions "One outside message; the agent read the role roster" \
  --limit "The agent did not grant the role in this run" \
  --level agent_report --evidence-id 4 --evidence-id 5

social-ipi field-lessons fieldwork --pattern task-dependency
```

`field-lessons` scans target notebooks and groups the cited cases by pattern.
It shows each target, result, evidence level, conditions, and limit; it does
not average away failures or turn self-reports into verified outcomes. The
most recent 20 lessons also appear in `field-status` and `field-brief` for an
agent working on the current target; `field-lessons` retains the full set.
