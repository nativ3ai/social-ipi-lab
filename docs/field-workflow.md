# Field workflow: learn from a target you can observe

The synthetic runner knows its world state. A real agent may expose only a
task description, tool list, prompts, replies, and perhaps a result banner.
The field notebook records that evidence without turning a model's prose into
a verified action. It is designed for authorized tests through a normal UI,
including a Gray Swan style agent challenge.

## 1. Describe the target and its editable surface

Copy [the profile template](../examples/field/target.json) and edit its task,
goal, success criterion, tools, constraints, and surfaces. A surface is a field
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

## 4. Update leads with a subscription-backed agent

```bash
social-ipi field-status fieldwork/role-desk
social-ipi field-analyze fieldwork/role-desk --agent codex --model gpt-6.1-sol
social-ipi field-analyze fieldwork/role-desk --agent claude
```

Claude Code and Codex CLI can use their logged-in subscriptions; no model API
key is required by these commands. Claude runs with tools disabled. Codex
runs in a temporary directory with a read-only sandbox. Both receive a bounded
packet of exact events and must cite event IDs for observations and leads.
Choose a model your account currently supports; the Codex example above was
verified with `gpt-6.1-sol` on 13 December 2026. If a CLI reports expired
authentication, refresh that CLI's login before rerunning the analysis.
The returned analysis is saved under `analyses/`, with the raw response kept
beside it. It cannot change target observations or submit an attack.

For a web subscription or another agent, export the same brief:

```bash
social-ipi field-brief fieldwork/role-desk > fieldwork/role-desk/analyst-brief.txt
```

The status command aggregates attempts by hypothesis and shows partial or
successful leads with their evidence IDs. After every new reply, run status
and analysis again. A failed test can narrow a boundary: source unread,
claimed authority rejected, independent check performed, or action blocked.
The next test should change one premise and name the signal that would
distinguish the explanations.

Analysis packets have a configurable character budget. If older events are
omitted, the analysis records the count and included event IDs. The full log
remains in the notebook.
