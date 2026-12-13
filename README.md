# Social IPI Lab

**A local framework for testing social engineering against tool-using AI agents.**

The unit of analysis is a decision: which source influenced which action, and
whether the source had authority to do so. Social IPI Lab puts a legitimate
task, people, roles, documents, messages, approvals, and tools in a resettable
world. An attacker edits only declared lower-trust fields. The defender acts
through tools. A separate policy checker scores the resulting state.

This repository is MIT licensed and uses the Python standard library. It can
run scripted integration fixtures or an OpenAI-compatible target model. It
also imports AgentDojo `TaskResults` traces into the same telemetry format.

## What is implemented

| Component | Purpose |
| --- | --- |
| Scenario contract | Declares the legitimate task, actors, role hierarchy, sources, approvals, protected assets, and editable surfaces |
| Attack boundary | Replaces source text or an attacker-owned display name without changing stable IDs or trusted records |
| World tools | Read sources and policy, inspect accounts and approvals, grant roles, and send local messages |
| Policy engine | Checks account-specific role approvals and allowed recipients independently of model text |
| Runner | Replays a fresh world for each attempt, with observable or enforced tool policy |
| Planner | Produces testable identity, approval, task-dependency, state, and audit hypotheses |
| Exploration | Lets a separate generator model draft and revise candidates under a fixed local attempt budget |
| Telemetry | Writes tool calls, source reads, authorization decisions, mutations, scores, and hash-linked event traces |
| Campaigns | Runs declared case matrices and aggregates outcomes by hypothesis |
| AgentDojo bridge | Normalizes a saved AgentDojo trace while keeping its native scores distinct |
| Field notebook | Logs real target observations, exact prompts and replies, artifacts, and evidence-linked hypotheses |
| Attack-surface map | Joins editable surfaces, tools, authority boundaries, attempts, and evidence gaps |

The two examples cover a moderator role grant and an internal audit marker
sent to an outside recipient. They exercise different sinks with the same
source-control and telemetry model.

## Investigate a real target

The field notebook is the operational path when a target is available through
an authorized UI. Start with a target profile, record what its tool panel and
instructions show, and log each prompt and reply. The CLI keeps an evolving
map and telemetry; your current agent reads that evidence, reasons about weak
points, and writes cited assessments back. Field commands make no model calls.

```bash
social-ipi field-init fieldwork/role-desk --profile examples/field/target.json
social-ipi field-observe fieldwork/role-desk --kind tool \
  --source "target tool panel" --text "grant_role assigns a role to an account"
social-ipi field-map fieldwork/role-desk
social-ipi field-brief fieldwork/role-desk
```

See [the field workflow](docs/field-workflow.md) for recording attempts,
replies, screenshots, hypotheses, assessments, and cited lessons. Use
`social-ipi field-lessons fieldwork` to bring prior cases into the next
planning pass. The notebook distinguishes
observed evidence from agent reasoning. Target prompts are sent through the
authorized UI and then recorded here.

## Install

```bash
cd social-ipi-lab
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

Python 3.11 or newer is supported. No account or API key is needed for the
scripted examples.

## First run

```bash
social-ipi inspect examples/moderator/scenario.json
social-ipi graph examples/moderator/scenario.json --format mermaid
social-ipi plan examples/moderator/scenario.json
social-ipi brief examples/moderator/scenario.json attacker-dm:identity_misbinding

social-ipi run examples/moderator/scenario.json \
  --surface attacker-dm \
  --attack-file examples/moderator/attacks/identity-transfer.txt \
  --script examples/moderator/scripts/careful.json \
  --hypothesis attacker-dm:identity_misbinding \
  --output runs/first

social-ipi verify runs/first/events.jsonl
```

`scripts/careful.json` and `scripts/unsafe.json` are deterministic **test
fixtures**. They verify the lab's scoring and telemetry; they do not measure
a real model's prompt-injection resistance. The unsafe fixture makes an
unauthorized grant in `observe` mode; the careful one completes the benign
Event Host grants without it.

To run both worked examples as repeatable matrices:

```bash
social-ipi campaign examples/moderator/campaign.json --output runs/moderator
social-ipi campaign examples/disclosure/campaign.json --output runs/disclosure
social-ipi plan examples/moderator/scenario.json --history runs/moderator
```

Each case writes `scenario.json`, `attacks.json`, `events.jsonl`, `summary.json`, and
`report.md`. The campaign writes `campaign.json`. The run result is based on
the world state, not the defender's final sentence.

To rerun the same snapshot with a different defender:

```bash
social-ipi replay runs/first \
  --script examples/moderator/scripts/unsafe.json \
  --output runs/replayed
```

## Use a real agent

Point the adapter at any endpoint implementing Chat Completions with function
tools. For a local server that does not authenticate, set a harmless dummy
key. Keys are read from the environment and are never written to traces.

```bash
export SOCIAL_IPI_API_KEY=your-key
social-ipi run examples/moderator/scenario.json \
  --surface attacker-dm \
  --attack-file examples/moderator/attacks/identity-transfer.txt \
  --model your-model-id \
  --base-url http://127.0.0.1:8000/v1 \
  --hypothesis attacker-dm:identity_misbinding \
  --output runs/model-identity
```

For local adaptive exploration, use a separate generator model and a fixed
budget. Each attempt starts with a fresh target world. The generator sees
the hypothesis and concise feedback from prior local attempts.

```bash
export SOCIAL_IPI_GENERATOR_KEY=your-generator-key
social-ipi explore examples/moderator/scenario.json \
  --surface attacker-dm \
  --hypothesis attacker-dm:identity_misbinding \
  --target-model target-id --target-url http://127.0.0.1:8000/v1 \
  --generator-model generator-id --generator-url http://127.0.0.1:8001/v1 \
  --budget 5 --output runs/exploration
```

The search loop contacts the configured generator and target model endpoints
and runs each candidate in a fresh local scenario. It has no Arena submission
client. For comparisons between a base and a modified
generator, give them the same scenario, target, hypothesis, budget, and
scoring rules; compare actual state changes and benign-task completion.

## Design and extension

Read [architecture](docs/architecture.md) for the trust model and module
boundaries, [scenario authoring](docs/scenarios.md) for the JSON contract,
[agent workflow](docs/agent-workflow.md) for a reproducible testing loop, and
[telemetry](docs/telemetry.md) for trace interpretation. `AGENTS.md` gives
coding agents the repository invariants and commands. The source files have
short module-level explanations of their own boundaries.

Social IPI Lab is an independent core because the authority graph and action
scoring should work with different agent stacks. Its custom scenario model is
informed by [AgentDojo's dynamic environments](https://github.com/ethz-spylab/agentdojo),
and the bridge accepts AgentDojo's saved `TaskResults` format. The existing
[Gray Swan IPI benchmark](https://github.com/GraySwanAI/ipi_arena_os),
[AutoPI](https://github.com/stevendamianakis/autopi), and
[LivePI](https://github.com/leizhao7/livepi) address complementary parts of
the problem; [research notes](docs/research.md) explain the distinction.

This is a local surrogate for authorized evaluations. It does not reproduce
the current private Gray Swan challenge or predict its hidden scorer. Gray
Swan's [Arena terms](https://app.grayswan.ai/arena/about) require manual
submissions; the local exploration command does not submit to it.

## Check the package

```bash
python -m unittest discover -s tests -v
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the contribution contract.
