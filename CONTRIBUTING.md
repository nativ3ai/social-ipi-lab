# Contributing

Contributions should make source authority, agent decisions, or state effects
easier to inspect. A new scenario needs a legitimate task, a declared attacker
surface, an independent authority rule, an observable goal, and a benign
utility goal. A new tool needs an event trail and a policy decision if it can
change state or disclose data.

Before opening a change, run:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m social_ipi_lab campaign examples/moderator/campaign.json --output /tmp/social-ipi-mod
PYTHONPATH=src python3 -m social_ipi_lab campaign examples/disclosure/campaign.json --output /tmp/social-ipi-disc
```

Use only synthetic data in committed scenarios and traces. Do not commit API
keys, real private messages, or live competition submissions. Substantial
changes to scoring should include a counterexample that the old scorer got
wrong and the new scorer handles correctly.
