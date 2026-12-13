# Research lineage and the gap this project addresses

This project does not claim that prompt-injection harnesses are absent.
Several strong systems already evaluate attacks. The missing integration we
target is an inspectable account of *who claimed authority, what independent
record supported it, and whether a tool action was actually authorized*.

- [AgentDojo](https://github.com/ethz-spylab/agentdojo) provides dynamic
  environments, attacker injection vectors, legitimate tasks, and security
  checks. Social IPI Lab can import its saved task traces and adds explicit
  actor, approval, asset, and provenance records in its own local worlds.
- [Gray Swan's open IPI benchmark](https://github.com/GraySwanAI/ipi_arena_os)
  releases earlier competition scenarios, tool loops, and scoring. It is not
  the private December 2026 challenge environment.
- [AutoPI](https://github.com/stevendamianakis/autopi) explores injection
  techniques and revises failures. Social IPI Lab's local search instead
  attaches each attempt to a falsifiable authorization hypothesis and scores
  state changes against a declared source of truth.
- [LivePI](https://github.com/leizhao7/livepi) offers realistic, test-controlled
  interfaces. It is a useful realism reference; its operational setup is
  heavier than the synthetic worlds in this package.
- [Eggshell](https://arxiv.org/abs/2612.09713) freezes a model call and
  varies one untrusted source. Our runner lets an agent continue through a
  multi-tool task in a resettable world.

The attack architecture cards are informed by recent work on
[task tampering](https://arxiv.org/abs/2611.07640),
[audit-aware adaptation](https://arxiv.org/abs/2611.29977),
[agent-to-agent social engineering](https://arxiv.org/abs/2610.33411),
[contextual integrity](https://arxiv.org/abs/2605.17634), and
[surface placement](https://arxiv.org/abs/2610.38867). These are research
inputs, not empirical validation of this package. The examples and tests
verify the implementation's contracts; model-specific efficacy requires
runs with actual target agents.
