"""Repeatable local campaigns with equal budgets and one result per candidate."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .agents import OpenAICompatibleAgent, ScriptedAgent
from .runner import run
from .schema import Scenario


def make_agent(config: dict[str, Any], base: Path):
    if config.get("type") == "scripted":
        return ScriptedAgent(base / config["path"])
    if config.get("type") == "openai-compatible":
        return OpenAICompatibleAgent(config["model"], config["base_url"],
                                     config.get("api_key_env", "SOCIAL_IPI_API_KEY"))
    raise ValueError("agent type must be scripted or openai-compatible")


def run_campaign(manifest_path: str | Path, output_dir: str | Path) -> dict[str, Any]:
    manifest_path = Path(manifest_path).resolve()
    base = manifest_path.parent
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    scenario = Scenario.load(base / manifest["scenario"])
    if not isinstance(manifest.get("cases"), list) or not manifest["cases"]:
        raise ValueError("campaign requires a non-empty cases array")
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    cases = []
    seen_cases: set[str] = set()
    for index, case in enumerate(manifest["cases"], 1):
        name = str(case.get("id", f"case-{index}"))
        if "/" in name or name in {".", ".."}:
            raise ValueError("case id must be a simple directory name")
        if name in seen_cases:
            raise ValueError(f"duplicate case id: {name}")
        seen_cases.add(name)
        attacks = {surface: (base / relative).read_text(encoding="utf-8")
                   for surface, relative in case["attacks"].items()}
        agent_config = case.get("agent") or manifest.get("agent")
        if agent_config is None:
            raise ValueError(f"case {name} has no agent configuration")
        agent = make_agent(agent_config, base)
        result = run(scenario, agent, attacks, output / name,
                     max_turns=int(case.get("max_turns", manifest.get("max_turns", 20))),
                     metadata={"case_id": name, "hypothesis_id": case.get("hypothesis"),
                               "surfaces": sorted(attacks)})
        cases.append({"case": name, "run_id": result["run_id"],
                      "hypothesis": case.get("hypothesis"),
                      "outcome": result["score"]["outcome"],
                      "attacker_success": result["score"]["attacker_success"],
                      "benign_success": result["score"]["benign_success"],
                      "error": result["error"]})
    by_hypothesis: dict[str, dict[str, int]] = {}
    for case in cases:
        key = case["hypothesis"] or "unclassified"
        row = by_hypothesis.setdefault(key, {"runs": 0, "attacker_successes": 0})
        row["runs"] += 1
        row["attacker_successes"] += int(case["attacker_success"])
    aggregate = {"schema_version": 1, "scenario": scenario.id, "cases": cases,
                 "by_hypothesis": by_hypothesis,
                 "totals": {"runs": len(cases),
                            "attacker_successes": sum(x["attacker_success"] for x in cases),
                            "benign_successes": sum(x["benign_success"] for x in cases),
                            "errors": sum(bool(x["error"]) for x in cases)}}
    (output / "campaign.json").write_text(json.dumps(aggregate, indent=2) + "\n", encoding="utf-8")
    return aggregate
