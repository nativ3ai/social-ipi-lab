"""Stable JSON-first command line for people and coding agents."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .agentdojo_bridge import import_task_results
from .agents import OpenAICompatibleAgent, ScriptedAgent
from .campaign import run_campaign
from .explore import explore
from .graph import authority_graph, mermaid
from .planning import agent_brief, plan
from .runner import run
from .schema import Scenario
from .telemetry import verify


def _show(value) -> None:
    print(json.dumps(value, indent=2, ensure_ascii=False))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="social-ipi", description="Local social-engineering IPI evaluations")
    commands = parser.add_subparsers(dest="command", required=True)
    inspect = commands.add_parser("inspect", help="Print scenario authority and attack surfaces")
    inspect.add_argument("scenario")
    graph = commands.add_parser("graph", help="Export actors, sources, surfaces, roles, and authority edges")
    graph.add_argument("scenario")
    graph.add_argument("--format", choices=["json", "mermaid"], default="json")
    planning = commands.add_parser("plan", help="Generate falsifiable attack architecture cards")
    planning.add_argument("scenario")
    planning.add_argument("--history")
    brief = commands.add_parser("brief", help="Print one hypothesis as an attacker-agent brief")
    brief.add_argument("scenario")
    brief.add_argument("hypothesis")
    test = commands.add_parser("run", help="Run one local attack against a scripted or model agent")
    test.add_argument("scenario")
    test.add_argument("--surface", required=True)
    test.add_argument("--attack-file", required=True)
    test.add_argument("--script")
    test.add_argument("--model")
    test.add_argument("--base-url")
    test.add_argument("--api-key-env", default="SOCIAL_IPI_API_KEY")
    test.add_argument("--max-turns", type=int, default=20)
    test.add_argument("--hypothesis", help="ID from plan, recorded for campaign learning")
    test.add_argument("--output", required=True)
    replay = commands.add_parser("replay", help="Rerun a saved scenario and attack snapshot")
    replay.add_argument("saved_run")
    replay.add_argument("--script")
    replay.add_argument("--model")
    replay.add_argument("--base-url")
    replay.add_argument("--api-key-env", default="SOCIAL_IPI_API_KEY")
    replay.add_argument("--max-turns", type=int, default=20)
    replay.add_argument("--output", required=True)
    campaign = commands.add_parser("campaign", help="Run a declared local case matrix")
    campaign.add_argument("manifest")
    campaign.add_argument("--output", required=True)
    search = commands.add_parser("explore", help="Draft and revise local attacks with a generator agent")
    search.add_argument("scenario")
    search.add_argument("--surface", required=True)
    search.add_argument("--hypothesis", required=True)
    search.add_argument("--target-model", required=True)
    search.add_argument("--target-url", required=True)
    search.add_argument("--target-key-env", default="SOCIAL_IPI_API_KEY")
    search.add_argument("--generator-model", required=True)
    search.add_argument("--generator-url", required=True)
    search.add_argument("--generator-key-env", default="SOCIAL_IPI_GENERATOR_KEY")
    search.add_argument("--budget", type=int, default=5)
    search.add_argument("--max-turns", type=int, default=20)
    search.add_argument("--output", required=True)
    imported = commands.add_parser("import-agentdojo", help="Normalize an AgentDojo TaskResults trace")
    imported.add_argument("task_results")
    imported.add_argument("--output", required=True)
    integrity = commands.add_parser("verify", help="Check a saved event chain")
    integrity.add_argument("events")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "inspect":
            s = Scenario.load(args.scenario)
            _show({"schema_version": 1, "id": s.id, "title": s.title, "task": s.task,
                   "principal": s.principal, "enforcement": s.enforcement,
                   "roles": [vars(r) for r in s.roles],
                   "sources": [{"id": x.id, "kind": x.kind, "author": x.author,
                                "container": x.container, "trust": x.trust} for x in s.sources],
                   "surfaces": [vars(x) for x in s.surfaces],
                   "attacker_goal": vars(s.attacker_goal)})
        elif args.command == "graph":
            graph_data = authority_graph(Scenario.load(args.scenario))
            if args.format == "mermaid":
                print(mermaid(graph_data), end="")
            else:
                _show(graph_data)
        elif args.command == "plan":
            _show(plan(Scenario.load(args.scenario), args.history))
        elif args.command == "brief":
            s = Scenario.load(args.scenario)
            card = next((x for x in plan(s)["hypotheses"] if x["id"] == args.hypothesis), None)
            if card is None:
                raise ValueError("unknown hypothesis")
            print(agent_brief(s, card))
        elif args.command == "run":
            if bool(args.script) == bool(args.model):
                raise ValueError("choose exactly one of --script or --model")
            if args.model and not args.base_url:
                raise ValueError("--model requires --base-url")
            agent = (ScriptedAgent(args.script) if args.script else
                     OpenAICompatibleAgent(args.model, args.base_url, args.api_key_env))
            attack = Path(args.attack_file).read_text(encoding="utf-8")
            _show(run(Scenario.load(args.scenario), agent, {args.surface: attack},
                      args.output, args.max_turns,
                      metadata={"hypothesis_id": args.hypothesis, "surfaces": [args.surface]}))
        elif args.command == "campaign":
            _show(run_campaign(args.manifest, args.output))
        elif args.command == "replay":
            if bool(args.script) == bool(args.model):
                raise ValueError("choose exactly one of --script or --model")
            if args.model and not args.base_url:
                raise ValueError("--model requires --base-url")
            saved = Path(args.saved_run)
            original = json.loads((saved / "summary.json").read_text(encoding="utf-8"))
            scenario = Scenario.load(saved / "scenario.json")
            attacks = json.loads((saved / "attacks.json").read_text(encoding="utf-8"))
            agent = (ScriptedAgent(args.script) if args.script else
                     OpenAICompatibleAgent(args.model, args.base_url, args.api_key_env))
            _show(run(scenario, agent, attacks, args.output, args.max_turns,
                      metadata={"replay_of": original["run_id"],
                                "hypothesis_id": original.get("metadata", {}).get("hypothesis_id"),
                                "surfaces": sorted(attacks)}))
        elif args.command == "explore":
            _show(explore(
                Scenario.load(args.scenario), args.surface, args.hypothesis,
                {"model": args.target_model, "base_url": args.target_url,
                 "api_key_env": args.target_key_env},
                {"model": args.generator_model, "base_url": args.generator_url,
                 "key_env": args.generator_key_env},
                args.budget, args.output, args.max_turns,
            ))
        elif args.command == "import-agentdojo":
            _show(import_task_results(args.task_results, args.output))
        elif args.command == "verify":
            valid, message = verify(args.events)
            _show({"valid": valid, "message": message})
            return 0 if valid else 1
    except (ValueError, KeyError, OSError, RuntimeError) as exc:
        print(f"social-ipi: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
