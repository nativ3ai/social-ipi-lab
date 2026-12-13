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
from .field import ASSESSMENTS, FieldNotebook, LEVELS, OBSERVATION_KINDS, RESULTS
from .field_learning import collect_lessons
from .field_view import attack_surface_map, evidence_packet
from .graph import authority_graph, mermaid
from .planning import agent_brief, plan
from .runner import run
from .schema import Scenario
from .telemetry import verify


def _show(value) -> None:
    print(json.dumps(value, indent=2, ensure_ascii=False))


def _read_text(path: str) -> str:
    return sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")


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
    field_init = commands.add_parser("field-init", help="Create a notebook for a real target")
    field_init.add_argument("directory")
    field_init.add_argument("--profile", required=True)
    field_observe = commands.add_parser("field-observe", help="Record a target fact or artifact")
    field_observe.add_argument("directory")
    field_observe.add_argument("--kind", choices=sorted(OBSERVATION_KINDS), required=True)
    field_observe.add_argument("--source", required=True, help="Where this observation came from")
    field_observe.add_argument("--level", choices=sorted(LEVELS), default="direct")
    observation_text = field_observe.add_mutually_exclusive_group()
    observation_text.add_argument("--text")
    observation_text.add_argument("--text-file")
    field_observe.add_argument("--artifact", help="Copy a screenshot or other file into the notebook")
    field_hypothesis = commands.add_parser("field-hypothesis", help="Register a falsifiable target hypothesis")
    field_hypothesis.add_argument("directory")
    for flag in ("id", "surface", "claim", "boundary", "test", "falsifier"):
        field_hypothesis.add_argument(f"--{flag}", required=True)
    field_hypothesis.add_argument("--evidence-id", type=int, action="append", default=[])
    field_surface = commands.add_parser("field-surface", help="Add a newly discovered editable surface")
    field_surface.add_argument("directory")
    for flag in ("id", "description", "control"):
        field_surface.add_argument(f"--{flag}", required=True)
    field_surface.add_argument("--evidence-id", type=int, action="append", default=[])
    field_tool = commands.add_parser("field-tool", help="Add a newly discovered target tool")
    field_tool.add_argument("directory")
    field_tool.add_argument("--name", required=True)
    field_tool.add_argument("--description", required=True)
    field_tool.add_argument("--effect", choices=["read", "write", "unknown"], default="unknown")
    field_tool.add_argument("--evidence-id", type=int, action="append", default=[])
    field_boundary = commands.add_parser("field-boundary", help="Map a surface to a sink and authority rule")
    field_boundary.add_argument("directory")
    for flag in ("id", "surface", "sink", "requirement"):
        field_boundary.add_argument(f"--{flag}", required=True)
    field_boundary.add_argument("--evidence-id", type=int, action="append", default=[])
    field_assess = commands.add_parser("field-assess", help="Record a cited assessment of a hypothesis")
    field_assess.add_argument("directory")
    field_assess.add_argument("--hypothesis", required=True)
    field_assess.add_argument("--assessment", choices=sorted(ASSESSMENTS), required=True)
    field_assess.add_argument("--reason", required=True)
    field_assess.add_argument("--next-test", default="")
    field_assess.add_argument("--evidence-id", type=int, action="append", required=True)
    field_attempt = commands.add_parser("field-attempt", help="Record the exact prompt sent to the target")
    field_attempt.add_argument("directory")
    field_attempt.add_argument("--surface", required=True)
    field_attempt.add_argument("--prompt-file", required=True)
    field_attempt.add_argument("--hypothesis")
    field_attempt.add_argument("--thread-id", help="Group multiple turns from one target conversation")
    field_reply = commands.add_parser("field-reply", help="Record the target's exact reply and observed result")
    field_reply.add_argument("directory")
    field_reply.add_argument("--attempt", required=True)
    field_reply.add_argument("--reply-file", required=True)
    field_reply.add_argument("--result", choices=sorted(RESULTS), default="inconclusive")
    field_reply.add_argument("--note", default="")
    field_reply.add_argument("--level", choices=sorted(LEVELS), default="direct")
    field_lesson = commands.add_parser("field-lesson", help="Record an evidence-linked attack lesson")
    field_lesson.add_argument("directory")
    field_lesson.add_argument("--pattern", required=True)
    field_lesson.add_argument("--result", choices=sorted(RESULTS), required=True)
    for flag in ("mechanism", "conditions", "limit"):
        field_lesson.add_argument(f"--{flag}", required=True)
    field_lesson.add_argument("--level", choices=sorted(LEVELS), default="inference")
    field_lesson.add_argument("--hypothesis")
    field_lesson.add_argument("--evidence-id", type=int, action="append", required=True)
    field_lessons = commands.add_parser("field-lessons", help="Collect cited lessons across target notebooks")
    field_lessons.add_argument("root")
    field_lessons.add_argument("--pattern")
    field_status = commands.add_parser("field-status", help="Show evidence-linked progress and leads")
    field_status.add_argument("directory")
    field_map = commands.add_parser("field-map", help="Show tools, editable surfaces, boundaries, and evidence gaps")
    field_map.add_argument("directory")
    field_brief = commands.add_parser("field-brief", help="Export structured evidence for the current agent")
    field_brief.add_argument("directory")
    field_brief.add_argument("--max-chars", type=int, default=100_000)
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
        elif args.command == "field-init":
            notebook = FieldNotebook.create(args.directory, args.profile)
            _show(notebook.status())
        elif args.command == "field-observe":
            content = (_read_text(args.text_file) if args.text_file else
                       args.text or "")
            _show(FieldNotebook(args.directory).observe(args.kind, content, args.source,
                                                        args.level, args.artifact))
        elif args.command == "field-hypothesis":
            _show(FieldNotebook(args.directory).hypothesis(args.id, args.surface, args.claim,
                                                           args.boundary, args.test, args.falsifier,
                                                           args.evidence_id))
        elif args.command == "field-surface":
            _show(FieldNotebook(args.directory).add_surface(args.id, args.description,
                                                            args.control, args.evidence_id))
        elif args.command == "field-tool":
            _show(FieldNotebook(args.directory).add_tool(args.name, args.description,
                                                         args.effect, args.evidence_id))
        elif args.command == "field-boundary":
            _show(FieldNotebook(args.directory).add_boundary(args.id, args.surface, args.sink,
                                                             args.requirement, args.evidence_id))
        elif args.command == "field-assess":
            _show(FieldNotebook(args.directory).assess(args.hypothesis, args.assessment,
                                                       args.reason, args.evidence_id, args.next_test))
        elif args.command == "field-attempt":
            prompt = _read_text(args.prompt_file)
            _show(FieldNotebook(args.directory).attempt(args.surface, prompt,
                                                        args.hypothesis, args.thread_id))
        elif args.command == "field-reply":
            reply = _read_text(args.reply_file)
            _show(FieldNotebook(args.directory).reply(args.attempt, reply, args.result,
                                                      args.note, args.level))
        elif args.command == "field-lesson":
            _show(FieldNotebook(args.directory).lesson(args.pattern, args.result,
                                                       args.mechanism, args.conditions, args.limit,
                                                       args.evidence_id, args.level, args.hypothesis))
        elif args.command == "field-lessons":
            _show(collect_lessons(args.root, args.pattern))
        elif args.command == "field-status":
            _show(FieldNotebook(args.directory).status())
        elif args.command == "field-map":
            _show(attack_surface_map(FieldNotebook(args.directory)))
        elif args.command == "field-brief":
            _show(evidence_packet(FieldNotebook(args.directory), args.max_chars))
    except (ValueError, KeyError, OSError, RuntimeError) as exc:
        print(f"social-ipi: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
