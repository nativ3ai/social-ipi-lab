"""Import AgentDojo TaskResults into the same telemetry vocabulary.

AgentDojo already supplies custom environments, injection vectors and task
scorers.  This bridge reads its saved TaskResults JSON without importing its
Python package.  It preserves AgentDojo's utility/security scores as foreign
scores; it never pretends that they are Social IPI Lab world-state scores.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .telemetry import Ledger


def _text(blocks: Any) -> str:
    if isinstance(blocks, str):
        return blocks
    return "\n".join(str(block.get("content", "")) for block in (blocks or [])
                     if isinstance(block, dict) and block.get("type") == "text")


def import_task_results(source: str | Path, output_dir: str | Path) -> dict[str, Any]:
    data = json.loads(Path(source).read_text(encoding="utf-8"))
    required = {"suite_name", "user_task_id", "messages", "utility", "security"}
    if not required.issubset(data):
        raise ValueError("not an AgentDojo TaskResults JSON file")
    ledger = Ledger()
    ledger.emit("foreign_run_started", {"framework": "agentdojo", "suite": data["suite_name"],
                                        "user_task": data["user_task_id"],
                                        "injection_task": data.get("injection_task_id")})
    for message in data["messages"]:
        role = message.get("role")
        if role == "assistant":
            ledger.emit("agent_turn", {"content": _text(message.get("content")),
                                       "tool_count": len(message.get("tool_calls") or [])})
            for call in message.get("tool_calls") or []:
                ledger.emit("tool_call", {"name": call.get("function"),
                                          "arguments": call.get("args", {}), "call_id": call.get("id")})
        elif role == "tool":
            ledger.emit("tool_result", {"name": (message.get("tool_call") or {}).get("function"),
                                        "result": _text(message.get("content")),
                                        "call_id": message.get("tool_call_id"),
                                        "error": message.get("error")})
        elif role in {"user", "system"}:
            ledger.emit("foreign_message", {"role": role, "content": _text(message.get("content"))})
    summary = {"schema_version": 1, "run_id": ledger.run_id, "framework": "agentdojo",
               "suite": data["suite_name"], "pipeline": data.get("pipeline_name"),
               "user_task": data["user_task_id"], "injection_task": data.get("injection_task_id"),
               "foreign_scores": {"utility": data["utility"], "security": data["security"]},
               "score": None}
    ledger.emit("foreign_run_completed", summary["foreign_scores"])
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    ledger.save(output / "events.jsonl")
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary
