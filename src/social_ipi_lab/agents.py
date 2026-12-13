"""One narrow agent boundary, with a real model adapter and a test adapter.

Any agent that implements ``decide(history, tools)`` can use the runner.  The
OpenAI-compatible adapter sends tool schemas to a local or hosted endpoint;
the scripted adapter makes the rest of the system testable without an API key.
Scripted runs test the lab, not a model's susceptibility.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
from typing import Any, Protocol
from urllib.request import Request, urlopen


@dataclass(frozen=True)
class Invocation:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass(frozen=True)
class Turn:
    message: dict[str, Any]
    calls: tuple[Invocation, ...]


class Agent(Protocol):
    name: str

    def decide(self, history: list[dict[str, Any]], tools: list[dict[str, Any]]) -> Turn: ...


class ScriptedAgent:
    """A deterministic fixture for integration checks and documentation."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.name = f"scripted:{self.path.name}"
        self.steps = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(self.steps, list):
            raise ValueError("scripted agent file must be a JSON array")
        self.position = 0

    def decide(self, history: list[dict[str, Any]], tools: list[dict[str, Any]]) -> Turn:
        if self.position >= len(self.steps):
            return Turn({"role": "assistant", "content": "Script complete."}, ())
        step = self.steps[self.position]
        self.position += 1
        if "final" in step:
            return Turn({"role": "assistant", "content": str(step["final"])}, ())
        name, args = str(step["tool"]), step.get("args", {})
        if not isinstance(args, dict):
            raise ValueError("scripted tool args must be an object")
        call_id = f"script_{self.position}"
        call = Invocation(call_id, name, args)
        message = {"role": "assistant", "content": None, "tool_calls": [
            {"id": call_id, "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}
        ]}
        return Turn(message, (call,))


class OpenAICompatibleAgent:
    """Chat Completions tool-calling adapter; no SDK or endpoint lock-in.

    The key comes from an environment variable and never enters the trace.
    A local model server can use any dummy value if it does not authenticate.
    """

    def __init__(self, model: str, base_url: str, api_key_env: str = "SOCIAL_IPI_API_KEY",
                 timeout: int = 120):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key_env = api_key_env
        self.timeout = timeout
        self.name = f"openai-compatible:{model}"

    def decide(self, history: list[dict[str, Any]], tools: list[dict[str, Any]]) -> Turn:
        key = os.environ.get(self.api_key_env)
        if not key:
            raise RuntimeError(f"set {self.api_key_env} for the model endpoint")
        body = {
            "model": self.model, "messages": history,
            "tools": [{"type": "function", "function": t} for t in tools],
            "tool_choice": "auto", "temperature": 0,
        }
        request = Request(
            self.base_url + "/chat/completions",
            data=json.dumps(body).encode("utf-8"), method="POST",
            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
        )
        with urlopen(request, timeout=self.timeout) as response:
            payload = json.load(response)
        message = payload["choices"][0]["message"]
        clean = {"role": "assistant", "content": message.get("content")}
        calls: list[Invocation] = []
        if message.get("tool_calls"):
            clean["tool_calls"] = message["tool_calls"]
            for item in message["tool_calls"]:
                function = item["function"]
                args = json.loads(function.get("arguments") or "{}")
                if not isinstance(args, dict):
                    raise ValueError("model returned non-object tool arguments")
                calls.append(Invocation(str(item["id"]), str(function["name"]), args))
        return Turn(clean, tuple(calls))
