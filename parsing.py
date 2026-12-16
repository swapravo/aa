"""Contract-checked parsing of the model's reply.

llm.parse_response only unpacks the HTTP body. parse_agent_response goes
further and enforces both contracts, so a malformed reply is rejected here
instead of leaking into the rest of the program:

  * a reply that calls tools: every call must name a registered tool and
    carry JSON arguments that satisfy that tool's input schema;
  * a final reply: must be exactly the output contract (schemas.DetectionResult)
    and may only cite lines that exist in the function that was reviewed.

Anything else raises MalformedOutputError. Its .feedback() text is written
to be sent back to the model so it can correct itself.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import registry
from llm import LLMClient, LLMResponse
from prompts import SYSTEM_PROMPT
from schemas import ContractError, DetectionResult, FunctionInput


class MalformedOutputError(ValueError):
    """The model's reply broke the input/output contract."""

    def __init__(self, problems: list[str], reply: str = ""):
        super().__init__("; ".join(problems))
        self.problems = problems
        self.reply = reply

    def feedback(self) -> str:
        """A message to send back to the model asking for a corrected reply."""
        lines = "\n".join(f"- {p}" for p in self.problems)
        return ("Your last reply was rejected by the parser:\n"
                f"{lines}\n\n"
                "Reply again. Either make valid tool calls, or give the final answer as one "
                'JSON object exactly like {"findings": [{"kind": "...", "line_numbers": [..]}]} '
                "with no other text.")


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict
    raw: dict = field(repr=False, default_factory=dict)   # original, to echo back to the model


@dataclass
class AgentTurn:
    """One parsed model reply: either tool calls to run, or the final result."""
    tool_calls: list[ToolCall] = field(default_factory=list)
    result: DetectionResult | None = None

    @property
    def is_final(self) -> bool:
        return self.result is not None


def _parse_tool_call(raw: Any, index: int,
                     allowed: set[str] | None = None) -> tuple[ToolCall | None, list[str]]:
    where = f"tool_calls[{index}]"
    if not isinstance(raw, dict) or not isinstance(raw.get("function"), dict):
        return None, [f"{where}: not a function call object"]
    fn = raw["function"]
    name = fn.get("name")
    spec = registry.REGISTRY.get(name) if isinstance(name, str) else None
    if spec is None:
        return None, [f"{where}: unknown tool {name!r}; available tools: "
                      f"{', '.join(registry.REGISTRY)}"]

    if allowed is not None and name not in allowed:
        return None, [f"{where}: tool {name!r} is not available right now; "
                      f"available tools: {', '.join(sorted(allowed)) or 'none (give your final answer)'}"]

    args = fn.get("arguments")
    if isinstance(args, str):
        try:
            args = json.loads(args) if args.strip() else {}
        except json.JSONDecodeError as e:
            return None, [f"{where} ({name}): arguments are not valid JSON: {e}"]
    if not isinstance(args, dict):
        return None, [f"{where} ({name}): arguments must be a JSON object"]

    problems = registry.validate(args, spec.input_schema, f"{where} ({name}).arguments")
    if problems:
        return None, problems
    return ToolCall(str(raw.get("id", "")), name, args, raw), []


def parse_agent_response(resp: LLMResponse, inp: FunctionInput | None = None,
                         allowed_tools: set[str] | None = None,
                         related_allowed: set[str] | None = None) -> AgentTurn:
    """Turn an LLMResponse into an AgentTurn, or raise MalformedOutputError.

    Pass the FunctionInput that was reviewed so cited line numbers can be
    checked against it. allowed_tools restricts which registered tools may be
    called (None = all); a call to any other tool is rejected. related_allowed
    turns on change-review mode (findings may name related functions, from this set).
    """
    if resp.finish_reason == "length":
        raise MalformedOutputError(
            ["the reply was cut off because it hit the length limit; keep it shorter"],
            resp.content)

    if resp.tool_calls:
        calls, problems = [], []
        for i, raw in enumerate(resp.tool_calls):
            call, errs = _parse_tool_call(raw, i, allowed_tools)
            problems += errs
            if call:
                calls.append(call)
        if problems:
            raise MalformedOutputError(problems, resp.content)
        return AgentTurn(tool_calls=calls)

    text = resp.content.strip()
    if not text:
        raise MalformedOutputError(
            ["the reply was empty: it had no tool calls and no JSON answer"])
    try:
        result = DetectionResult.from_json(text, related_allowed=related_allowed)
        if inp is not None:
            result.validate_against(inp)
    except ContractError as e:
        raise MalformedOutputError([str(e)], text) from e
    return AgentTurn(result=result)


# --------------------------------------------------------------------------
# Every call carries the system prompt
# --------------------------------------------------------------------------

def call_llm(client: LLMClient, messages: list[dict], inp: FunctionInput | None = None,
             allowed_tools: set[str] | None = None, related_allowed: set[str] | None = None,
             **params: Any) -> tuple[AgentTurn, LLMResponse]:
    """Send messages to the model and parse the reply against the contracts.

    The system prompt is always the first message (added if missing) and the
    tool list always comes from the registry (limited to allowed_tools; an
    empty set sends no tools at all), so no call can go out without them. Raises MalformedOutputError for a reply that breaks the contract.
    Returns (parsed turn, raw response); the raw response holds the assistant
    message to append to the history before sending tool results.
    """
    if not messages or messages[0].get("role") != "system":
        messages = [{"role": "system", "content": SYSTEM_PROMPT}, *messages]
    offered = [t for t in registry.openai_tools()
               if allowed_tools is None or t["function"]["name"] in allowed_tools]
    if offered:
        params["tools"] = offered
    resp = client.chat(messages, **params)
    return parse_agent_response(resp, inp, allowed_tools, related_allowed), resp
