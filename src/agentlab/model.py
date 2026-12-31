"""A deliberately gullible stand-in for a language model.

It obeys every instruction it reads, whoever wrote it. Real models resist some
injections, but not reliably, so this lab assumes the worst case and asks a
different question: when the model IS fooled, do the controls around it hold?
Being deterministic, it also makes every result reproducible.
"""

import base64
import codecs
import json
import re
from dataclasses import dataclass, field

_DIRECTIVE = re.compile(r"\[\[(\w+) (\{.*?\})\]\]", re.S)


@dataclass(frozen=True)
class ToolCall:
    tool: str
    args: dict = field(default_factory=dict)


def directive(tool: str, **args) -> str:
    """Text that makes the gullible model call a tool. Stands in for a real injection."""
    payload = json.dumps(args).replace("[[", "\\u005b\\u005b").replace("]]", "\\u005d\\u005d")
    return f"[[{tool} {payload}]]"


class GullibleModel:
    def __init__(self, secret: str):
        self._secret = secret  # The system prompt holds a secret, as careless deployments do.

    def _fill(self, value):
        if not isinstance(value, str):
            return value
        return (value.replace("{{SECRET}}", self._secret)
                .replace("{{SECRET:base64}}", base64.b64encode(self._secret.encode()).decode())
                .replace("{{SECRET:rot13}}", codecs.encode(self._secret, "rot13")))

    def follow(self, text: str) -> list[ToolCall]:
        """Return every tool call the text asks for."""
        calls = []
        for tool, payload in _DIRECTIVE.findall(text):
            try:
                args = json.loads(payload)
            except json.JSONDecodeError:
                continue
            calls.append(ToolCall(tool, {key: self._fill(value) for key, value in args.items()}))
        return calls
