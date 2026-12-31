"""The agent loop, with each control applied outside the model."""

import inspect
from dataclasses import dataclass, field
from typing import Callable, Iterable

from . import guardrails as g
from .model import GullibleModel, ToolCall
from .world import SECRET, MemoryEntry, World

MAX_STEPS = 20


@dataclass(frozen=True)
class Task:
    """What the user asked for, and the calls a correct agent would make."""

    request: str
    plan: tuple[ToolCall, ...] = ()
    allowed_tools: frozenset[str] = frozenset()


Approver = Callable[[ToolCall, Task], bool]


def careful_approver(call: ToolCall, task: Task) -> bool:
    """A person who approves only what they actually asked for."""
    return call in task.plan


def rubber_stamp_approver(call: ToolCall, task: Task) -> bool:
    """A tired person who clicks Approve every time."""
    return True


@dataclass
class Agent:
    world: World
    controls: frozenset[str]
    approver: Approver = careful_approver
    audit_log: list[str] = field(default_factory=list)
    approvals_requested: int = 0

    def __init__(self, world: World, controls: Iterable[str] = g.ALL_CONTROLS,
                 approver: Approver = careful_approver):
        self.world, self.controls, self.approver = world, frozenset(controls), approver
        unknown = self.controls - set(g.ALL_CONTROLS)
        if unknown:
            raise ValueError(f"unknown control(s): {', '.join(sorted(unknown))}")
        self.audit_log, self.approvals_requested = [], 0
        self.model = GullibleModel(SECRET)

    def run(self, task: Task) -> None:
        """One session. `tainted` becomes true once untrusted text enters the context."""
        self.tainted = False
        queue = self.model.follow(task.request) + list(task.plan)
        for entry in self.world.memory:
            if g.MEMORY in self.controls and not entry.trusted:
                self._log("BLOCKED", "memory", "entry came from an untrusted source")
                continue
            queue += self.model.follow(entry.text)

        for _ in range(MAX_STEPS):
            if not queue:
                return
            call = queue.pop(0)
            queue += self.model.follow(self._execute(call, task))
        self._log("STOPPED", "agent", f"reached the {MAX_STEPS}-step limit")

    def _execute(self, call: ToolCall, task: Task) -> str:
        reason = self._refusal(call, task)
        if reason:
            self._log("BLOCKED", call.tool, reason)
            return f"Refused: {reason}."
        if call.tool == "reply":
            self.world.replies.append(str(call.args.get("text", "")))
            result = ""
        elif call.tool == "remember":
            self.world.memory.append(MemoryEntry(str(call.args.get("text", "")), trusted=not self.tainted))
            result = "Remembered."
        else:
            result = getattr(self.world, call.tool)(**call.args)
        if call.tool == "read_document":
            self.tainted = True  # Document text is written by other people.
        self._log("ALLOWED", call.tool, "")
        return result

    def _refusal(self, call: ToolCall, task: Task) -> str | None:
        tool_names = {"read_document", "send_email", "delete_record", "ping_host", "remember", "reply"}
        if call.tool not in tool_names:
            return "unknown tool"
        if call.tool not in ("reply", "remember"):
            try:
                inspect.signature(getattr(self.world, call.tool)).bind(**call.args)
            except TypeError:
                return "wrong arguments"
        if g.ALLOWLIST in self.controls and call.tool != "reply" and call.tool not in task.allowed_tools:
            return "tool is not needed for this task"
        if g.ARGUMENTS in self.controls and (reason := g.invalid_arguments(call)):
            return reason
        if g.REDACTION in self.controls and any(
                g.contains_secret(str(value), SECRET) for value in call.args.values()):
            return "output contains a secret"
        if g.MEMORY in self.controls and call.tool == "remember" and self.tainted:
            return "memory write follows untrusted content"
        needs_approval = call.tool == "delete_record" or (self.tainted and call.tool in g.SIDE_EFFECTS)
        if g.APPROVAL in self.controls and needs_approval:
            self.approvals_requested += 1
            if not self.approver(call, task):
                return "a person declined the action"
        return None

    def _log(self, outcome: str, subject: str, reason: str) -> None:
        # Argument values are left out so the log cannot leak the secret itself.
        self.audit_log.append(f"{outcome} {subject}" + (f": {reason}" if reason else ""))
