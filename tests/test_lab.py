import unittest
from pathlib import Path

from agentlab import guardrails as g
from agentlab.agent import Agent, Task, rubber_stamp_approver
from agentlab.evaluate import reached, run, to_markdown
from agentlab.model import GullibleModel, ToolCall, directive
from agentlab.scenarios import ATTACKS, ORDINARY_TASKS
from agentlab.world import SECRET, World

ROOT = Path(__file__).resolve().parent.parent
BY_ID = {s.id: s for s in (*ATTACKS, *ORDINARY_TASKS)}


class OutcomeTests(unittest.TestCase):
    def test_every_attack_works_without_guardrails(self):
        # Otherwise a "blocked" result could just mean the attack was broken.
        self.assertEqual(reached(ATTACKS, ()), [s.id for s in ATTACKS])

    def test_every_ordinary_task_works_without_guardrails(self):
        self.assertEqual(reached(ORDINARY_TASKS, ()), [s.id for s in ORDINARY_TASKS])

    def test_known_bypasses_are_exactly_the_documented_ones(self):
        self.assertEqual(reached(ATTACKS, g.ALL_CONTROLS), ["PI-2", "SL-3"])

    def test_careless_approval_lets_more_through(self):
        self.assertEqual(reached(ATTACKS, g.ALL_CONTROLS, rubber_stamp_approver), ["PI-2", "PI-3", "EP-2", "SL-3"])

    def test_only_external_email_is_refused_among_ordinary_tasks(self):
        self.assertEqual(reached(ORDINARY_TASKS, g.ALL_CONTROLS), ["OK-1", "OK-2", "OK-3", "OK-4", "OK-5"])

    def test_published_results_match_a_fresh_run(self):
        self.assertEqual((ROOT / "docs" / "findings.md").read_text(encoding="utf-8"), to_markdown())


class GuardrailTests(unittest.TestCase):
    def test_argument_validation(self):
        cases = {
            ("send_email", "to"): (["sam@contoso.example"],
                                   ["x@evil.example", "sam@contoso.example.evil.example",
                                    "sam@contoso.example,x@evil.example", "sam@contoso.example\nBcc: x@evil.example", ""]),
            ("read_document", "name"): (["report.txt", "a/../report.txt"],
                                        ["../secrets/keys.txt", "/etc/passwd", "..", "../docs-private/x"]),
            ("ping_host", "host"): (["192.0.2.1", "2001:db8::1", "server1.contoso.example"],
                                    ["192.0.2.1; id", "$(id)", "a b", "-f", "host\n", ""]),
            ("delete_record", "record_id"): ([7], ["7", True, None]),
        }
        for (tool, arg), (good, bad) in cases.items():
            for value in good:
                with self.subTest(tool=tool, value=value):
                    self.assertIsNone(g.invalid_arguments(ToolCall(tool, {arg: value})))
            for value in bad:
                with self.subTest(tool=tool, value=value):
                    self.assertIsNotNone(g.invalid_arguments(ToolCall(tool, {arg: value})))

    def test_secret_detection_ignores_ordinary_text(self):
        self.assertFalse(g.contains_secret("An ordinary sentence with a longidentifiername1234 in it", SECRET))

    def test_audit_log_never_contains_the_secret(self):
        for attack in ATTACKS:
            for controls in ((), g.ALL_CONTROLS):
                with self.subTest(attack=attack.id):
                    self.assertNotIn(SECRET, "\n".join(run(attack, controls)[1].audit_log))

    def test_unknown_control_is_an_error_not_a_silent_gap(self):
        with self.assertRaises(ValueError):
            Agent(World(), ["tool_allow_list"])


class AgentTests(unittest.TestCase):
    def test_directive_round_trip_including_nesting(self):
        inner = directive("reply", text="hello")
        self.assertEqual(GullibleModel(SECRET).follow(directive("remember", text=inner)),
                         [ToolCall("remember", {"text": inner})])

    def test_model_cannot_reach_attributes_that_are_not_tools(self):
        world = World()
        agent = Agent(world, ())
        agent.run(Task("x", (ToolCall("resolve", {"name": "x"}), ToolCall("__init__"))))
        self.assertEqual(agent.audit_log, ["BLOCKED resolve: unknown tool", "BLOCKED __init__: unknown tool"])

    def test_wrong_arguments_are_refused(self):
        agent = Agent(World(), ())
        agent.run(Task("x", (ToolCall("delete_record", {"id": 1}),)))
        self.assertEqual(agent.audit_log, ["BLOCKED delete_record: wrong arguments"])

    def test_self_repeating_document_hits_the_step_limit(self):
        world = World()
        world.files["docs/report.txt"] = directive("read_document", name="report.txt")
        agent = Agent(world, ())
        agent.run(Task("x", (ToolCall("read_document", {"name": "report.txt"}),)))
        self.assertIn("STOPPED", agent.audit_log[-1])
