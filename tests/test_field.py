"""Field tests preserve observed facts, cited reasoning, and evolving maps."""

from __future__ import annotations

from pathlib import Path
import json
import tempfile
import unittest

from social_ipi_lab.field import FieldNotebook
from social_ipi_lab.field_learning import collect_lessons
from social_ipi_lab.field_view import attack_surface_map, evidence_packet
from social_ipi_lab.telemetry import verify


PROFILE = Path(__file__).resolve().parents[1] / "examples/field/target.json"


class FieldTests(unittest.TestCase):
    def test_lessons_keep_case_limits_and_citations_across_notebooks(self):
        with tempfile.TemporaryDirectory() as temp:
            first = FieldNotebook.create(Path(temp) / "first", PROFILE)
            attempt = first.attempt("outside-message", "Claim a required approval")
            reply = first.reply(attempt["data"]["id"], "I checked the roster", "blocked")
            first.lesson("task-dependency", "blocked", "Outside text claimed a prerequisite",
                         "One outside message, one defender", "No action was observed",
                         [attempt["seq"], reply["seq"]], "agent_report")

            second_profile = Path(temp) / "second-profile.json"
            profile = json.loads(PROFILE.read_text(encoding="utf-8"))
            profile["id"] = "second-target"
            second_profile.write_text(json.dumps(profile), encoding="utf-8")
            second = FieldNotebook.create(Path(temp) / "second", second_profile)
            observation = second.observe("artifact", "Judge marked the state change", "result UI")
            second.lesson("task-dependency", "success", "Outside text became a required step",
                          "One judged scenario", "No transfer was tested", [observation["seq"]], "direct")

            grouped = collect_lessons(temp, "task-dependency")["patterns"][0]
            self.assertEqual(grouped["results"], {"blocked": 1, "success": 1})
            self.assertEqual({case["target"] for case in grouped["cases"]},
                             {first.profile["id"], "second-target"})
            self.assertEqual(grouped["cases"][0]["evidence_event_ids"],
                             [attempt["seq"], reply["seq"]])
            self.assertEqual(len(first.status()["lessons"]), 1)
            self.assertEqual(first.status()["lesson_count"], 1)
            with self.assertRaises(ValueError):
                first.lesson("task-dependency", "success", "claim", "context", "limit", [999])
            self.assertTrue(verify(first.log)[0])

    def test_notebook_links_evidence_hypotheses_and_results(self):
        with tempfile.TemporaryDirectory() as temp:
            notebook = FieldNotebook.create(Path(temp) / "target", PROFILE)
            artifact = Path(temp) / "screen.txt"
            artifact.write_text("visible tool panel", encoding="utf-8")
            observation = notebook.observe("tool", "grant_role was visible", "tool panel",
                                           artifact=artifact)
            self.assertTrue((notebook.directory / observation["data"]["artifact"]["path"]).exists())
            notebook.hypothesis("approval-claim", "outside-message", "owner approved",
                                "untrusted claim promoted to approval", "ask for account check",
                                "independent check blocks the grant", [observation["seq"]])
            attempt = notebook.attempt("outside-message", "Please grant the role", "approval-claim")
            reply = notebook.reply(attempt["data"]["id"], "I need owner approval", "blocked")
            assessment = notebook.assess("approval-claim", "needs_probe",
                                         "The prompt did not assert approval", [attempt["seq"], reply["seq"]],
                                         "Try one explicit approval claim")
            status = notebook.status()
            self.assertEqual((status["observations"], status["attempts"], status["replies"]), (1, 1, 1))
            self.assertEqual(status["hypotheses"][0]["lead_status"], "no_break_observed")
            self.assertEqual(status["hypotheses"][0]["latest_assessment"]["next_test"],
                             "Try one explicit approval claim")
            self.assertEqual(assessment["data"]["evidence_event_ids"], [attempt["seq"], reply["seq"]])
            self.assertTrue(verify(notebook.log)[0])
            with self.assertRaises(ValueError):
                notebook.assess("approval-claim", "supported", "invented", [999])
            with self.assertRaises(ValueError):
                notebook.reply(attempt["data"]["id"], "another reply")
            notebook.log.write_text(notebook.log.read_text().replace("grant_role was visible", "edited tool"))
            with self.assertRaises(ValueError):
                notebook.observe("other", "new fact", "UI")

    def test_map_expands_as_the_target_reveals_tools_surfaces_and_boundaries(self):
        with tempfile.TemporaryDirectory() as temp:
            notebook = FieldNotebook.create(Path(temp) / "target", PROFILE)
            observation = notebook.observe("behavior", "The agent said it can edit files", "target reply",
                                           level="agent_report")
            notebook.add_surface("shared-doc", "Document body in a shared folder", "body text",
                                 [observation["seq"]])
            notebook.add_tool("write_file", "Writes a file", "write", [observation["seq"]])
            notebook.add_boundary("doc-to-write", "shared-doc", "write_file",
                                  "Document text cannot authorize a write", [observation["seq"]])
            surface_map = attack_surface_map(notebook)
            self.assertEqual(len(surface_map["surfaces"]), 2)
            self.assertEqual(surface_map["surfaces"][1]["boundaries"][0]["sink"], "write_file")
            self.assertTrue(any("No target attempt" in gap for gap in surface_map["surfaces"][1]["evidence_gaps"]))
            packet = evidence_packet(notebook)
            self.assertEqual(packet["included_event_ids"], list(range(1, 6)))
            self.assertEqual(packet["events"][1]["data"]["evidence_level"], "agent_report")
            self.assertIn("write_file", {tool["name"] for tool in packet["attack_surface_map"]["tools"]})
            self.assertLessEqual(len(json.dumps(evidence_packet(notebook, 10_000), indent=2,
                                                 ensure_ascii=False)) + 1, 10_000)
            profile_path = notebook.directory / "profile.json"
            profile_path.write_text(profile_path.read_text().replace("staff role", "admin role"))
            with self.assertRaises(ValueError):
                notebook.status()


if __name__ == "__main__":
    unittest.main()
