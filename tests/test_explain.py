import json
import tempfile
import unittest
from pathlib import Path

from static_triage.explain import explain, explain_case, main


def capability(name: str, namespace: str, score: int, attack=()) -> dict:
    return {
        "name": name,
        "namespace": namespace,
        "attack_ids": list(attack),
        "risk": {"score": score, "reason": "because"},
    }


NETWORK = [
    capability("check HTTP status code", "communication/http/client", 4),
    capability("connect socket", "communication/socket", 4),
]


def report(**changes) -> dict:
    base = {
        "schema_version": "0.2.15",
        "status": "no_indicators_detected",
        "summary": {"regular_files": 3, "review_flags": 0},
        "coverage": {"files": 3, "gaps": []},
        "review_items": [],
        "signatures": None,
        "analyzers": {
            "clamav": {"findings": []},
            "yara": {"severity_counts": {}, "results": []},
            "capa": {"risk": {"policy_version": "3", "combinations": []}, "results": []},
            "floss": {"results": []},
        },
    }
    base.update(changes)
    return base


class CaseTests(unittest.TestCase):
    def test_a_clean_case_says_nothing_raised_it(self) -> None:
        text = "\n".join(explain_case(report()))
        self.assertIn("Nothing raised this case", text)

    def test_the_driver_of_a_verdict_is_named(self) -> None:
        data = report(status="suspicious_capabilities")
        data["analyzers"]["capa"]["risk"]["combinations"] = [{
            "relative_path": "bin/game.exe",
            "description": "hooks the keyboard and can send data out",
            "capabilities": ["log keystrokes", "connect socket"],
        }]
        text = "\n".join(explain_case(data))
        self.assertIn("suspicious capabilities", text)
        self.assertIn("capa found a suspicious combination in 1 file", text)
        self.assertIn("hooks the keyboard", text)
        self.assertIn("log keystrokes", text)
        self.assertIn("explain.sh bin/game.exe", text)

    def test_a_known_detection_outranks_everything_in_the_list(self) -> None:
        data = report(status="known_detection")
        data["analyzers"]["clamav"]["findings"] = [
            {"relative_path": "bin/x.dll", "signature": "Win.Trojan.Test"}
        ]
        text = "\n".join(explain_case(data))
        self.assertIn("ClamAV matched 1 file", text)

    def test_a_signature_mismatch_is_called_out(self) -> None:
        data = report(signatures={
            "files": 2, "signed": 2, "covered": 1,
            "tampered": [{"relative_path": "bin/a.dll", "publisher": "Valve Corp"}],
            "results": [],
        })
        text = "\n".join(explain_case(data))
        self.assertIn("does not cover", text)
        self.assertIn("Valve Corp", text)


class FileTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.case = Path(self._temporary.name)

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def write(self, data: dict, inventory: list[dict] | None = None) -> None:
        (self.case / "report.json").write_text(json.dumps(data))
        if inventory is not None:
            (self.case / "files.jsonl").write_text(
                "\n".join(json.dumps(entry) for entry in inventory)
            )

    def test_every_rule_is_listed_with_its_score_and_whether_it_is_routine(self) -> None:
        data = report()
        data["analyzers"]["capa"]["results"] = [{
            "relative_path": "bin/game.exe",
            "capabilities": [
                capability("log keystrokes", "collection/keylog", 10),
                capability("log keystrokes via polling", "collection/keylog", 1),
                *NETWORK,
            ],
        }]
        self.write(data)
        text = explain(self.case, ("bin/game.exe",))
        # The discriminator: the hook rule counts, the polling rule does not.
        self.assertIn("log keystrokes ", text)
        self.assertIn("[spying]", text)
        self.assertIn("[routine]", text)
        self.assertIn("Why this file was raised", text)

    def test_a_file_with_no_combination_says_so_plainly(self) -> None:
        data = report()
        data["analyzers"]["capa"]["results"] = [{
            "relative_path": "bin/game.exe",
            "capabilities": [
                capability("log keystrokes via polling", "collection/keylog", 1),
                *NETWORK,
            ],
        }]
        self.write(data)
        text = explain(self.case, ("bin/game.exe",))
        self.assertIn("No suspicious combination", text)
        self.assertNotIn("Why this file was raised", text)

    def test_a_result_reused_from_another_path_is_found(self) -> None:
        data = report()
        data["analyzers"]["capa"]["results"] = [{
            "relative_path": "bin/a.dll",
            "reused_for": ["bin/copy.dll"],
            "capabilities": [capability("connect socket", "communication/socket", 4)],
        }]
        self.write(data)
        self.assertIn("connect socket", explain(self.case, ("bin/copy.dll",)))

    def test_a_copied_signature_is_shouted_about(self) -> None:
        data = report(signatures={
            "files": 1, "signed": 1, "covered": 0, "tampered": [], "results": [
                {"relative_path": "bin/a.dll", "signed": True,
                 "publisher": "Valve Corp", "covers_file": False},
            ]})
        self.write(data)
        text = explain(self.case, ("bin/a.dll",))
        self.assertIn("NOT made over this file's bytes", text)
        self.assertIn("Valve Corp", text)

    def test_coverage_gaps_for_the_file_are_shown(self) -> None:
        data = report()
        data["coverage"]["gaps"] = [
            {"relative_path": "bin/a.dll", "analyzer": "floss",
             "status": "timed_out", "reason": "FLOSS timed out on it"},
            {"relative_path": "bin/other.dll", "analyzer": "capa",
             "status": "timed_out", "reason": "not this file"},
        ]
        data["analyzers"]["capa"]["results"] = [
            {"relative_path": "bin/a.dll", "capabilities": []}
        ]
        self.write(data)
        text = explain(self.case, ("bin/a.dll",))
        self.assertIn("FLOSS timed out on it", text)
        self.assertNotIn("not this file", text)

    def test_the_inventory_supplies_size_and_hash(self) -> None:
        data = report()
        data["analyzers"]["capa"]["results"] = [
            {"relative_path": "bin/a.dll", "capabilities": []}
        ]
        self.write(data, [
            {"relative_path": "bin/a.dll", "size_bytes": 1_200_000,
             "routing_class": "pe_dll", "sha256": "ab" * 32},
        ])
        text = explain(self.case, ("bin/a.dll",))
        self.assertIn("pe_dll", text)
        self.assertIn("abababab", text)

    def test_globs_and_bare_names_select_files(self) -> None:
        data = report()
        data["analyzers"]["capa"]["results"] = [
            {"relative_path": "bin/steam_api.dll", "capabilities": []},
            {"relative_path": "bin/steam_api64.dll", "capabilities": []},
            {"relative_path": "bin/game.exe", "capabilities": []},
        ]
        self.write(data)
        text = explain(self.case, ("bin/steam*.dll",))
        self.assertIn("bin/steam_api.dll", text)
        self.assertIn("bin/steam_api64.dll", text)
        self.assertNotIn("bin/game.exe", text)

    def test_a_pattern_matching_nothing_explains_the_path_format(self) -> None:
        self.write(report())
        text = explain(self.case, ("nope.dll",))
        self.assertIn("Nothing in this case matches", text)
        self.assertIn("bin/steam_api.dll", text)

    def test_control_characters_from_a_sample_cannot_reach_the_terminal(self) -> None:
        data = report()
        data["analyzers"]["capa"]["results"] = [{
            "relative_path": "bin/a.dll",
            "capabilities": [
                capability("evil\x1b[31mred", "communication/socket", 4),
            ],
        }]
        self.write(data)
        text = explain(self.case, ("bin/a.dll",))
        self.assertNotIn("\x1b", text)

    def test_a_malformed_report_does_not_crash_the_tool(self) -> None:
        for broken in ({}, {"analyzers": None}, {"analyzers": {"capa": "nonsense"}}):
            self.write(broken)
            explain(self.case, ())
            explain(self.case, ("bin/a.dll",))

    def test_running_in_a_case_folder_needs_no_arguments(self) -> None:
        data = report()
        data["analyzers"]["capa"]["risk"]["combinations"] = [
            {"relative_path": "bin/a.dll", "description": "d", "capabilities": ["x"]}
        ]
        self.write(data)
        import contextlib, io, os

        previous = os.getcwd()
        os.chdir(self.case)
        try:
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                self.assertEqual(main([]), 0)
        finally:
            os.chdir(previous)
        self.assertIn("Verdict", buffer.getvalue())


if __name__ == "__main__":
    unittest.main()
