import subprocess, unittest
from unittest import mock
from static_triage.container.controller import DockerScanController


class RunningScansTests(unittest.TestCase):
    def listing(self, stdout="", returncode=0, side_effect=None, ours=None):
        controller = DockerScanController()
        controller._container_name = ours
        done = subprocess.CompletedProcess([], returncode, stdout, "")
        with mock.patch.object(controller, "_resolve_engine", return_value="/d"), \
             mock.patch("subprocess.run", side_effect=side_effect,
                        return_value=done):
            return controller.running_scans()

    def test_names_and_ages_are_parsed(self) -> None:
        found = self.listing(
            "static-triage-gui-aaa\t2 hours ago\nstatic-triage-gui-bbb\t5 minutes ago\n"
        )
        self.assertEqual([f["name"] for f in found],
                         ["static-triage-gui-aaa", "static-triage-gui-bbb"])
        self.assertEqual(found[0]["running_for"], "2 hours ago")

    def test_our_own_container_is_left_out(self) -> None:
        found = self.listing(
            "static-triage-gui-aaa\t1 hour ago\nstatic-triage-gui-bbb\t2 minutes ago\n",
            ours="static-triage-gui-aaa",
        )
        self.assertEqual([f["name"] for f in found], ["static-triage-gui-bbb"])

    def test_unrelated_containers_are_ignored(self) -> None:
        found = self.listing("my-postgres\t3 days ago\nstatic-triage-gui-a\t1 min\n")
        self.assertEqual([f["name"] for f in found], ["static-triage-gui-a"])

    def test_a_failed_command_lists_nothing(self) -> None:
        self.assertEqual(self.listing("junk", returncode=1), [])

    def test_a_timeout_or_missing_engine_lists_nothing(self) -> None:
        for failure in (subprocess.TimeoutExpired("d", 10), OSError("gone")):
            self.assertEqual(self.listing(side_effect=failure), [])

    def test_the_list_is_bounded(self) -> None:
        many = "".join(f"static-triage-gui-{n:03}\t1 min\n" for n in range(100))
        self.assertEqual(len(self.listing(many)), 20)

    def test_absurd_names_are_truncated(self) -> None:
        found = self.listing(f"static-triage-{'x' * 500}\t{'y' * 500}\n")
        self.assertLessEqual(len(found[0]["name"]), 64)
        self.assertLessEqual(len(found[0]["running_for"]), 64)

    def test_blank_and_malformed_lines_are_skipped(self) -> None:
        self.assertEqual(self.listing("\n\n   \nnotours\n"), [])


if __name__ == "__main__":
    unittest.main()
