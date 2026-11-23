import json
import tempfile
import unittest
from pathlib import Path

from static_triage.resource_profiles import PRESETS
from static_triage.settings import (
    MAX_SETTINGS_BYTES,
    clean_settings,
    load_settings,
    save_settings,
    settings_path,
)


class CleaningTests(unittest.TestCase):
    """Settings come from the page, so nothing in them is trusted."""

    def test_anything_that_is_not_an_object_is_dropped(self) -> None:
        for raw in (None, [], "x", 3, True):
            self.assertEqual(clean_settings(raw), {})

    def test_known_keys_survive(self) -> None:
        cleaned = clean_settings({
            "mode": "custom",
            "customBase": "high",
            "customValues": {"cpus": 4, "memory_mib": 6144},
            "resultsDirectory": "/home/g/results",
        })
        self.assertEqual(cleaned["mode"], "custom")
        self.assertEqual(cleaned["customBase"], "high")
        self.assertEqual(cleaned["customValues"], {"cpus": 4, "memory_mib": 6144})
        self.assertEqual(cleaned["resultsDirectory"], "/home/g/results")

    def test_unknown_keys_are_dropped(self) -> None:
        cleaned = clean_settings({"mode": "high", "__proto__": {}, "evil": "x"})
        self.assertEqual(cleaned, {"mode": "high"})

    def test_an_unknown_preset_is_not_stored(self) -> None:
        self.assertNotIn("customBase", clean_settings({"customBase": "turbo"}))
        self.assertNotIn("mode", clean_settings({"mode": "turbo"}))

    def test_every_real_preset_is_accepted(self) -> None:
        for name in PRESETS:
            self.assertEqual(clean_settings({"mode": name})["mode"], name)

    def test_unknown_or_malformed_fields_are_dropped(self) -> None:
        cleaned = clean_settings({"customValues": {
            "cpus": 2, "not_a_field": 9, "memory_mib": "4096",
            "pids_limit": True, "tmp_mib": 1.5,
        }})
        self.assertEqual(cleaned["customValues"], {"cpus": 2})

    def test_values_outside_any_sane_range_are_dropped(self) -> None:
        self.assertEqual(clean_settings({"customValues": {"cpus": -1}}), {})
        self.assertEqual(clean_settings({"customValues": {"cpus": 0}}), {})

    def test_a_custom_profile_that_could_not_run_is_not_kept(self) -> None:
        # Better to forget it than to fail at scan time with a stored profile.
        cleaned = clean_settings({"customBase": "high", "customValues": {"cpus": 999999}})
        self.assertNotIn("customValues", cleaned)
        self.assertEqual(cleaned["customBase"], "high")

    def test_a_huge_values_object_is_ignored(self) -> None:
        cleaned = clean_settings({"customValues": {str(n): 1 for n in range(500)}})
        self.assertNotIn("customValues", cleaned)


class StoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.path = Path(self._temporary.name) / "nested" / "settings.json"

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def test_nothing_stored_reads_as_nothing(self) -> None:
        self.assertEqual(load_settings(self.path), {})

    def test_a_saved_setting_comes_back(self) -> None:
        save_settings({"mode": "custom", "customBase": "high"}, self.path)
        self.assertEqual(
            load_settings(self.path), {"mode": "custom", "customBase": "high"}
        )

    def test_saving_merges_so_one_panel_cannot_wipe_another(self) -> None:
        save_settings({"resultsDirectory": "/home/g/results"}, self.path)
        save_settings({"mode": "custom", "customBase": "high"}, self.path)
        stored = load_settings(self.path)
        self.assertEqual(stored["resultsDirectory"], "/home/g/results")
        self.assertEqual(stored["customBase"], "high")

    def test_merging_can_be_turned_off(self) -> None:
        save_settings({"resultsDirectory": "/home/g/results"}, self.path)
        save_settings({"mode": "high"}, self.path, merge=False)
        self.assertEqual(load_settings(self.path), {"mode": "high"})

    def test_a_corrupt_file_reads_as_nothing_rather_than_raising(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        for broken in ("", "{", "[]", '{"settings": "nope"}', "null"):
            self.path.write_text(broken)
            self.assertEqual(load_settings(self.path), {})

    def test_an_oversized_file_is_ignored(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(" " * (MAX_SETTINGS_BYTES + 1))
        self.assertEqual(load_settings(self.path), {})

    def test_a_symlink_is_not_followed(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        real = self.path.parent / "real.json"
        real.write_text(json.dumps({"settings": {"mode": "high"}}))
        self.path.symlink_to(real)
        self.assertEqual(load_settings(self.path), {})

    def test_the_file_is_valid_json_with_a_version(self) -> None:
        save_settings({"mode": "high"}, self.path)
        stored = json.loads(self.path.read_text())
        self.assertEqual(stored["version"], 1)
        self.assertEqual(stored["settings"]["mode"], "high")

    def test_no_temporary_file_is_left_behind(self) -> None:
        save_settings({"mode": "high"}, self.path)
        leftovers = [p.name for p in self.path.parent.iterdir()
                     if p.name.startswith(".settings-")]
        self.assertEqual(leftovers, [])

    def test_the_default_location_is_under_the_data_directory(self) -> None:
        self.assertEqual(settings_path().name, "settings.json")
        self.assertIn("mantha-ray", str(settings_path()))


if __name__ == "__main__":
    unittest.main()
