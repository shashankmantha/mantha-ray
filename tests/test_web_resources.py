from __future__ import annotations

import tempfile
import time
import unittest
from unittest import mock
from pathlib import Path

from static_triage import settings
from static_triage.host_scan import HostScanError
from static_triage.resource_profiles import PRESETS, resolve_profile
from static_triage.web.state import ACTIVE_STATES, WebScanState
from static_triage.web_service import ScanService

try:  # The HTTP tests need the web extra plus httpx.
    from fastapi.testclient import TestClient

    from static_triage.web_api import create_app
except (ImportError, RuntimeError):  # pragma: no cover - extras missing
    TestClient = None

GIB = 1024**3
TOKEN = "test-token"
ORIGIN = "http://127.0.0.1:8765"


class RecordingController:
    """Captures the request a scan was started with."""

    image = "static-triage:core"

    def __init__(self, capacity=(8.0, 16 * GIB)) -> None:
        self.capacity = capacity
        self.requests = []

    def preflight(self) -> str:
        return "test"

    def docker_capacity(self):
        if isinstance(self.capacity, Exception):
            raise self.capacity
        return self.capacity

    def scan(self, request, on_status=None, on_progress=None, on_queue=None):
        self.requests.append(request)
        raise HostScanError("stop here")

    def cancel(self) -> None:
        pass


class LegacyController:
    """A controller without docker_capacity, like the test fakes."""

    image = "static-triage:core"

    def preflight(self) -> str:
        return "test"


def _wait(service, scan_id):
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        state = service.get(scan_id)
        if state["state"] in {"completed", "failed", "cancelled"}:
            return state
        time.sleep(0.01)
    raise AssertionError("scan did not finish")


class ServiceResourceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        base = Path(self.temporary.name)
        self.source = base / "source"
        self.results = base / "results"
        self.source.mkdir()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_default_start_uses_balanced(self) -> None:
        controller = RecordingController()
        service = ScanService(controller)
        state = service.start(str(self.source), str(self.results))
        _wait(service, state["scan_id"])
        self.assertEqual(
            controller.requests[0].resource_profile,
            resolve_profile("balanced"),
        )
        self.assertEqual(state["resource_profile"]["name"], "balanced")

    def test_preset_and_overrides_reach_the_controller(self) -> None:
        controller = RecordingController()
        service = ScanService(controller)
        state = service.start(
            str(self.source),
            str(self.results),
            "high",
            {"capa_file_timeout_seconds": 150},
        )
        _wait(service, state["scan_id"])
        profile = controller.requests[0].resource_profile
        self.assertEqual(profile.name, "custom")
        self.assertEqual(profile.base, "high")
        self.assertEqual(profile.capa_file_timeout_seconds, 150)
        self.assertEqual(
            state["resource_profile"]["changed"],
            {"capa_file_timeout_seconds": 150},
        )

    def test_invalid_selection_rejected_before_scanning(self) -> None:
        controller = RecordingController()
        service = ScanService(controller)
        for name, overrides in (
            ("turbo", None),
            ("balanced", {"privileged": 1}),
            ("balanced", {"cpus": "4"}),
            ("balanced", {"memory_mib": True}),
            ("balanced", {f"k{i}": 1 for i in range(100)}),
        ):
            with self.subTest(name=name, overrides=overrides):
                with self.assertRaises(HostScanError):
                    service.start(
                        str(self.source),
                        str(self.results),
                        name,
                        overrides,
                    )
        self.assertEqual(controller.requests, [])

    def test_resource_options(self) -> None:
        options = ScanService(RecordingController()).resource_options()
        self.assertEqual(options["catalog"]["default"], "balanced")
        self.assertEqual(
            set(options["catalog"]["presets"]),
            set(PRESETS),
        )
        self.assertEqual(
            options["capacity"],
            {"cpus": 8.0, "memory_bytes": 16 * GIB},
        )

    def test_capacity_unknown_is_none(self) -> None:
        for controller in (
            LegacyController(),
            RecordingController(capacity=None),
            RecordingController(capacity=HostScanError("no docker")),
        ):
            with self.subTest(controller=controller):
                self.assertIsNone(
                    ScanService(controller).resource_options()["capacity"]
                )

    def test_validate_ok_with_summary(self) -> None:
        result = ScanService(RecordingController()).validate_resources(
            "balanced",
            {"cpus": 3},
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["profile"]["name"], "custom")
        self.assertEqual(result["profile"]["changed"], {"cpus": 3})
        self.assertEqual(result["problems"], [])

    def test_validate_reports_problems_by_field(self) -> None:
        result = ScanService(RecordingController()).validate_resources(
            "balanced",
            {"tmp_mib": 4096},
        )
        self.assertFalse(result["ok"])
        self.assertEqual(
            [problem["field"] for problem in result["problems"]],
            ["tmp_mib"],
        )

    def test_validate_checks_docker_capacity(self) -> None:
        small = ScanService(RecordingController(capacity=(2.0, 6 * GIB)))
        result = small.validate_resources("high")
        self.assertFalse(result["ok"])
        self.assertEqual(
            {problem["field"] for problem in result["problems"]},
            {"cpus", "memory_mib"},
        )

        tight = ScanService(RecordingController(capacity=(8.0, 5 * GIB)))
        result = tight.validate_resources("balanced")
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["warnings"]), 1)

    def test_validate_warns_when_capacity_unknown(self) -> None:
        result = ScanService(LegacyController()).validate_resources()
        self.assertTrue(result["ok"])
        self.assertIn("could not be checked", result["warnings"][0])


@unittest.skipIf(
    TestClient is None,
    "fastapi and httpx are required for API tests",
)
class ApiResourceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        static = self.base / "static"
        static.mkdir()
        (static / "index.html").write_text("<!doctype html>")
        self.controller = RecordingController()
        self.service = ScanService(self.controller)
        app = create_app(self.service, TOKEN, static, ORIGIN)
        self.client = TestClient(app, base_url="http://127.0.0.1")
        response = self.client.post(
            "/api/session",
            headers={"X-Mantha-Ray-Token": TOKEN, "Origin": ORIGIN},
        )
        self.assertEqual(response.status_code, 200)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_settings_start_empty_and_survive_a_round_trip(self) -> None:
        store = self.base / "settings.json"
        with mock.patch(
            "static_triage.web_api.load_settings",
            lambda: settings.load_settings(store),
        ), mock.patch(
            "static_triage.web_api.save_settings",
            lambda values: settings.save_settings(values, store),
        ):
            self.assertEqual(self.client.get("/api/settings").json()["settings"], {})

            written = self.client.put(
                "/api/settings",
                json={"settings": {"mode": "custom", "customBase": "high"}},
            )
            self.assertEqual(written.status_code, 200)
            self.assertEqual(written.json()["settings"]["customBase"], "high")

            # A second panel saving its own key must not wipe the first.
            self.client.put(
                "/api/settings",
                json={"settings": {"resultsDirectory": "/home/g/results"}},
            )
            stored = self.client.get("/api/settings").json()["settings"]
            self.assertEqual(stored["customBase"], "high")
            self.assertEqual(stored["resultsDirectory"], "/home/g/results")

    def test_settings_reject_junk_without_failing(self) -> None:
        store = self.base / "settings.json"
        with mock.patch(
            "static_triage.web_api.save_settings",
            lambda values: settings.save_settings(values, store),
        ):
            response = self.client.put(
                "/api/settings",
                json={"settings": {"mode": "turbo", "evil": "x", "customBase": "high"}},
            )
            self.assertEqual(response.status_code, 200)
            kept = response.json()["settings"]
            self.assertEqual(kept, {"customBase": "high"})

    def test_settings_need_a_session(self) -> None:
        app = create_app(self.service, TOKEN, self.base / "static", ORIGIN)
        with TestClient(app, base_url="http://127.0.0.1") as fresh:
            self.assertEqual(fresh.get("/api/settings").status_code, 401)

    def test_config_includes_resource_options(self) -> None:
        body = self.client.get("/api/config").json()
        self.assertIn("default_results_directory", body)
        options = body["resource_profiles"]
        self.assertEqual(options["catalog"]["default"], "balanced")
        self.assertIn("cpus", options["catalog"]["fields"])

    def test_validate_endpoint(self) -> None:
        response = self.client.post(
            "/api/resource-profiles/validate",
            json={
                "resource_profile": "balanced",
                "resource_overrides": {"host_timeout_seconds": 3600},
            },
        )
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertFalse(body["ok"])
        self.assertEqual(
            body["problems"][0]["field"],
            "host_timeout_seconds",
        )

    def test_validate_does_not_coerce_types(self) -> None:
        body = self.client.post(
            "/api/resource-profiles/validate",
            json={
                "resource_profile": "balanced",
                "resource_overrides": {"cpus": "4", "memory_mib": True},
            },
        ).json()
        self.assertFalse(body["ok"])
        self.assertEqual(
            {problem["field"] for problem in body["problems"]},
            {"cpus", "memory_mib"},
        )

    def test_validate_requires_session(self) -> None:
        fresh = TestClient(self.client.app, base_url="http://127.0.0.1")
        response = fresh.post("/api/resource-profiles/validate", json={})
        self.assertEqual(response.status_code, 401)

    def test_start_with_invalid_profile_is_400(self) -> None:
        source = self.base / "source"
        source.mkdir()
        response = self.client.post(
            "/api/scans",
            json={
                "source_directory": str(source),
                "results_directory": str(self.base / "results"),
                "resource_profile": "turbo",
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("Invalid resource settings", response.json()["detail"])
        self.assertEqual(self.controller.requests, [])

    def test_start_without_profile_still_works(self) -> None:
        source = self.base / "source"
        source.mkdir()
        response = self.client.post(
            "/api/scans",
            json={
                "source_directory": str(source),
                "results_directory": str(self.base / "results"),
            },
        )
        self.assertEqual(response.status_code, 202)
        _wait(self.service, response.json()["scan_id"])
        self.assertEqual(
            self.controller.requests[0].resource_profile.name,
            "balanced",
        )

    def test_start_with_custom_profile(self) -> None:
        source = self.base / "source"
        source.mkdir()
        response = self.client.post(
            "/api/scans",
            json={
                "source_directory": str(source),
                "results_directory": str(self.base / "results"),
                "resource_profile": "constrained",
                "resource_overrides": {"cpus": 1.5},
            },
        )
        self.assertEqual(response.status_code, 202)
        _wait(self.service, response.json()["scan_id"])
        profile = self.controller.requests[0].resource_profile
        self.assertEqual((profile.name, profile.base, profile.cpus),
                         ("custom", "constrained", 1.5))


if __name__ == "__main__":
    unittest.main()

@unittest.skipIf(
    TestClient is None,
    "fastapi and httpx are required for API tests",
)
class ActiveScanTests(unittest.TestCase):
    """A page that did not start a scan must still be able to find it."""

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        static = self.base / "static"
        static.mkdir()
        (static / "index.html").write_text("<!doctype html>")
        self.controller = RecordingController()
        self.service = ScanService(self.controller)
        app = create_app(self.service, TOKEN, static, ORIGIN)
        self.client = TestClient(app, base_url="http://127.0.0.1")
        self.client.post(
            "/api/session",
            headers={"X-Mantha-Ray-Token": TOKEN, "Origin": ORIGIN},
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def active(self) -> dict | None:
        response = self.client.get("/api/scans/active")
        self.assertEqual(response.status_code, 200)
        return response.json()["scan"]

    def test_nothing_running_reports_nothing(self) -> None:
        self.assertIsNone(self.active())

    def test_the_route_is_not_mistaken_for_a_scan_id(self) -> None:
        # "active" must match the route, not be captured as {scan_id}.
        self.assertEqual(
            self.client.get("/api/scans/scan-doesnotexist").status_code, 404
        )
        self.assertEqual(self.client.get("/api/scans/active").status_code, 200)

    def test_a_running_scan_is_reported_with_what_a_page_needs(self) -> None:
        state = WebScanState(
            scan_id="scan-abc123",
            source_directory="/home/g/games/DontStarve",
            results_directory="/home/g/results",
            state="running",
        )
        runtime = self.service._runtime
        with runtime._lock:
            runtime._scans[state.scan_id] = state
            runtime._active_scan_id = state.scan_id

        found = self.active()
        assert found is not None
        self.assertEqual(found["scan_id"], "scan-abc123")
        self.assertEqual(found["state"], "running")
        # Everything needed to rebuild the session in the page.
        self.assertEqual(found["source_directory"], "/home/g/games/DontStarve")
        self.assertEqual(found["results_directory"], "/home/g/results")
        self.assertIn("created_at", found)

    def test_a_finished_scan_is_not_offered_for_reconnection(self) -> None:
        runtime = self.service._runtime
        for finished in ("completed", "failed", "cancelled"):
            state = WebScanState(
                scan_id=f"scan-{finished}",
                source_directory="/src",
                results_directory="/out",
                state=finished,
            )
            with runtime._lock:
                runtime._scans[state.scan_id] = state
                runtime._active_scan_id = state.scan_id
            self.assertIsNone(self.active(), finished)

    def test_every_active_state_is_offered(self) -> None:
        runtime = self.service._runtime
        for name in sorted(ACTIVE_STATES):
            state = WebScanState(
                scan_id=f"scan-{name}",
                source_directory="/src",
                results_directory="/out",
                state=name,
            )
            with runtime._lock:
                runtime._scans[state.scan_id] = state
                runtime._active_scan_id = state.scan_id
            found = self.active()
            assert found is not None, name
            self.assertEqual(found["state"], name)

    def test_the_full_event_log_comes_back_not_just_new_events(self) -> None:
        # A reconnecting page has nothing, so it must receive everything
        # the server still holds.
        state = WebScanState(
            scan_id="scan-events",
            source_directory="/src",
            results_directory="/out",
            state="running",
        )
        for number in range(5):
            state.add_event(state.created_at, f"message {number}")
        runtime = self.service._runtime
        with runtime._lock:
            runtime._scans[state.scan_id] = state
            runtime._active_scan_id = state.scan_id

        found = self.active()
        assert found is not None
        self.assertEqual(len(found["events"]), 5)
        self.assertEqual(found["events"][0]["message"], "message 0")

    def test_it_needs_a_session(self) -> None:
        app = create_app(self.service, TOKEN, self.base / "static", ORIGIN)
        with TestClient(app, base_url="http://127.0.0.1") as fresh:
            self.assertEqual(fresh.get("/api/scans/active").status_code, 401)


@unittest.skipIf(
    TestClient is None,
    "fastapi and httpx are required for API tests",
)
class UnwatchedScanTests(unittest.TestCase):
    """A scan outlives the window, so one can be running with nobody watching."""

    class Controller(RecordingController):
        def __init__(self, scans=(), raises=None) -> None:
            super().__init__()
            self._scans = list(scans)
            self._raises = raises

        def running_scans(self):
            if self._raises is not None:
                raise self._raises
            return self._scans

    def build(self, controller) -> TestClient:
        base = Path(self.temporary.name)
        static = base / "static"
        static.mkdir(exist_ok=True)
        (static / "index.html").write_text("<!doctype html>")
        self.service = ScanService(controller)
        client = TestClient(
            create_app(self.service, TOKEN, static, ORIGIN),
            base_url="http://127.0.0.1",
        )
        client.post(
            "/api/session",
            headers={"X-Mantha-Ray-Token": TOKEN, "Origin": ORIGIN},
        )
        return client

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_an_orphaned_container_is_reported(self) -> None:
        client = self.build(self.Controller([
            {"name": "static-triage-gui-abc123", "running_for": "2 hours ago"},
        ]))
        body = client.get("/api/scans/active").json()
        self.assertIsNone(body["scan"])
        self.assertEqual(body["unwatched"][0]["name"], "static-triage-gui-abc123")

    def test_nothing_running_reports_an_empty_list(self) -> None:
        client = self.build(self.Controller([]))
        self.assertEqual(client.get("/api/scans/active").json()["unwatched"], [])

    def test_a_followed_scan_suppresses_the_orphan_list(self) -> None:
        # The scan this page can rejoin is the one to show; listing it twice
        # would read as two scans running.
        client = self.build(self.Controller([
            {"name": "static-triage-gui-abc123", "running_for": "1 hour ago"},
        ]))
        state = WebScanState(
            scan_id="scan-live",
            source_directory="/src",
            results_directory="/out",
            state="running",
        )
        runtime = self.service._runtime
        with runtime._lock:
            runtime._scans[state.scan_id] = state
            runtime._active_scan_id = state.scan_id
        body = client.get("/api/scans/active").json()
        self.assertEqual(body["scan"]["scan_id"], "scan-live")
        self.assertEqual(body["unwatched"], [])

    def test_a_broken_engine_does_not_fail_the_request(self) -> None:
        # Docker missing or wedged must not stop the page from loading.
        client = self.build(self.Controller(raises=OSError("no docker")))
        response = client.get("/api/scans/active")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["unwatched"], [])

    def test_a_controller_without_the_probe_is_tolerated(self) -> None:
        client = self.build(RecordingController())
        self.assertEqual(client.get("/api/scans/active").json()["unwatched"], [])
