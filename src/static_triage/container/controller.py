"""Docker preflight, process lifecycle, stream capture, and cancellation."""

from __future__ import annotations

import shutil
import subprocess
import threading
import time
from dataclasses import replace
from pathlib import Path
from typing import Callable
from uuid import uuid4

from .command import (
    IMAGE_PATTERN,
    DockerScanRequest,
    HostScanError,
    ScanCancelled,
    build_docker_command,
    validate_request,
)
from .. import result_cache
from ..packs.local import has_local, local_root
from ..packs.store import current_install_dir
from ..resource_profiles import (
    ResourceProfile,
    ResourceProfileError,
    check_capacity,
)
from .progress import parse_progress_event, parse_queue_event
from .result import DockerScanResult, parse_scan_output


MAX_CAPTURE_BYTES = 2 * 1024 * 1024


# A stop asks the scan to finish up and write its report (SIGUSR1, handled
# by static_triage.stop_request inside the container).
STOP_SIGNAL_NAME = "USR1"
# Give the scan this long to write its report after a stop request.
STOP_GRACE_SECONDS = 180
# Before this, the Python process may not have installed its handler yet,
# and there is nothing worth saving: a stop becomes a cancel.
STOP_MIN_RUNTIME_SECONDS = 15

# Scan containers are named with this prefix. A scan outlives the process
# that started it, so after a crash one can still be running with nobody
# watching it.
SCAN_NAME_PREFIX = "static-triage-"
MAX_LISTED_SCANS = 20
LIST_TIMEOUT_SECONDS = 10


def _prepare_cache(
    results_directory: Path,
    on_status: Callable[[str], None] | None,
) -> Path | None:
    """Add finished cases to the result cache, then return the cache folder.

    Picks up cases whose window closed before they finished, too.
    """

    try:
        home = result_cache.cache_home()
        home.mkdir(parents=True, exist_ok=True)
        counts = result_cache.ingest_results_directory(
            results_directory.expanduser(), home,
        )
    except OSError:
        return None
    if counts and on_status is not None:
        on_status("Read earlier scans: " + _ingest_summary(counts) + ".")
    return home


def _ingest_summary(counts: result_cache.IngestCounts) -> str:
    parts = []
    if counts.results:
        parts.append(
            f"{counts.results} capa/FLOSS "
            + ("result" if counts.results == 1 else "results")
            + " saved for reuse on identical files"
        )
    if counts.timeouts:
        parts.append(
            f"{counts.timeouts} "
            + ("file" if counts.timeouts == 1 else "files")
            + " that ran out of time noted for a larger limit"
        )
    return " and ".join(parts) if parts else "nothing new"


def _remember_results(
    case_directory: Path,
    on_status: Callable[[str], None] | None,
) -> None:
    try:
        counts = result_cache.ingest_case(case_directory)
    except (OSError, ValueError, UnicodeDecodeError):
        return
    if counts and on_status is not None:
        on_status("Saved for the next scan: " + _ingest_summary(counts) + ".")


class DockerScanController:
    """Run and cancel one hardened Docker scan at a time."""

    def __init__(
        self,
        engine: str = "docker",
        image: str = "static-triage:core",
    ) -> None:
        self.engine = engine
        self.image = image

        self._lock = threading.Lock()

        self._process: (
            subprocess.Popen[str] | None
        ) = None

        self._container_name: (
            str | None
        ) = None

        self._cancel_requested = False
        self._started_at: float | None = None

    def _resolve_engine(self) -> str:
        engine_path = shutil.which(
            self.engine
        )

        if engine_path is None:
            raise HostScanError(
                f"Container engine '{self.engine}' "
                "was not found."
            )

        return engine_path

    def running_scans(self) -> list[dict[str, str]]:
        """Scan containers running now, including ones this process did not
        start.

        A scan survives the window that launched it, so after a crash the
        work carries on with nothing watching. Listing them lets the app say
        so instead of looking idle.
        """

        try:
            engine_path = self._resolve_engine()
            listing = subprocess.run(
                [
                    engine_path,
                    "ps",
                    "--filter",
                    f"name=^{SCAN_NAME_PREFIX}",
                    "--format",
                    "{{.Names}}\t{{.RunningFor}}",
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=LIST_TIMEOUT_SECONDS,
            )
        except (HostScanError, OSError, subprocess.SubprocessError):
            return []

        if listing.returncode != 0:
            return []

        with self._lock:
            ours = self._container_name

        found: list[dict[str, str]] = []
        for line in (listing.stdout or "").splitlines():
            name, _, age = line.partition("\t")
            name = name.strip()
            if not name or name == ours:
                continue
            if not name.startswith(SCAN_NAME_PREFIX):
                continue
            found.append({"name": name[:64], "running_for": age.strip()[:64]})
            if len(found) >= MAX_LISTED_SCANS:
                break
        return found

    def preflight(self) -> str:
        """Confirm Docker and the worker image are available."""

        if not IMAGE_PATTERN.fullmatch(
            self.image
        ):
            raise HostScanError(
                "The configured container image "
                "name is invalid."
            )

        engine_path = self._resolve_engine()

        try:
            version = subprocess.run(
                [
                    engine_path,
                    "version",
                    "--format",
                    "{{.Server.Version}}",
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=15,
            )
        except (
            OSError,
            subprocess.TimeoutExpired,
        ) as exc:
            raise HostScanError(
                "Docker did not respond to its "
                "preflight check."
            ) from exc

        if version.returncode != 0:
            detail = version.stderr.strip()

            raise HostScanError(
                "Docker is installed, but its daemon "
                "is unavailable."
                + (
                    f" {detail}"
                    if detail
                    else ""
                )
            )

        try:
            image = subprocess.run(
                [
                    engine_path,
                    "image",
                    "inspect",
                    self.image,
                ],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
                timeout=15,
            )
        except (
            OSError,
            subprocess.TimeoutExpired,
        ) as exc:
            raise HostScanError(
                "Docker could not inspect the "
                "analysis image."
            ) from exc

        if image.returncode != 0:
            raise HostScanError(
                f"Container image '{self.image}' "
                "is not available. Build it before "
                "starting a scan."
            )

        return (
            version.stdout.strip()
            or "available"
        )

    def docker_capacity(
        self,
    ) -> tuple[float, int] | None:
        """Return Docker's CPU count and memory, or None if unknown.

        Docker Desktop runs containers in a virtual machine that can be
        smaller than the host, so capacity comes from Docker itself.
        """

        engine_path = self._resolve_engine()

        try:
            info = subprocess.run(
                [
                    engine_path,
                    "info",
                    "--format",
                    "{{.NCPU}} {{.MemTotal}}",
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=15,
            )
        except (
            OSError,
            subprocess.TimeoutExpired,
        ):
            return None

        if info.returncode != 0:
            return None

        parts = info.stdout.split()
        if len(parts) != 2:
            return None
        try:
            cpus = float(int(parts[0]))
            memory = int(parts[1])
        except ValueError:
            return None
        if cpus <= 0 or memory <= 0:
            return None
        return cpus, memory

    def check_resources(
        self,
        profile: ResourceProfile,
    ) -> list[str]:
        """Reject profiles Docker cannot satisfy; return warnings."""

        capacity = self.docker_capacity()
        if capacity is None:
            return [
                "Docker did not report its CPU and memory capacity, "
                "so the resource profile could not be checked "
                "against it."
            ]

        cpus, memory = capacity
        try:
            return check_capacity(
                profile,
                cpus_available=cpus,
                memory_bytes_available=memory,
            )
        except ResourceProfileError as exc:
            raise HostScanError(str(exc)) from exc

    def scan(
        self,
        request: DockerScanRequest,
        on_status: (
            Callable[[str], None] | None
        ) = None,
        on_progress: (
            Callable[[str, str, str], None]
            | None
        ) = None,
        on_queue: (
            Callable[[str, int, int, list[dict[str, object]]], None]
            | None
        ) = None,
    ) -> DockerScanResult:
        """Run a scan synchronously in a worker thread."""

        if request.packs_directory is None:
            request = replace(
                request,
                packs_directory=current_install_dir(),
            )
        if request.local_packs_directory is None and has_local():
            request = replace(
                request,
                local_packs_directory=local_root(),
            )
        if request.cache_directory is None:
            request = replace(
                request,
                cache_directory=_prepare_cache(
                    request.results_directory, on_status,
                ),
            )

        validated = validate_request(
            request
        )

        warnings = self.check_resources(
            validated.resource_profile
        )

        engine_path = (
            self._resolve_engine()
        )

        container_name = (
            "static-triage-gui-"
            + uuid4().hex[:12]
        )

        command = build_docker_command(
            validated,
            engine_path,
            container_name,
        )

        with self._lock:
            if (
                self._process is not None
                or self._container_name
                is not None
            ):
                raise HostScanError(
                    "A scan is already running."
                )

            self._cancel_requested = False
            self._container_name = (
                container_name
            )

        if on_status is not None:
            for warning in warnings:
                on_status(warning)
            on_status(
                "Starting the isolated "
                "analysis container..."
            )

        try:
            process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
            )
        except OSError as exc:
            with self._lock:
                self._container_name = None

            raise HostScanError(
                "Docker could not start the "
                "analysis container."
            ) from exc

        with self._lock:
            self._process = process
            self._started_at = time.monotonic()
            cancelled_before_start = (
                self._cancel_requested
            )

        if cancelled_before_start:
            self.cancel()

        stdout_parts: list[str] = []
        stderr_parts: list[str] = []

        capture_lock = threading.Lock()
        captured_bytes = 0
        capture_exceeded = threading.Event()

        def capture(
            destination: list[str],
            text: str,
        ) -> None:
            nonlocal captured_bytes

            size = len(
                text.encode(
                    "utf-8",
                    errors="replace",
                )
            )

            with capture_lock:
                if (
                    captured_bytes + size
                    > MAX_CAPTURE_BYTES
                ):
                    capture_exceeded.set()
                    return

                captured_bytes += size
                destination.append(text)

        def read_stdout() -> None:
            if process.stdout is None:
                return

            try:
                for line in process.stdout:
                    capture(
                        stdout_parts,
                        line,
                    )

                    progress = (
                        parse_progress_event(
                            line
                        )
                    )

                    if (
                        progress is not None
                        and on_progress
                        is not None
                    ):
                        on_progress(*progress)
                    elif on_queue is not None:
                        queued = parse_queue_event(line)
                        if queued is not None:
                            on_queue(*queued)

            except (OSError, ValueError):
                return

        def read_stderr() -> None:
            if process.stderr is None:
                return

            try:
                for line in process.stderr:
                    capture(
                        stderr_parts,
                        line,
                    )

            except (OSError, ValueError):
                return

        stdout_thread = threading.Thread(
            target=read_stdout,
            name="mantha-ray-stdout",
            daemon=True,
        )

        stderr_thread = threading.Thread(
            target=read_stderr,
            name="mantha-ray-stderr",
            daemon=True,
        )

        stdout_thread.start()
        stderr_thread.start()

        timed_out = False

        try:
            process.wait(
                timeout=(
                    validated.timeout_seconds
                )
            )

        except subprocess.TimeoutExpired:
            timed_out = True
            self.cancel()

            if process.poll() is None:
                process.kill()

            process.wait()

        finally:
            stdout_thread.join(
                timeout=5
            )

            stderr_thread.join(
                timeout=5
            )

            with self._lock:
                cancelled = (
                    self._cancel_requested
                )

                self._process = None
                self._container_name = None
                self._started_at = None

        stdout = "".join(stdout_parts)
        stderr = "".join(stderr_parts)

        if timed_out:
            raise HostScanError(
                "The scan exceeded its host-side "
                "time limit."
            )

        if cancelled:
            raise ScanCancelled(
                "The scan was cancelled."
            )

        if capture_exceeded.is_set():
            raise HostScanError(
                "The container produced more output "
                "than the host limit."
            )

        if (
            process.returncode == 2
            and "--resource-profile" in stderr
            and "unrecognized arguments" in stderr
        ):
            raise HostScanError(
                "The analysis image is older than this version "
                "of Mantha Ray. Run ./scripts/setup.sh to "
                "rebuild it."
            )

        if process.returncode != 0:
            detail = (
                stderr.strip()
                or stdout.strip()
            )

            if len(detail) > 500:
                detail = detail[-500:]

            raise HostScanError(
                "The analysis container exited "
                f"with code {process.returncode}."
                + (
                    f" {detail}"
                    if detail
                    else ""
                )
            )

        if on_status is not None:
            on_status(
                "Analysis complete; "
                "loading the report..."
            )

        result = parse_scan_output(
            stdout,
            stderr,
            validated.results_directory,
        )
        _remember_results(result.case_directory, on_status)
        return result

    def stop(self) -> str:
        """Ask the running scan to stop and still write its report.

        Returns "stopping" when the request was sent, or "cancelled" when
        the scan had barely started (nothing worth saving) or the request
        couldn't be delivered, in which case it was cancelled instead. If
        the container hasn't finished within STOP_GRACE_SECONDS, it is
        cancelled so a stuck scan can't hold the machine.
        """

        with self._lock:
            process = self._process
            container_name = self._container_name
            started_at = self._started_at

        if (
            process is None
            or container_name is None
            or started_at is None
            or time.monotonic() - started_at < STOP_MIN_RUNTIME_SECONDS
        ):
            self.cancel()
            return "cancelled"

        try:
            delivered = subprocess.run(
                [
                    self._resolve_engine(),
                    "kill",
                    "--signal",
                    STOP_SIGNAL_NAME,
                    container_name,
                ],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
            ).returncode == 0
        except (HostScanError, OSError, subprocess.TimeoutExpired):
            delivered = False

        if not delivered:
            self.cancel()
            return "cancelled"

        def watchdog() -> None:
            try:
                process.wait(timeout=STOP_GRACE_SECONDS)
            except subprocess.TimeoutExpired:
                self.cancel()

        threading.Thread(
            target=watchdog,
            name="mantha-ray-stop-watchdog",
            daemon=True,
        ).start()
        return "stopping"

    def cancel(self) -> None:
        """Request cancellation of the active container."""

        with self._lock:
            process = self._process
            container_name = (
                self._container_name
            )

            self._cancel_requested = True

        if (
            process is None
            or container_name is None
        ):
            return

        try:
            engine_path = (
                self._resolve_engine()
            )

            subprocess.run(
                [
                    engine_path,
                    "stop",
                    "--time",
                    "5",
                    container_name,
                ],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
            )

        except (
            HostScanError,
            OSError,
            subprocess.TimeoutExpired,
        ):
            pass

        if process.poll() is None:
            process.terminate()