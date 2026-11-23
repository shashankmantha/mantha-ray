"""Authenticated loopback API for the Mantha Ray web interface."""



import asyncio
import hmac
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import (
    Cookie,
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import (
    TrustedHostMiddleware,
)

from .desktop_dialogs import (
    choose_directory,
    open_directory,
)
from .host_scan import HostScanError
from .settings import load_settings, save_settings
from .web_service import ScanService


_COOKIE_NAME = "mantha_ray_session"


class DirectoryDialogRequest(BaseModel):
    purpose: Literal["source", "results"]

    current_path: str | None = Field(
        default=None,
        max_length=4096,
    )


class StoredSettings(BaseModel):
    # Raw JSON again: the settings module does the checking, so Pydantic
    # must not quietly coerce anything on the way in.
    settings: dict[str, Any] = Field(default_factory=dict)


class ResourceSelection(BaseModel):
    # Values stay as raw JSON (Any) so the server's own strict checks
    # see them unmodified; Pydantic would otherwise coerce "2" or true
    # into numbers before they could be rejected.
    resource_profile: str | None = Field(
        default=None,
        max_length=32,
    )

    resource_overrides: dict[str, Any] | None = None


class ScanStartRequest(ResourceSelection):
    source_directory: str = Field(
        min_length=1,
        max_length=4096,
    )

    results_directory: str = Field(
        min_length=1,
        max_length=4096,
    )


class LocalRulesRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=255)
    # The .yar file's text; the same limit as one rule file in a pack.
    content: str = Field(min_length=1, max_length=8 * 1024 * 1024)
    severity: Literal["info", "suspicious", "threat"] = "suspicious"


class CaseHistoryRequest(BaseModel):
    results_directory: str = Field(
        min_length=1,
        max_length=4096,
    )


def create_app(
    service: ScanService,
    session_token: str,
    static_directory: Path,
    allowed_origin: str,
) -> FastAPI:
    """Build the authenticated loopback application."""

    app = FastAPI(
        title="Mantha Ray Local API",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=[
            "127.0.0.1",
            "localhost",
        ],
    )

    @app.middleware("http")
    async def secure_headers(
        request: Request,
        call_next,
    ) -> Response:
        response = await call_next(request)

        response.headers[
            "Content-Security-Policy"
        ] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "base-uri 'none'; "
            "frame-ancestors 'none'"
        )

        response.headers[
            "Referrer-Policy"
        ] = "no-referrer"

        response.headers[
            "X-Content-Type-Options"
        ] = "nosniff"

        response.headers[
            "X-Frame-Options"
        ] = "DENY"

        response.headers[
            "Cache-Control"
        ] = "no-store"

        return response

    def check_origin(
        request: Request,
    ) -> None:
        origin = request.headers.get("origin")

        if (
            origin is not None
            and origin != allowed_origin
        ):
            raise HTTPException(
                status_code=(
                    status.HTTP_403_FORBIDDEN
                ),
                detail=(
                    "Request origin was rejected."
                ),
            )

    def require_session(
        request: Request,
        session_cookie: Annotated[
            str | None,
            Cookie(alias=_COOKIE_NAME),
        ] = None,
    ) -> None:
        check_origin(request)

        if (
            session_cookie is None
            or not hmac.compare_digest(
                session_cookie,
                session_token,
            )
        ):
            raise HTTPException(
                status_code=(
                    status.HTTP_401_UNAUTHORIZED
                ),
                detail=(
                    "A valid local session is required."
                ),
            )

    def api_error(
        exc: HostScanError,
    ) -> HTTPException:
        if "already running" in str(exc):
            code = status.HTTP_409_CONFLICT
        else:
            code = status.HTTP_400_BAD_REQUEST

        return HTTPException(
            status_code=code,
            detail=str(exc),
        )

    @app.post("/api/session")
    async def establish_session(
        request: Request,
        response: Response,
        token: Annotated[
            str | None,
            Header(
                alias="X-Mantha-Ray-Token"
            ),
        ] = None,
    ) -> dict[str, bool]:
        check_origin(request)

        if (
            token is None
            or not hmac.compare_digest(
                token,
                session_token,
            )
        ):
            raise HTTPException(
                status_code=(
                    status.HTTP_401_UNAUTHORIZED
                ),
                detail=(
                    "The launch token is invalid."
                ),
            )

        response.set_cookie(
            key=_COOKIE_NAME,
            value=session_token,
            httponly=True,
            secure=False,
            samesite="strict",
            path="/",
        )

        return {
            "ok": True,
        }

    @app.get("/api/health")
    async def health(
        _: Annotated[
            None,
            Depends(require_session),
        ],
    ) -> dict[str, object]:
        try:
            version = await asyncio.to_thread(
                service.controller.preflight
            )

        except HostScanError as exc:
            return {
                "ok": False,
                "error": str(exc),
                "image": (
                    service.controller.image
                ),
            }

        return {
            "ok": True,
            "docker_version": version,
            "image": service.controller.image,
        }

    @app.get("/api/config")
    async def configuration(
        _: Annotated[
            None,
            Depends(require_session),
        ],
    ) -> dict[str, object]:
        resource_options = await asyncio.to_thread(
            service.resource_options
        )

        return {
            "application_name": "Mantha Ray",
            "default_results_directory": str(
                Path.home()
                / "mantha-ray-results"
            ),
            "resource_profiles": resource_options,
        }

    # The window runs the page in private mode, so its own storage does not
    # survive being closed. Settings the user expects to stick live here.
    @app.get("/api/settings")
    async def read_settings(
        _: Annotated[
            None,
            Depends(require_session),
        ],
    ) -> dict[str, object]:
        return {
            "settings": await asyncio.to_thread(load_settings),
        }

    @app.put("/api/settings")
    async def write_settings(
        payload: StoredSettings,
        _: Annotated[
            None,
            Depends(require_session),
        ],
    ) -> dict[str, object]:
        try:
            kept = await asyncio.to_thread(save_settings, payload.settings)
        except ValueError as exc:
            raise api_error(HostScanError(str(exc))) from exc
        return {"settings": kept}

    @app.post("/api/resource-profiles/validate")
    async def validate_resource_profile(
        payload: ResourceSelection,
        _: Annotated[
            None,
            Depends(require_session),
        ],
    ) -> dict[str, object]:
        return await asyncio.to_thread(
            service.validate_resources,
            payload.resource_profile,
            payload.resource_overrides,
        )

    @app.get("/api/packs")
    async def rule_packs(
        _: Annotated[
            None,
            Depends(require_session),
        ],
    ) -> dict[str, object]:
        return await asyncio.to_thread(service.rule_packs)

    @app.post("/api/packs/local")
    async def add_local_rules(
        payload: LocalRulesRequest,
        _: Annotated[
            None,
            Depends(require_session),
        ],
    ) -> dict[str, object]:
        try:
            return await asyncio.to_thread(
                service.add_local_rules,
                payload.filename,
                payload.content,
                payload.severity,
            )
        except HostScanError as exc:
            raise api_error(exc) from exc

    @app.post("/api/packs/update")
    async def update_rule_packs(
        _: Annotated[
            None,
            Depends(require_session),
        ],
    ) -> dict[str, object]:
        try:
            return await asyncio.to_thread(service.update_rule_packs)
        except HostScanError as exc:
            raise api_error(exc) from exc

    @app.delete("/api/packs/local/{name}")
    async def remove_local_rules(
        name: str,
        _: Annotated[
            None,
            Depends(require_session),
        ],
    ) -> dict[str, object]:
        try:
            return await asyncio.to_thread(
                service.remove_local_rules,
                name,
            )
        except HostScanError as exc:
            raise api_error(exc) from exc

    @app.post("/api/dialogs/directory")
    async def directory_dialog(
        payload: DirectoryDialogRequest,
        _: Annotated[
            None,
            Depends(require_session),
        ],
    ) -> dict[str, str | None]:
        try:
            selected = await asyncio.to_thread(
                choose_directory,
                payload.purpose,
                payload.current_path,
            )

        except HostScanError as exc:
            raise api_error(exc) from exc

        return {
            "path": selected,
        }

    @app.post(
        "/api/scans",
        status_code=status.HTTP_202_ACCEPTED,
    )
    async def start_scan(
        payload: ScanStartRequest,
        _: Annotated[
            None,
            Depends(require_session),
        ],
    ) -> dict[str, object]:
        try:
            return await asyncio.to_thread(
                service.start,
                payload.source_directory,
                payload.results_directory,
                payload.resource_profile,
                payload.resource_overrides,
            )

        except HostScanError as exc:
            raise api_error(exc) from exc

    # Declared before /api/scans/{scan_id} so "active" is matched as a
    # route rather than captured as a scan id.
    @app.get("/api/scans/active")
    async def active_scan(
        _: Annotated[
            None,
            Depends(require_session),
        ],
    ) -> dict[str, object]:
        scan = await asyncio.to_thread(service.active_scan)
        # Only worth looking when nothing here is already following a scan.
        unwatched = (
            []
            if scan is not None
            else await asyncio.to_thread(service.unwatched_scans)
        )
        return {"scan": scan, "unwatched": unwatched}

    @app.get("/api/scans/{scan_id}")
    async def scan_status(
        scan_id: str,
        _: Annotated[
            None,
            Depends(require_session),
        ],
        since: Annotated[int | None, Query(ge=0)] = None,
        queues_since: Annotated[int | None, Query(ge=0)] = None,
    ) -> dict[str, object]:
        try:
            return service.get(scan_id, since, queues_since)

        except HostScanError as exc:
            raise HTTPException(
                status_code=(
                    status.HTTP_404_NOT_FOUND
                ),
                detail=str(exc),
            ) from exc

    @app.post("/api/scans/{scan_id}/stop")
    async def stop_scan(
        scan_id: str,
        _: Annotated[
            None,
            Depends(require_session),
        ],
    ) -> dict[str, object]:
        try:
            return await asyncio.to_thread(
                service.stop,
                scan_id,
            )

        except HostScanError as exc:
            raise api_error(exc) from exc

    @app.delete("/api/scans/{scan_id}")
    async def cancel_scan(
        scan_id: str,
        _: Annotated[
            None,
            Depends(require_session),
        ],
    ) -> dict[str, object]:
        try:
            return await asyncio.to_thread(
                service.cancel,
                scan_id,
            )

        except HostScanError as exc:
            raise api_error(exc) from exc

    @app.post(
        "/api/scans/{scan_id}/open-folder"
    )
    async def open_case_folder(
        scan_id: str,
        _: Annotated[
            None,
            Depends(require_session),
        ],
    ) -> dict[str, bool]:
        try:
            case_directory = (
                service.case_directory(scan_id)
            )

            await asyncio.to_thread(
                open_directory,
                case_directory,
            )

        except HostScanError as exc:
            raise api_error(exc) from exc

        return {
            "ok": True,
        }

    @app.post("/api/cases")
    async def list_saved_cases(
        payload: CaseHistoryRequest,
        _: Annotated[
            None,
            Depends(require_session),
        ],
    ) -> dict[str, object]:
        try:
            return await asyncio.to_thread(
                service.list_cases,
                payload.results_directory,
            )

        except HostScanError as exc:
            raise api_error(exc) from exc

    @app.post("/api/cases/{case_id}")
    async def load_saved_case(
        case_id: str,
        payload: CaseHistoryRequest,
        _: Annotated[
            None,
            Depends(require_session),
        ],
    ) -> dict[str, object]:
        try:
            return await asyncio.to_thread(
                service.load_case,
                payload.results_directory,
                case_id,
            )

        except HostScanError as exc:
            raise api_error(exc) from exc

    @app.post(
        "/api/cases/{case_id}/open-folder"
    )
    async def open_saved_case_folder(
        case_id: str,
        payload: CaseHistoryRequest,
        _: Annotated[
            None,
            Depends(require_session),
        ],
    ) -> dict[str, bool]:
        try:
            case_directory = await asyncio.to_thread(
                service.saved_case_directory,
                payload.results_directory,
                case_id,
            )

            await asyncio.to_thread(
                open_directory,
                case_directory,
            )

        except HostScanError as exc:
            raise api_error(exc) from exc

        return {
            "ok": True,
        }

    app.mount(
        "/",
        StaticFiles(
            directory=static_directory,
            html=True,
        ),
        name="frontend",
    )

    return app