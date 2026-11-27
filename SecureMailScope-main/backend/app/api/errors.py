"""Structured error responses with stable machine-readable codes."""

from __future__ import annotations

from fastapi import Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.analysis.errors import AnalysisError
from app.utils.storage import UploadRejected


class ApiError(Exception):
    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        detail: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.detail = detail


def not_found(resource: str, identifier: str) -> ApiError:
    return ApiError(
        status.HTTP_404_NOT_FOUND,
        "not_found",
        f"{resource} not found",
        f"no {resource.lower()} with id '{identifier}'",
    )


def _payload(code: str, message: str, detail: str | None) -> dict:
    return {"error": {"code": code, "message": message, "detail": detail}}


def register_exception_handlers(app) -> None:
    @app.exception_handler(ApiError)
    async def _api_error(_: Request, exc: ApiError):
        return JSONResponse(
            status_code=exc.status_code, content=_payload(exc.code, exc.message, exc.detail)
        )

    @app.exception_handler(UploadRejected)
    async def _upload_rejected(_: Request, exc: UploadRejected):
        code = 413 if exc.code == "file_too_large" else 400
        return JSONResponse(status_code=code, content=_payload(exc.code, exc.message, exc.detail))

    @app.exception_handler(AnalysisError)
    async def _analysis_error(_: Request, exc: AnalysisError):
        return JSONResponse(
            status_code=422,
            content=_payload(exc.code, exc.message, exc.detail),
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_error(_: Request, exc: RequestValidationError):
        return JSONResponse(
            status_code=422,
            content=_payload(
                "validation_error", "Request parameters failed validation", str(exc.errors())
            ),
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(_: Request, exc: StarletteHTTPException):
        return JSONResponse(
            status_code=exc.status_code,
            content=_payload("http_error", str(exc.detail), None),
        )
