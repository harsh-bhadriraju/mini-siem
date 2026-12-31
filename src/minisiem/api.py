"""Web API and dashboard."""
import os
import secrets
import threading
from collections.abc import Awaitable, Callable
from importlib.resources import files
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .parsers import ParseError, parse_log
from .report import markdown
from .rules import RuleSet
from .store import Store, StoreError

MAX_UPLOAD = 20_000_000
BIGGEST_ID = 2**63 - 1  # SQLite cannot store larger numbers
HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


class Triage(BaseModel):
    status: str = Field(max_length=20)
    verdict: str = Field(default="", max_length=20)


class Note(BaseModel):
    text: str = Field(min_length=1, max_length=2000)


def create_app(store: Store, rules: RuleSet, password: str | None = None) -> FastAPI:
    basic = HTTPBasic(auto_error=False)

    def analyst(credentials: Annotated[HTTPBasicCredentials | None, Depends(basic)]) -> str:
        """Without a password the server only accepts local connections (see cli.py)."""
        if password is None:
            return "analyst"
        given = credentials.password if credentials else ""
        if not secrets.compare_digest(given.encode(), password.encode()):
            raise HTTPException(401, "Password needed", {"WWW-Authenticate": "Basic"})
        return (credentials.username if credentials else "")[:50] or "analyst"

    app = FastAPI(title="Mini-SIEM", dependencies=[Depends(analyst)], docs_url=None, redoc_url=None, openapi_url=None)
    extra = [h.strip() for h in os.environ.get("MINISIEM_ALLOWED_HOSTS", "").split(",") if h.strip()]
    # Refusing unknown host names stops DNS rebinding attacks from other websites.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "[::1]", *extra])
    one_at_a_time = threading.Lock()
    static = Path(str(files("minisiem"))) / "static"

    @app.middleware("http")
    async def protect(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        # Other websites cannot add this header without permission, which stops CSRF.
        if request.method not in ("GET", "HEAD") and request.headers.get("x-minisiem") != "1":
            response: Response = PlainTextResponse("Missing X-MiniSIEM header", 403)
        else:
            response = await call_next(request)
        response.headers.update(HEADERS)
        return response

    def get_incident(incident_id: int) -> dict[str, Any]:
        found = store.incident(incident_id) if 0 < incident_id <= BIGGEST_ID else None
        if found is None:
            raise HTTPException(404, "Incident not found")
        return found

    @app.get("/api/stats")
    def stats() -> dict[str, Any]:
        return store.stats()

    @app.get("/api/events")
    def events(
        q: Annotated[str, Query(max_length=200)] = "", source: str = "", host: str = "", action: str = "", outcome: str = "",
        user: str = "", src_ip: str = "", start: float | None = None, end: float | None = None,
        limit: Annotated[int, Query(ge=1, le=500)] = 50, offset: Annotated[int, Query(ge=0, le=10**9)] = 0,
    ) -> dict[str, Any]:
        total, rows = store.search(q, start, end, limit, offset, source=source, host=host, action=action, outcome=outcome,
                                   user=user, src_ip=src_ip)
        return {"total": total, "events": rows}

    @app.get("/api/incidents")
    def incidents() -> list[dict[str, Any]]:
        return store.incidents()

    @app.get("/api/incidents/{incident_id}")
    def incident(incident_id: int) -> dict[str, Any]:
        return get_incident(incident_id)

    @app.get("/api/incidents/{incident_id}/report.md")
    def report(incident_id: int) -> PlainTextResponse:
        return PlainTextResponse(
            markdown(get_incident(incident_id)), media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="incident-{incident_id}.md"'},
        )

    @app.patch("/api/incidents/{incident_id}")
    def triage(incident_id: int, body: Triage, who: Annotated[str, Depends(analyst)]) -> dict[str, Any]:
        get_incident(incident_id)
        try:
            store.triage(incident_id, body.status, body.verdict, who)
        except StoreError as exc:
            raise HTTPException(422, str(exc)) from exc
        return get_incident(incident_id)

    @app.post("/api/incidents/{incident_id}/notes", status_code=201)
    def note(incident_id: int, body: Note, who: Annotated[str, Depends(analyst)]) -> dict[str, Any]:
        get_incident(incident_id)
        store.add_note(incident_id, body.text, who)
        return get_incident(incident_id)

    @app.post("/api/ingest")
    async def ingest(
        request: Request, kind: str = "auto", host: Annotated[str, Query(max_length=100, pattern=r"^[\w.-]+$")] = "web01"
    ) -> dict[str, Any]:
        """The request body is the log file itself."""
        data = bytearray()
        async for chunk in request.stream():
            data += chunk
            if len(data) > MAX_UPLOAD:
                raise HTTPException(413, "The file is larger than 20 MB")

        def work() -> dict[str, Any]:
            result = parse_log(bytes(data).decode("utf-8", "replace").splitlines(), kind, host)
            with one_at_a_time:
                added = store.add_events(result.events)
                summary = store.run_detection(rules)
            return {"read": len(result.events), "added": added, "skipped": len(result.skipped),
                    "skipped_examples": [line[:200] for line in result.skipped[:3]]} | summary

        try:
            return await run_in_threadpool(work)
        except ParseError as exc:
            raise HTTPException(422, str(exc)) from exc

    @app.get("/")
    def home() -> FileResponse:
        return FileResponse(static / "index.html")

    @app.get("/static/{name}")
    def asset(name: str) -> FileResponse:
        if name not in ("app.js", "style.css"):
            raise HTTPException(404, "Not found")
        return FileResponse(static / name)

    return app
