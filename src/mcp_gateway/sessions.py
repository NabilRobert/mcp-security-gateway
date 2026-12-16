"""The HTTP-layer check that keeps an MCP session to the key that opened it.

`proxy.py: Route` holds who owns each session; this runs around every request
to a route, including the ones the SDK answers without calling the route.
"""

from mcp.server.streamable_http import MCP_SESSION_ID_HEADER
from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from mcp_gateway.auth import CallerUser
from mcp_gateway.proxy import Route


def session_ids_in(scope: Scope) -> list[str]:
    """Every Mcp-Session-Id header of a request, decoded as Starlette does."""
    name = MCP_SESSION_ID_HEADER.encode()
    return [value.decode("latin-1") for key, value in scope.get("headers", []) if key.lower() == name]


class SessionGuard:
    """Keeps each MCP session to the key that opened it, in the HTTP layer:
    the SDK serves GET and DELETE on a session without calling a handler, so
    a check in the proxy can't cover them. A session is bound when the SDK
    issues its id, and a request on another key's session gets the same 404
    as an unknown session, so this doesn't confirm that a session exists."""

    def __init__(self, app: ASGIApp, routes: dict[str, Route]) -> None:
        self.app = app
        self.routes = routes

    def _route_of(self, scope: Scope) -> Route | None:
        parts = str(scope.get("path", "")).strip("/").split("/")
        return self.routes.get(parts[1]) if len(parts) >= 2 and parts[0] == "mcp" else None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        route = self._route_of(scope) if scope["type"] == "http" else None
        user = scope.get("user")
        if route is None or not isinstance(user, CallerUser):
            await self.app(scope, receive, send)
            return
        caller = user.caller_id
        sessions = session_ids_in(scope)
        if len(sessions) > 1:
            # The SDK acts on the first copy; judging any one of several would
            # let a caller name another's session past this check.
            await PlainTextResponse("one Mcp-Session-Id header at most", status_code=400)(scope, receive, send)
            return
        session = sessions[0] if sessions else ""
        if session and not route.may_use_session(session, caller):
            route.session_refused(caller)
            await PlainTextResponse("session not found", status_code=404)(scope, receive, send)
            return

        async def bind_issued_session(message: Message) -> None:
            if message["type"] == "http.response.start":
                issued = dict(message.get("headers", [])).get(MCP_SESSION_ID_HEADER.encode())
                if issued:
                    route.bind_session(issued.decode(), caller)
            await send(message)

        await self.app(scope, receive, bind_issued_session)
        if scope.get("method") == "DELETE" and session:
            route.session_ended(session, caller)
