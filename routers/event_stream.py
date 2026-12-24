"""The change stream (server-sent events) that dashboards subscribe to."""

from typing import Optional

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, StreamingResponse

import event_stream
from dependencies import resolve_client_ip, verify_authentication

router = APIRouter()


def _viewer(request: Request, auth: dict) -> Optional[str]:
    """Who to count a stream against.

    The web app reaches the API with one credential for everybody, the internal
    secret or an API key, so it names the signed-in person in X-Stream-Viewer.
    The header is believed only from those two, and under a key only counts
    within that key.
    """
    method = auth.get("method")
    named = (request.headers.get("X-Stream-Viewer") or "").strip()[:128]
    if method == "internal_secret":
        return f"web:{named}" if named else None
    if method == "api_key" and named:
        return f"api_key:{auth.get('key_id')}:{named}"
    for field in ("key_id", "principal", "principal_id"):
        if auth.get(field):
            return f"{method}:{auth[field]}"
    return f"ip:{resolve_client_ip(request) or 'unknown'}"


def _refuse(status_code: int, detail: str, retry_after: int) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"error": detail, "detail": detail, "status_code": status_code},
        headers={"Retry-After": str(retry_after)},
    )


class _Stream(StreamingResponse):
    """Frees the viewer's slot however the response ends, including when the
    client leaves before the body is first read."""

    def __init__(self, subscriber):
        self.subscriber = subscriber
        super().__init__(
            event_stream.hub.messages(subscriber),
            media_type="text/event-stream",
            headers={
                # no-transform stops proxies compressing, which buffers;
                # X-Accel-Buffering stops nginx holding the stream back.
                "Cache-Control": "no-cache, no-transform",
                "X-Accel-Buffering": "no",
            },
        )

    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            event_stream.hub.unsubscribe(self.subscriber)


@router.get("/events/stream", tags=["events"], response_class=StreamingResponse,
            responses={200: {"content": {"text/event-stream": {}}}})
async def stream_changes(request: Request, auth: dict = Depends(verify_authentication)):
    """
    Server-sent events that say when new data has been stored.

    Events: `hello` on connect, `change` when a device report has been
    committed, and `ping` as a heartbeat. None of them carries data; fetch it
    from the read endpoints. The stream ends after a few minutes and the client
    is expected to reconnect. Returns 404 unless `EVENT_STREAM_ENABLED=true`.
    """
    if not event_stream.ENABLED:
        return JSONResponse(status_code=404, content={"error": "Not found", "detail": "The event stream is off", "status_code": 404})
    if not event_stream.hub.listening or event_stream.hub.closing:
        return _refuse(503, "The event stream is not available", 30)
    try:
        subscriber = event_stream.hub.subscribe(_viewer(request, auth))
    except event_stream.LimitReached as limit:
        if limit.scope == "viewer":
            return _refuse(429, "Too many open event streams for this viewer", 60)
        return _refuse(503, "Too many open event streams", 60)
    return _Stream(subscriber)
