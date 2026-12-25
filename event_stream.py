"""Server-sent "something changed" notices for open dashboards.

Ingest runs ``pg_notify`` inside its own transaction, so a notice is sent only
when the data is committed. Every API process keeps one connection of its own
(outside the pool) that LISTENs, and passes the notice to the viewers connected
to that process. That is how a report stored by one worker or container
reaches a viewer on another, with no extra service.

The messages carry no data. A viewer that receives ``change`` fetches through
the normal, authorized read routes.

Off unless ``EVENT_STREAM_ENABLED=true``. The connection limits are counted per
process.
"""

import asyncio
import logging
import os
import select
import signal
import threading
import time

from dependencies import cache_drop, get_maintenance_db_connection

logger = logging.getLogger(__name__)

CHANNEL = "reportmate_changes"

ENABLED = os.getenv("EVENT_STREAM_ENABLED", "false").strip().lower() == "true"

MAX_TOTAL = int(os.getenv("EVENT_STREAM_MAX_CONNECTIONS", "200"))
MAX_PER_VIEWER = int(os.getenv("EVENT_STREAM_MAX_PER_VIEWER", "5"))
# Below the idle timeouts of common proxies and load balancers.
HEARTBEAT_SECONDS = float(os.getenv("EVENT_STREAM_HEARTBEAT_SECONDS", "15"))
# A stream is ended after this long and the viewer reconnects, which checks the
# sign-in again and moves viewers off a replica that is being drained.
MAX_SECONDS = float(os.getenv("EVENT_STREAM_MAX_SECONDS", "600"))
# Devices report every few seconds fleet-wide; viewers are told at most this
# often, which bounds the reads that the notices cause.
MIN_INTERVAL_SECONDS = float(os.getenv("EVENT_STREAM_MIN_INTERVAL_SECONDS", "10"))

_DEBOUNCE_SECONDS = 1.0
# How often an idle listener runs a query, to notice a dead connection.
_LIVENESS_SECONDS = 30.0


def notify_change(cursor) -> None:
    """Queue a notice on the caller's transaction; PostgreSQL sends it on commit."""
    if ENABLED:
        cursor.execute("SELECT pg_notify(%s, '')", (CHANNEL,))


class LimitReached(Exception):
    def __init__(self, scope: str):
        super().__init__(scope)
        self.scope = scope


class Subscriber:
    def __init__(self, viewer):
        self.viewer = viewer
        # One flag, not a queue: any number of changes between two reads is one.
        self.wake = asyncio.Event()


class Hub:
    """The viewers of this process. Methods other than the listener thread's
    run on the event loop."""

    def __init__(self):
        self._subscribers: set = set()
        self._loop = None
        self._thread = None
        self._stop = threading.Event()
        self._timer = None
        self._last_sent = 0.0
        self._previous_handlers: dict = {}
        self.listening = False
        self.closing = False

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._stop = threading.Event()
        self.closing = False
        self._last_sent = 0.0
        self._chain_signals()
        self._thread = threading.Thread(
            target=self._listen, args=(self._stop,), name="event-stream-listen", daemon=True
        )
        self._thread.start()

    async def stop(self) -> None:
        self.close()
        for signum, handler in self._previous_handlers.items():
            signal.signal(signum, handler)
        self._previous_handlers = {}
        if self._thread is not None:
            await asyncio.to_thread(self._thread.join, 5)
            self._thread = None
        self._loop = None

    def close(self) -> None:
        """End every stream and stop listening."""
        self.closing = True
        self._stop.set()
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        for subscriber in self._subscribers:
            subscriber.wake.set()

    def _chain_signals(self) -> None:
        # uvicorn waits for open requests to finish before it runs the lifespan
        # shutdown, so an open stream has to be ended when the signal arrives.
        if threading.current_thread() is not threading.main_thread():
            return
        for signum in (signal.SIGINT, signal.SIGTERM):
            previous = signal.getsignal(signum)
            if not callable(previous):
                continue

            def handler(received, frame, previous=previous):
                if self._loop is not None:
                    self._loop.call_soon_threadsafe(self.close)
                previous(received, frame)

            self._previous_handlers[signum] = previous
            signal.signal(signum, handler)

    # -- viewers -----------------------------------------------------------

    @property
    def count(self) -> int:
        return len(self._subscribers)

    def subscribe(self, viewer=None) -> Subscriber:
        """Add a viewer. ``viewer`` None is held to the total limit only."""
        if len(self._subscribers) >= MAX_TOTAL:
            raise LimitReached("total")
        if viewer is not None:
            open_now = sum(1 for s in self._subscribers if s.viewer == viewer)
            if open_now >= MAX_PER_VIEWER:
                raise LimitReached("viewer")
        subscriber = Subscriber(viewer)
        self._subscribers.add(subscriber)
        return subscriber

    def unsubscribe(self, subscriber: Subscriber) -> None:
        self._subscribers.discard(subscriber)

    async def messages(self, subscriber: Subscriber):
        """The body of one stream. The heartbeat is a named event rather than a
        comment so that the page can tell a live stream from a buffered one."""
        deadline = time.monotonic() + MAX_SECONDS
        yield b"retry: 5000\nevent: hello\ndata: {}\n\n"
        while not self.closing:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            try:
                await asyncio.wait_for(
                    subscriber.wake.wait(), min(HEARTBEAT_SECONDS, remaining)
                )
            except asyncio.TimeoutError:
                if time.monotonic() < deadline:
                    yield b"event: ping\ndata: {}\n\n"
                continue
            if self.closing:
                return
            subscriber.wake.clear()
            yield b"event: change\ndata: {}\n\n"

    # -- changes -----------------------------------------------------------

    def changed(self) -> None:
        """A change was committed somewhere. Tell viewers, but not more often
        than every MIN_INTERVAL_SECONDS."""
        if self._timer is not None or self.closing:
            return
        wait = max(_DEBOUNCE_SECONDS, self._last_sent + MIN_INTERVAL_SECONDS - time.monotonic())
        self._timer = asyncio.get_running_loop().call_later(wait, self._send)

    def _send(self) -> None:
        self._timer = None
        self._last_sent = time.monotonic()
        # Without this, the fetch the notice causes can be answered from the
        # events cache with what the viewer already has. Every process gets the
        # notice, so every process drops its copy.
        cache_drop("events")
        for subscriber in self._subscribers:
            subscriber.wake.set()

    # -- listener thread ---------------------------------------------------

    def _from_thread(self) -> None:
        loop = self._loop
        if loop is not None and not loop.is_closed():
            loop.call_soon_threadsafe(self.changed)

    def _listen(self, stop: threading.Event) -> None:
        backoff = 1.0
        missed = False
        while not stop.is_set():
            conn = None
            try:
                conn = get_maintenance_db_connection(statement_timeout_seconds=30)
                conn.autocommit = True
                cursor = conn.cursor()
                cursor.execute(f"LISTEN {CHANNEL}")
                self.listening = True
                logger.info("[STREAM] Listening for changes")
                if missed:
                    self._from_thread()
                    missed = False
                backoff = 1.0
                checked = time.monotonic()
                while not stop.is_set():
                    # pg8000 reads notifications only while running a query, so
                    # wait on the socket and query when there is something to
                    # read, or now and then to find a dead connection.
                    readable = select.select([conn._usock], [], [], 1.0)[0]
                    if not readable and time.monotonic() - checked < _LIVENESS_SECONDS:
                        continue
                    cursor.execute("SELECT 1")
                    checked = time.monotonic()
                    if conn.notifications:
                        conn.notifications.clear()
                        self._from_thread()
            except Exception as e:
                if not stop.is_set():
                    missed = True
                    logger.warning(f"[STREAM] Listener lost, retrying in {backoff:.0f}s: {e}")
            finally:
                self.listening = False
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
            stop.wait(backoff)
            backoff = min(backoff * 2, 60.0)


hub = Hub()
