"""와치냥 통합 API 로 이벤트와 1분 요약을 보냅니다 (SPEC contracts/service-ingest.md).

요청 처리 중에는 큐에 넣기만 하고, 스레드 하나가 모아서 보냅니다. 큐가 차면 새 이벤트를 버리고,
전송이 실패하면 경고 한 줄을 남기고 버립니다 (다시 보내지 않음). OPS_INGEST_URL 이 비어 있으면 아무것도 하지 않습니다.
"""

import logging
import queue
import threading
import time
from datetime import UTC, datetime

import httpx

from app.core.common_event import SERVICE
from app.core.config import settings

logger = logging.getLogger(__name__)

MAX_BATCH = 500


class Sender:
    def __init__(
        self,
        url: str,
        token: str,
        *,
        window_sec: int = 60,
        maxsize: int = 10_000,
        transport: httpx.BaseTransport | None = None,
    ):
        self.url = url
        self.token = token
        self.window_sec = window_sec
        self.transport = transport
        self._queue: queue.Queue[dict] = queue.Queue(maxsize)
        self._lock = threading.Lock()
        self._requests = 0
        self._server_errors = 0
        self._dropped = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if not self.url or self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="ops-ingest", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._thread is None:
            return
        self._stop.set()
        self._thread.join(timeout=5)
        self._thread = None

    def send_event(self, event: dict) -> None:
        if self._thread is None:
            return
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            with self._lock:
                self._dropped += 1

    def count_request(self, status: int) -> None:
        if self._thread is None:
            return
        with self._lock:
            self._requests += 1
            if status >= 500:
                self._server_errors += 1

    def _run(self) -> None:
        headers = {"Authorization": f"Bearer {self.token}"}
        with httpx.Client(base_url=self.url, headers=headers, timeout=2.0, transport=self.transport) as client:
            window_end = self._next_window_end()
            while not self._stop.is_set():
                self._send_events(client, wait=min(1.0, max(0.0, window_end - time.time())))
                if time.time() >= window_end:
                    self._send_summary(client, window_end)
                    window_end = self._next_window_end()
            self._send_events(client, wait=0)

    def _next_window_end(self) -> float:
        return (time.time() // self.window_sec + 1) * self.window_sec

    def _send_events(self, client: httpx.Client, wait: float) -> None:
        batch = []
        try:
            batch.append(self._queue.get(timeout=wait))
            while len(batch) < MAX_BATCH:
                batch.append(self._queue.get_nowait())
        except queue.Empty:
            pass
        if batch:
            self._post(client, "/api/v1/events", {"events": [{"event": e} for e in batch]})

    def _send_summary(self, client: httpx.Client, window_end: float) -> None:
        with self._lock:
            requests, server_errors, dropped = self._requests, self._server_errors, self._dropped
            self._requests = self._server_errors = self._dropped = 0
        if dropped:
            logger.warning("통합 API 큐가 가득 차 이벤트를 버림 dropped=%d", dropped)
        timestamp = datetime.fromtimestamp(window_end, UTC).isoformat(timespec="milliseconds")
        self._post(
            client,
            "/api/v1/ingest/http-summary",
            {
                "service": SERVICE,
                "window_end": timestamp.replace("+00:00", "Z"),
                "window_sec": self.window_sec,
                "requests": requests,
                "server_errors": server_errors,
            },
        )

    def _post(self, client: httpx.Client, path: str, body: dict) -> None:
        try:
            client.post(path, json=body).raise_for_status()
        except httpx.HTTPStatusError as e:
            logger.warning("통합 API 전송 실패 %s status=%d %s", path, e.response.status_code, e.response.text[:300])
        except Exception as e:  # noqa: BLE001 — 전송 스레드가 죽으면 이후 이벤트와 요약이 모두 멈춤
            logger.warning("통합 API 전송 실패 %s %s", path, type(e).__name__)


sender = Sender(settings.ops_ingest_url, settings.ops_ingest_token)
