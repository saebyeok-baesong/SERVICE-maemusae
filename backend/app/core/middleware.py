"""요청 ID 발급, 요청 1건당 접근 로그 1줄, 처리하지 못한 오류를 500 JSON 으로 바꾸기. (OncePerRequestFilter 역할)

순수 ASGI 미들웨어라서 응답 뒤에 도는 BackgroundTasks(메일 발송 등)의 로그에도 같은 요청 ID가 붙습니다.
"""

import json
import logging
import re
import time
import uuid

from opentelemetry import trace
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core import ingest
from app.core.common_event import unhandled_exception_event
from app.core.exceptions import error_body
from app.core.request_context import (
    reset_client_ip,
    reset_request_id,
    set_client_ip,
    set_request_id,
)

logger = logging.getLogger("app.access")
error_logger = logging.getLogger("app.error")

REQUEST_ID_HEADER = "x-request-id"
_NOT_COUNTED = {"/health", "/health/ready", "/metrics"}
# 밖에서 들어온 요청 ID는 안전한 모양일 때만 이어 씁니다 (로그 주입 방지)
_SAFE_REQUEST_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _incoming_request_id(scope: Scope) -> str | None:
    for name, value in scope.get("headers", []):
        if name == REQUEST_ID_HEADER.encode():
            candidate = value.decode("latin-1")
            return candidate if _SAFE_REQUEST_ID.match(candidate) else None
    return None

def _route_template(scope: Scope) -> str:
    route_path = getattr(scope.get("route"), "path", None)
    if not route_path:
        return "[UNMATCHED]"
    raw_parts = [p for p in scope.get("path", "").split("/") if p]
    route_parts = [p for p in route_path.split("/") if p]
    prefix_len = max(0, len(raw_parts) - len(route_parts))
    return "/" + "/".join(raw_parts[:prefix_len] + route_parts)


class RequestContextMiddleware:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = _incoming_request_id(scope) or uuid.uuid4().hex
        token = set_request_id(request_id)
        # 와치냥이 로그, 트레이스, 공통 이벤트를 이 값으로 잇습니다. OTel 이 꺼져 있으면 아무것도 하지 않습니다
        trace.get_current_span().set_attribute("request_id", request_id)
        client = scope.get("client")
        ip_token = set_client_ip(client[0] if client else None)
        started = time.perf_counter()
        status_code = 500
        response_started = False

        async def send_with_id(message: Message) -> None:
            nonlocal status_code, response_started
            if message["type"] == "http.response.start":
                response_started = True
                status_code = message["status"]
                headers = list(message.get("headers", []))
                headers.append((REQUEST_ID_HEADER.encode(), request_id.encode()))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, send_with_id)
        except Exception as exc:
            # 내부 메시지는 응답에 넣지 않고, 스택은 같은 요청 ID로 로그에 남깁니다.
            error_logger.exception("처리하지 못한 오류 %s", type(exc).__name__)
            ingest.sender.send_event(unhandled_exception_event(exc))
            status_code = 500
            if not response_started:
                body = json.dumps(
                    error_body("서버 오류가 발생했습니다.", "INTERNAL_ERROR"), ensure_ascii=False
                ).encode()
                await send_with_id(
                    {
                        "type": "http.response.start",
                        "status": 500,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode()),
                        ],
                    }
                )
                await send_with_id({"type": "http.response.body", "body": body})
        finally:
            # route = scope.get("route")
            # route_template = getattr(route, "path", None) or "[UNMATCHED]"
            route_template = _route_template(scope)
            logger.info(
                "%s %s %s %.1fms",
                scope.get("method"),
                route_template,
                status_code,
                (time.perf_counter() - started) * 1000,
                extra={
                    "method": scope.get("method"),
                    "path": route_template,
                    "route": route_template,
                    "status": status_code,
                    "duration_ms": round((time.perf_counter() - started) * 1000, 1),
                },
            )
            if scope.get("path") not in _NOT_COUNTED:
                ingest.sender.count_request(status_code)
            reset_client_ip(ip_token)
            reset_request_id(token)
