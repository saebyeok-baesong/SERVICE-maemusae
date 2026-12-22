"""OTLP 로 보내는 로그와 span 도 stdout 로그처럼 가려지고, 요청 ID 로 이어집니다 (SERVICE #32)."""

import logging
import os
import subprocess
import sys
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor
from opentelemetry.sdk.logs import LoggerProvider
from opentelemetry.sdk.logs.export import InMemoryLogRecordExporter
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import SpanKind, Status, StatusCode

from app.core.telemetry import RedactSpanExporter, log_handler
from app.main import create_app


@pytest.fixture
def otel_logs():
    exporter = InMemoryLogRecordExporter()
    provider = LoggerProvider()
    handler = log_handler(provider, exporter)
    app_logger = logging.getLogger("app")
    app_logger.addHandler(handler)
    yield lambda: (provider.force_flush(), exporter.get_finished_logs())[1]
    app_logger.removeHandler(handler)
    provider.shutdown()


def test_log_body_and_stacktrace_are_masked(otel_logs):
    try:
        raise KeyError("kim@example.com 010-1234-5678")
    except KeyError:
        logging.getLogger("app.error").exception("주문 조회 실패 lee@example.com Bearer abc.def")
    [record] = [r.log_record for r in otel_logs()]
    assert record.body == "주문 조회 실패 l***@example.com [REDACTED]"
    assert record.attributes["request_id"] == "-"
    assert record.attributes["exception.type"] == "KeyError"
    assert "kim@" not in record.attributes["exception.message"]
    assert "kim@" not in record.attributes["exception.stacktrace"]
    assert "[전화번호]" in record.attributes["exception.stacktrace"]


def test_access_and_audit_logs_are_not_sent(otel_logs):
    logging.getLogger("app.access").info("GET /api/me 200 1.0ms")
    logging.getLogger("app.audit").info("audit", extra={"audit_event": {"event_name": "auth.login_failed"}})
    logging.getLogger("app.users").warning("kept")
    assert [r.log_record.body for r in otel_logs()] == ["kept"]


def test_span_attributes_exception_events_and_status_are_masked():
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(RedactSpanExporter(exporter)))
    with provider.get_tracer("t").start_as_current_span("GET /orders/{id}", kind=SpanKind.SERVER) as span:
        span.set_attribute("url.path", "/users/kim@example.com")
        span.record_exception(ValueError("token sk-abcdefghijklmnopqrstu"))
        span.set_status(Status(StatusCode.ERROR, "실패 010-1234-5678"))
    [out] = exporter.get_finished_spans()
    assert out.attributes["url.path"] == "/users/k***@example.com"
    assert out.events[0].attributes["exception.message"] == "token [REDACTED]"
    assert out.status.status_code == StatusCode.ERROR and out.status.description == "실패 [전화번호]"
    assert out.kind == SpanKind.SERVER and out.context.trace_id == span.get_span_context().trace_id


def test_query_strings_are_not_sent():
    """계측 이름 규칙(OTEL_SEMCONV_STABILITY_OPT_IN)은 프로세스에서 한 번만 정해져 따로 띄웁니다."""
    env = {**os.environ, "OTEL_SEMCONV_STABILITY_OPT_IN": "http"}
    out = subprocess.run([sys.executable, "-c", "from tests.kit.test_telemetry import print_spans; print_spans()"], env=env,
                         capture_output=True, text=True, timeout=60, check=False, cwd=Path(__file__).resolve().parents[2])
    assert out.returncode == 0, out.stderr[-2000:]
    assert "url.path=/callback" in out.stdout and "http.route=/callback" in out.stdout
    assert "url.full=https://provider.example/me\n" in out.stdout
    assert "url.query" not in out.stdout and "s3cret" not in out.stdout


def print_spans() -> None:
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(RedactSpanExporter(exporter)))
    app = FastAPI()
    app.get("/callback")(lambda: None)
    FastAPIInstrumentor.instrument_app(app, tracer_provider=provider)
    TestClient(app).get("/callback?code=s3cret&state=s3cret")
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200))) as client:
        HTTPXClientInstrumentor().instrument_client(client, tracer_provider=provider)
        client.get("https://provider.example/me?access_token=s3cret")
    for span in exporter.get_finished_spans():
        for key, value in span.attributes.items():
            print(f"{key}={value}")


def test_server_span_carries_the_request_id(db):
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    app = create_app()
    FastAPIInstrumentor.instrument_app(app, tracer_provider=provider)
    try:
        with TestClient(app) as client:
            res = client.get("/health/ready")
    finally:
        FastAPIInstrumentor.uninstrument_app(app)
    [server] = [s for s in exporter.get_finished_spans() if s.kind == SpanKind.SERVER]
    assert server.attributes["request_id"] == res.headers["x-request-id"]
    assert server.attributes["http.route"] == "/health/ready"


def test_the_app_starts_with_telemetry_on():
    """계측이 import 하는 모듈이 빠지면 운영에서 api 가 뜨지 않습니다. 전역 provider 가 다른 테스트에 섞이지 않게 따로 띄웁니다."""
    env = {**os.environ, "OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:9/otlp", "OTEL_LOGS_EXPORTER": "otlp",
           "OTEL_SERVICE_NAME": "maemusae-api", "OTEL_METRIC_EXPORT_INTERVAL": "600000"}
    code = "from app.main import app; from opentelemetry import trace; print(type(trace.get_tracer_provider()).__name__)"
    out = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=60, check=False,
                         cwd=Path(__file__).resolve().parents[2])
    assert out.returncode == 0, out.stderr[-2000:]
    assert out.stdout.strip() == "TracerProvider"
