"""로그, 트레이스, 지표를 OTLP 로 와치냥 통합 API 에 보냅니다 (SPEC contracts/service-otlp.md, SERVICE #32).

주소, 토큰, 주기, 표본, 리소스 속성은 모두 OTEL_* 환경 변수로 받습니다(INFRA gitops/maemusae). 코드에 값을 적지 않습니다.
OTEL_EXPORTER_OTLP_ENDPOINT 가 없으면(로컬, 테스트) 아무것도 켜지 않습니다. 로그는 OTEL_LOGS_EXPORTER=otlp 일 때만 보냅니다.
보내는 일은 Batch 처리기가 따로 하므로 요청을 막지 않습니다. 가득 차면 버립니다.

stdout 로그와 같은 마스킹(redact_pii)을 OTel 경로에도 겁니다. 로그 본문과 속성(스택트레이스 포함)은 보내기 직전에,
span 은 끝나면 바꿀 수 없어 내보낼 때 새로 만들어 속성, 예외 이벤트, 상태 메시지를 가립니다.
주소의 ? 뒤는 가리지 않고 지웁니다. 로그인 코드와 검색어는 모양이 정해져 있지 않아 마스킹으로 찾지 못합니다.
"""

import logging
import os
from collections.abc import Sequence

from fastapi import FastAPI
from opentelemetry import metrics, trace
from opentelemetry.exporter.otlp.proto.http.log_exporter import OTLPLogExporter
from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor
from opentelemetry.instrumentation.logging.handler import LoggingHandler
from opentelemetry.instrumentation.sqlalchemy import SQLAlchemyInstrumentor
from opentelemetry.sdk.logs import (
    LoggerProvider,
    LogRecordProcessor,
    ReadWriteLogRecord,
)
from opentelemetry.sdk.logs.export import BatchLogRecordProcessor, LogRecordExporter
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import Event, ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    SpanExporter,
    SpanExportResult,
)
from opentelemetry.trace import Status

from app.core.database import engine
from app.core.logging import PiiRedactFilter, RequestIdFilter, redact_pii

# 서버 span 과 겹치는 접근 로그, 공통 이벤트로 따로 가는 감사 로그는 보내지 않습니다
_NOT_SENT = ("app.access", "app.audit")


def _redact(value):
    if isinstance(value, str):
        return redact_pii(value)
    if isinstance(value, (list, tuple)):
        return type(value)(_redact(v) for v in value)
    if isinstance(value, dict):
        return {k: _redact(v) for k, v in value.items()}
    return value


def _redact_attrs(attrs) -> dict:
    return {k: _redact(v) for k, v in (attrs or {}).items()}


class RedactLogProcessor(LogRecordProcessor):
    """Batch 처리기 앞에 둡니다. 같은 기록을 고쳐서 넘깁니다."""

    def on_emit(self, log_record: ReadWriteLogRecord) -> None:
        record = log_record.log_record
        record.body = _redact(record.body)
        for key, value in list((record.attributes or {}).items()):
            record.attributes[key] = _redact(value)

    def shutdown(self, timeout_millis: float = 30000) -> None:
        pass

    def force_flush(self, timeout_millis: float = 30000) -> bool:
        return True


def _drop_query(attrs) -> dict:
    """계측이 서버 span 에는 url.query, 밖으로 보낸 요청의 span 에는 쿼리까지 든 url.full 을 넣습니다."""
    kept = {k: v for k, v in (attrs or {}).items() if k != "url.query"}
    if "url.full" in kept:
        kept["url.full"] = kept["url.full"].partition("?")[0]
    return kept


def redact_span(span: ReadableSpan) -> ReadableSpan:
    return ReadableSpan(
        name=span.name, context=span.context, parent=span.parent, resource=span.resource,
        attributes=_redact_attrs(_drop_query(span.attributes)),
        events=[Event(e.name, _redact_attrs(e.attributes), e.timestamp) for e in span.events],
        links=span.links, kind=span.kind,
        status=Status(span.status.status_code, _redact(span.status.description)),
        start_time=span.start_time, end_time=span.end_time, instrumentation_scope=span.instrumentation_scope,
    )


class RedactSpanExporter(SpanExporter):
    def __init__(self, exporter: SpanExporter):
        self.exporter = exporter

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        return self.exporter.export([redact_span(s) for s in spans])

    def shutdown(self) -> None:
        self.exporter.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return self.exporter.force_flush(timeout_millis)


class _Sent(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return not record.name.startswith(_NOT_SENT)


def log_handler(provider: LoggerProvider, exporter: LogRecordExporter) -> logging.Handler:
    """app 로거에 붙일 OTel 처리기. stdout 처리기와 같은 필터를 같은 순서로 겁니다."""
    provider.add_log_record_processor(RedactLogProcessor())
    provider.add_log_record_processor(BatchLogRecordProcessor(exporter))
    handler = LoggingHandler(logger_provider=provider)
    handler.addFilter(_Sent())
    handler.addFilter(RequestIdFilter())
    handler.addFilter(PiiRedactFilter())
    return handler


def setup_telemetry(app: FastAPI) -> None:
    if not os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT"):
        return
    # 계약의 이름(http.server.request.duration 초, http.response.status_code)은 새 규칙이다. 계측이 처음 읽기 전에 정한다
    os.environ.setdefault("OTEL_SEMCONV_STABILITY_OPT_IN", "http")
    resource = Resource.create()
    tracer_provider = TracerProvider(resource=resource)
    tracer_provider.add_span_processor(BatchSpanProcessor(RedactSpanExporter(OTLPSpanExporter())))
    trace.set_tracer_provider(tracer_provider)
    meter_provider = MeterProvider(resource=resource, metric_readers=[PeriodicExportingMetricReader(OTLPMetricExporter())])
    metrics.set_meter_provider(meter_provider)

    FastAPIInstrumentor.instrument_app(app, tracer_provider=tracer_provider, meter_provider=meter_provider)
    SQLAlchemyInstrumentor().instrument(engine=engine, tracer_provider=tracer_provider, meter_provider=meter_provider)
    HTTPXClientInstrumentor().instrument(tracer_provider=tracer_provider)

    if os.environ.get("OTEL_LOGS_EXPORTER") == "otlp":
        logging.getLogger("app").addHandler(log_handler(LoggerProvider(resource=resource), OTLPLogExporter()))
