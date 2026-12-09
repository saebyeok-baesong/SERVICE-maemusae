"""매무새 AI 분석 (M3-1): 시작 202 → 뒤에서 분석 → 진행률·후보·근거, 크기별 방식, 실패·멈춤 정리, 권한, 로그"""

import logging
import time
from contextlib import nullcontext
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, update

from app.features.maemusae.analysis import runner
from app.features.maemusae.analysis.models import (
    AnalysisRun,
    Requirement,
    RequirementSource,
)
from app.features.maemusae.config import mms_settings
from app.features.maemusae.documents.models import Document, SourceFile, SourcePage
from app.features.maemusae.projects.models import MEMBER, ProjectMember
from app.features.maemusae.review.models import RequirementNote
from app.llm.errors import LLMTimeoutError
from app.users.models import User
from tests.features.maemusae import samples

PROJECTS = "/api/mms/projects"
PROJECT = {"name": "쇼핑몰 리뉴얼", "start_date": "2026-11-01", "end_date": "2026-12-31"}
SECRET_TEXT = "회원은 이메일로 가입한다. 결제는 카드로 한다."


@pytest.fixture(autouse=True)
def _app_logs_visible():
    # app 로거는 propagate=False 라서 caplog 가 받도록 테스트 동안만 켭니다 (하네스 pytest-app-logging)
    logger = logging.getLogger("app")
    logger.propagate = True
    yield
    logger.propagate = False


@pytest.fixture(autouse=True)
def _runner_uses_test_session(db, monkeypatch):
    # 뒤에서 도는 분석이 새 세션 대신 테스트 세션을 쓰게 함 (TestClient 는 응답 뒤 바로 백그라운드 작업을 실행)
    monkeypatch.setattr(runner, "open_session", lambda: nullcontext(db))


@pytest.fixture
def headers(db, make_user, login):
    def _headers(login_id: str, *, admin: bool = False) -> dict[str, str]:
        if db.scalar(select(User).where(User.login_id == login_id)) is None:
            make_user(login_id, admin=admin, name=f"{login_id} 이름")
        return login(login_id)

    return _headers


@pytest.fixture
def owner(headers):
    return headers("owner01")


@pytest.fixture
def docs_url(client, owner):
    project = client.post(PROJECTS, json=PROJECT, headers=owner).json()
    [document] = client.get(f"{PROJECTS}/{project['id']}/documents", headers=owner).json()
    return f"{PROJECTS}/{project['id']}/documents/{document['id']}"


def _doc_id(url: str) -> int:
    return int(url.rsplit("/", 1)[1])


def _add_text(client, url, hdrs, text=SECRET_TEXT):
    response = client.post(f"{url}/sources", data={"text": text}, headers=hdrs)
    assert response.status_code == 201, response.text


def _req(name, *, page="P1", quote="이메일로 가입한다", kind="FUNCTIONAL", priority="HIGH", question=None):
    return {
        "name": name,
        "description": f"{name} 설명",
        "kind": kind,
        "priority": priority,
        "question": question,
        "evidence": [{"page": page, "quote": quote}] if quote else [],
    }


def _analyze(client, url, hdrs, **body):
    return client.post(f"{url}/analyze", json=body, headers=hdrs)


def _requirements(db, url) -> list[Requirement]:
    return list(
        db.scalars(
            select(Requirement)
            .where(Requirement.document_id == _doc_id(url), Requirement.deleted_at.is_(None))
            .order_by(Requirement.seq)
        )
    )


def _sources(db, requirement: Requirement) -> list[RequirementSource]:
    return list(
        db.scalars(
            select(RequirementSource)
            .where(RequirementSource.requirement_id == requirement.id)
            .order_by(RequirementSource.sort_order)
        )
    )


# ---- 작은 문서: AI 1번 ----


def test_small_document_runs_once_and_saves_candidates(client, db, owner, docs_url, fake_llm):
    _add_text(client, docs_url, owner)
    fake_llm.responses = [
        {"requirements": [_req("이메일 회원가입"), _req("카드 결제", quote="카드로 한다", kind="NONE", priority="??")]}
    ]

    response = _analyze(client, docs_url, owner, prompt="결제를 꼼꼼히")
    assert response.status_code == 202
    run_id = response.json()["run_id"]

    assert len(fake_llm.calls) == 1  # 묶음 하나라 합치기 없음
    sent = "\n".join(str(m.content) for m in fake_llm.calls[0])
    assert "[P1 · 직접 입력 · 직접 입력]" in sent
    assert "결제를 꼼꼼히" in sent
    assert "FUNCTIONAL(기능)" in sent and "MEDIUM(보통)" in sent  # 공통코드에서 읽은 목록
    assert "owner01 이름" not in sent  # 올린 사람 이름은 보내지 않음

    progress = client.get(f"{docs_url}/analysis", headers=owner).json()
    assert progress["run_id"] == run_id
    assert progress["status"] == "SUCCEEDED"
    assert (progress["done_steps"], progress["total_steps"]) == (1, 1)
    assert client.get(docs_url, headers=owner).json()["status"] == "READY"

    first, second = _requirements(db, docs_url)
    assert (first.seq, first.name, first.kind, first.priority, first.is_manual) == (1, "이메일 회원가입", "FUNCTIONAL", "HIGH", False)
    assert (first.kind_defaulted, first.priority_defaulted) == (False, False)
    # 목록에 없는 코드는 첫 구분·보통으로 넣고 "확인 필요" 표시
    assert (second.kind, second.priority) == ("FUNCTIONAL", "MEDIUM")
    assert (second.kind_defaulted, second.priority_defaulted) == (True, True)
    [evidence] = _sources(db, first)
    assert evidence.verified is True and evidence.end_source_page_id is None
    source = db.scalar(select(SourceFile).where(SourceFile.document_id == _doc_id(docs_url)))
    db.refresh(source)
    assert source.analysis_run_id == run_id


def test_evidence_made_up_or_unknown_page(client, db, owner, docs_url, fake_llm):
    _add_text(client, docs_url, owner)
    fake_llm.responses = [
        {
            "requirements": [
                {
                    **_req("회원가입", quote="문서에 없는 지어낸 문장"),
                    "evidence": [
                        {"page": "P1", "quote": "문서에 없는 지어낸 문장"},
                        {"page": "P9", "quote": "이메일로 가입한다"},  # 없는 쪽 번호 → 버림
                        {"page": "1", "quote": "카드로 한다"},  # 번호만 써도 P1 로 읽음
                    ],
                }
            ]
        }
    ]
    assert _analyze(client, docs_url, owner).status_code == 202
    [requirement] = _requirements(db, docs_url)
    assert [(s.quote, s.verified) for s in _sources(db, requirement)] == [
        ("문서에 없는 지어낸 문장", False),
        ("카드로 한다", True),
    ]


# ---- 보통 문서: 묶음마다 뽑고 합치기 ----


def test_multiple_batches_overlap_dedupe_and_cross_page_quote(
    client, db, owner, docs_url, fake_llm, private_storage, monkeypatch
):
    monkeypatch.setattr(mms_settings, "mms_batch_chars", 40)
    pdf = samples.pdf(["Members sign up with", "email address only.", "Pay by card."])
    response = client.post(
        f"{docs_url}/sources", files={"file": ("request.pdf", pdf, "application/pdf")}, headers=owner
    )
    assert response.status_code == 201, response.text
    fake_llm.responses = [
        {"requirements": [_req("Email signup", quote="sign up with email address", page="P1")]},
        {"requirements": [_req("Signup by email", quote="email address only", page="P2", question="소셜 가입도?")]},
        {"requirements": [_req("Card payment", quote="Pay by card", page="P3")]},
        {"groups": [[1, 2], [3, 99]]},  # 1·2 는 같은 요구사항, 없는 번호는 무시
    ]

    assert _analyze(client, docs_url, owner).status_code == 202

    assert len(fake_llm.calls) == 4  # 묶음 3번 + 합치기 1번
    second_batch = "\n".join(str(m.content) for m in fake_llm.calls[1])
    assert "[P1 · 앞 쪽에서 이어짐]" in second_batch  # 묶음 경계 겹침
    dedupe = "\n".join(str(m.content) for m in fake_llm.calls[3])
    assert "1. Email signup" in dedupe and "Members sign up" not in dedupe  # 이름·설명만, 본문은 안 보냄

    progress = client.get(f"{docs_url}/analysis", headers=owner).json()
    assert (progress["done_steps"], progress["total_steps"]) == (4, 4)

    merged, card = _requirements(db, docs_url)
    assert (merged.seq, merged.name, merged.ai_question) == (1, "Email signup", "소셜 가입도?")
    assert (card.seq, card.name) == (2, "Card payment")
    cross, single = _sources(db, merged)  # 합친 후보는 근거를 모두 남김
    pages = {p.seq: p.id for p in db.scalars(select(SourcePage))}
    assert (cross.verified, cross.source_page_id, cross.end_source_page_id) == (True, pages[1], pages[2])  # 1~2쪽
    assert (single.verified, single.end_source_page_id) == (True, None)


def test_too_large_document_is_rejected_before_starting(client, db, owner, docs_url, fake_llm, monkeypatch):
    _add_text(client, docs_url, owner, "가" * 100)
    _add_text(client, docs_url, owner, "나" * 100)
    monkeypatch.setattr(mms_settings, "mms_batch_chars", 120)
    monkeypatch.setattr(mms_settings, "mms_analyze_max_batches", 1)

    response = _analyze(client, docs_url, owner)
    assert response.status_code == 422
    assert response.json()["code"] == "DOCUMENT_TOO_LARGE_TO_ANALYZE"
    assert "필요 없는 파일을 빼고" in response.json()["detail"]
    assert fake_llm.calls == []
    assert db.scalar(select(AnalysisRun)) is None
    assert client.get(docs_url, headers=owner).json()["status"] == "EMPTY"


# ---- 보강: 숨은 요구사항 ----


def _hidden(source, name, *, kind="NON_FUNCTIONAL", priority="HIGH", question=None):
    return {
        "source": source,
        "name": name,
        "description": f"{name} 명세",
        "kind": kind,
        "priority": priority,
        "question": question,
    }


def test_expand_adds_hidden_requirements_after_their_source(client, db, owner, docs_url, fake_llm, monkeypatch):
    monkeypatch.setattr(mms_settings, "mms_analyze_expand", True)
    _add_text(client, docs_url, owner)
    fake_llm.responses = [
        {"requirements": [_req("이메일 회원가입"), _req("카드 결제", quote="카드로 한다")]},
        {
            "requirements": [
                _hidden(1, "이메일 인증", kind="FUNCTIONAL", question="인증번호 유효 시간은?"),
                _hidden(2, "결제 위변조 검증"),
                _hidden(1, "이메일 회원가입"),  # 이미 있는 이름 → 버림
                _hidden(9, "없는 번호에서 출발"),  # 없는 번호 → 버림
                _hidden(1, "비밀번호 암호화 저장", kind="NONE"),
            ]
        },
    ]

    assert _analyze(client, docs_url, owner, prompt="보안을 꼼꼼히").status_code == 202

    assert len(fake_llm.calls) == 2  # 뽑기 1번 + 보강 1번
    sent = "\n".join(str(m.content) for m in fake_llm.calls[1])
    assert "[1] 이메일 회원가입 (FUNCTIONAL, HIGH)" in sent and "이메일 회원가입 설명" in sent
    assert "보안을 꼼꼼히" in sent
    assert "회원은 이메일로 가입한다" not in sent  # 문서 본문은 보내지 않음
    progress = client.get(f"{docs_url}/analysis", headers=owner).json()
    assert (progress["status"], progress["done_steps"], progress["total_steps"]) == ("SUCCEEDED", 2, 2)

    rows = _requirements(db, docs_url)
    assert [(r.seq, r.name) for r in rows] == [
        (1, "이메일 회원가입"),
        (2, "이메일 인증"),
        (3, "비밀번호 암호화 저장"),
        (4, "카드 결제"),
        (5, "결제 위변조 검증"),
    ]
    signup, verify, password = rows[0], rows[1], rows[2]
    assert verify.description == "[숨은 요구사항] '이메일 회원가입' 기능에 필요\n이메일 인증 명세"
    assert (verify.kind, verify.ai_question) == ("FUNCTIONAL", "인증번호 유효 시간은?")
    assert (password.kind, password.kind_defaulted) == ("FUNCTIONAL", True)  # 목록에 없는 코드 → 확인 필요
    # 근거는 출발한 후보의 근거를 그대로 씀
    assert [(s.quote, s.verified) for s in _sources(db, verify)] == [(s.quote, s.verified) for s in _sources(db, signup)]


def test_expand_sends_list_in_chunks(client, db, owner, docs_url, fake_llm, monkeypatch):
    monkeypatch.setattr(mms_settings, "mms_analyze_expand", True)
    monkeypatch.setattr(runner, "EXPAND_CHUNK", 1)
    _add_text(client, docs_url, owner)
    fake_llm.responses = [
        {"requirements": [_req("이메일 회원가입"), _req("카드 결제", quote="카드로 한다")]},
        {"requirements": [_hidden(1, "이메일 인증"), _hidden(2, "다른 묶음 번호")]},  # 2 는 이번 묶음 밖 → 버림
        {"requirements": [_hidden(2, "결제 위변조 검증")]},
    ]

    assert _analyze(client, docs_url, owner).status_code == 202

    assert len(fake_llm.calls) == 3  # 뽑기 1번 + 보강 2번 (후보 1개씩)
    second = "\n".join(str(m.content) for m in fake_llm.calls[2])
    assert "[1] 이메일 회원가입\n[2] 카드 결제" in second  # 전체 이름은 매번 같이 보냄
    assert "[2] 카드 결제 (FUNCTIONAL, HIGH)" in second and "[1] 이메일 회원가입 (" not in second
    progress = client.get(f"{docs_url}/analysis", headers=owner).json()
    assert (progress["done_steps"], progress["total_steps"]) == (2, 2)
    assert [r.name for r in _requirements(db, docs_url)] == ["이메일 회원가입", "이메일 인증", "카드 결제", "결제 위변조 검증"]


def test_expand_failure_fails_run_without_partial_results(client, db, owner, docs_url, fake_llm, monkeypatch):
    monkeypatch.setattr(mms_settings, "mms_analyze_expand", True)
    _add_text(client, docs_url, owner)
    fake_llm.responses = [
        {"requirements": [_req("이메일 회원가입")]},
        LLMTimeoutError("LLM_TIMEOUT", "AI 응답이 늦어지고 있습니다."),
    ]

    assert _analyze(client, docs_url, owner).status_code == 202

    progress = client.get(f"{docs_url}/analysis", headers=owner).json()
    assert (progress["status"], progress["error_code"]) == ("FAILED", "LLM_TIMEOUT")
    assert _requirements(db, docs_url) == []


def test_expand_skipped_when_list_is_too_long(client, db, owner, docs_url, fake_llm, monkeypatch):
    monkeypatch.setattr(mms_settings, "mms_analyze_expand", True)
    monkeypatch.setattr(runner.llm_settings, "llm_max_input_chars", runner.EXPAND_HEADROOM + 10)
    _add_text(client, docs_url, owner)
    fake_llm.responses = [{"requirements": [_req("이메일 회원가입")]}]

    assert _analyze(client, docs_url, owner).status_code == 202

    assert len(fake_llm.calls) == 1  # 보강은 건너뜀
    progress = client.get(f"{docs_url}/analysis", headers=owner).json()
    assert (progress["status"], progress["done_steps"], progress["total_steps"]) == ("SUCCEEDED", 2, 2)
    assert [r.name for r in _requirements(db, docs_url)] == ["이메일 회원가입"]


# ---- 속도·실패 줄이기: 동시 처리, 실패한 묶음만 다시, 단계별 모델 ----


def test_batches_run_concurrently_and_keep_batch_order(client, db, owner, docs_url, fake_llm, monkeypatch):
    monkeypatch.setattr(mms_settings, "mms_batch_chars", 60)
    monkeypatch.setattr(mms_settings, "mms_analyze_concurrency", 3)
    for text in ("가" * 50, "나" * 50, "다" * 50):
        _add_text(client, docs_url, owner, text)
    # 동시에 보내면 어느 묶음이 어느 응답을 받을지 정해지지 않으므로, 모두 같은 모양의 응답을 넣고 수·순서만 봄
    fake_llm.responses = [{"requirements": [_req("후보", quote=None)]} for _ in range(3)] + [{"groups": []}]

    assert _analyze(client, docs_url, owner).status_code == 202

    assert len(fake_llm.calls) == 4  # 묶음 3번(동시) + 합치기 1번
    progress = client.get(f"{docs_url}/analysis", headers=owner).json()
    assert (progress["status"], progress["done_steps"], progress["total_steps"]) == ("SUCCEEDED", 4, 4)
    assert [r.seq for r in _requirements(db, docs_url)] == [1, 2, 3]


def test_failed_batch_is_retried_alone(client, db, owner, docs_url, fake_llm, monkeypatch, caplog):
    monkeypatch.setattr(mms_settings, "mms_batch_retries", 1)
    _add_text(client, docs_url, owner)
    fake_llm.responses = [
        LLMTimeoutError("LLM_TIMEOUT", "AI 응답이 늦어지고 있습니다."),
        {"requirements": [_req("이메일 회원가입")]},
    ]

    with caplog.at_level(logging.WARNING, logger="app.features.maemusae"):
        assert _analyze(client, docs_url, owner).status_code == 202

    assert len(fake_llm.calls) == 2
    assert client.get(f"{docs_url}/analysis", headers=owner).json()["status"] == "SUCCEEDED"
    assert [r.name for r in _requirements(db, docs_url)] == ["이메일 회원가입"]
    assert "AI 분석 다시 시도 step=extract-1 attempt=1 code=LLM_TIMEOUT" in caplog.text


def test_retry_gives_up_and_skips_errors_that_will_not_change(client, db, owner, docs_url, fake_llm, monkeypatch):
    from app.llm.errors import not_configured

    monkeypatch.setattr(mms_settings, "mms_batch_retries", 1)
    _add_text(client, docs_url, owner)
    fake_llm.responses = [not_configured(), {"requirements": [_req("쓰이지 않음")]}]

    assert _analyze(client, docs_url, owner).status_code == 202

    assert len(fake_llm.calls) == 1  # 설정 오류는 다시 보내지 않음
    progress = client.get(f"{docs_url}/analysis", headers=owner).json()
    assert (progress["status"], progress["error_code"]) == ("FAILED", "LLM_NOT_CONFIGURED")


def test_litellm_budget_exceeded_422_is_not_retried_by_runner(client, db, owner, docs_url, fake_llm, monkeypatch):
    import httpx
    import openai

    monkeypatch.setattr(mms_settings, "mms_batch_retries", 2)
    _add_text(client, docs_url, owner)
    req = httpx.Request("POST", "http://litellm.watchnyang.svc:4000/v1/chat/completions")
    res = httpx.Response(
        422,
        request=req,
        json={"error": {"message": "Budget has been exceeded", "type": "budget_exceeded", "code": "budget_exceeded"}},
    )
    exc = openai.UnprocessableEntityError("Budget exceeded", response=res, body=res.json()["error"])
    fake_llm.responses = [exc, {"requirements": [_req("쓰이지 않음")]}]

    assert _analyze(client, docs_url, owner).status_code == 202

    assert len(fake_llm.calls) == 1  # 예산 초과(422)는 재시도하지 않고 즉시 실패
    progress = client.get(f"{docs_url}/analysis", headers=owner).json()
    assert (progress["status"], progress["error_code"]) == ("FAILED", "LLM_QUOTA_EXCEEDED")


def test_failure_stops_queued_calls(client, db, owner, docs_url, fake_llm, monkeypatch):
    from app.llm.errors import LLMRateLimitedError

    monkeypatch.setattr(mms_settings, "mms_batch_chars", 60)
    for text in ("가" * 50, "나" * 50, "다" * 50, "라" * 50):
        _add_text(client, docs_url, owner, text)
    monkeypatch.setattr(mms_settings, "mms_analyze_concurrency", 4)  # 한 차례에 4묶음, 일꾼은 1명이라 줄을 섬
    real_pool = runner.ThreadPoolExecutor
    monkeypatch.setattr(runner, "ThreadPoolExecutor", lambda **kw: real_pool(max_workers=1))
    quota = LLMRateLimitedError("LLM_QUOTA_EXCEEDED", "한도")
    fake_llm.responses = [quota] + [{"requirements": [_req("후보", quote=None)]} for _ in range(3)]

    # 레이스: 1번 호출이 실패하면 메인 스레드가 "멈춤" 신호(stop)를 켜는데, 쉬고 있던 일꾼은 GIL 을 계속 들고 있어서
    # 그 신호가 켜지기 전에 바로 다음 호출을 집어가 버릴 수 있다 (CI에서 가끔 실패: assert 4 < 4).
    # 2번째 호출부터는 stop 을 확인하기 전에 살짝 쉬게 해서, 그 사이 메인 스레드가 GIL 을 받아 신호를 켤 여유를 준다
    real_retrying = runner._retrying
    seen = {"n": 0}

    def _retrying_with_delay(call, step, fallback=None):
        index = seen["n"]
        seen["n"] += 1
        inner = real_retrying(call, step, fallback)
        if index == 0:
            return inner

        def delayed(stop):
            time.sleep(0.05)
            return inner(stop)

        return delayed

    monkeypatch.setattr(runner, "_retrying", _retrying_with_delay)

    assert _analyze(client, docs_url, owner).status_code == 202

    assert client.get(f"{docs_url}/analysis", headers=owner).json()["error_code"] == "LLM_QUOTA_EXCEEDED"
    assert len(fake_llm.calls) < 4  # 줄 선 호출을 끝까지 돌리지 않음


def test_retry_limit_then_fails(client, db, owner, docs_url, fake_llm, monkeypatch):
    monkeypatch.setattr(mms_settings, "mms_batch_retries", 1)
    _add_text(client, docs_url, owner)
    fake_llm.responses = [LLMTimeoutError("LLM_TIMEOUT", "늦음"), LLMTimeoutError("LLM_TIMEOUT", "늦음")]

    assert _analyze(client, docs_url, owner).status_code == 202

    assert len(fake_llm.calls) == 2  # 처음 + 다시 1번
    assert client.get(f"{docs_url}/analysis", headers=owner).json()["error_code"] == "LLM_TIMEOUT"
    assert _requirements(db, docs_url) == []


def test_stage_models_come_from_settings(client, db, owner, docs_url, fake_llm, monkeypatch):
    asked = []
    monkeypatch.setattr(runner, "get_chat_model", lambda *, api_key=None, model_name=None: asked.append(model_name) or fake_llm)
    monkeypatch.setattr(mms_settings, "mms_analyze_expand", True)
    monkeypatch.setattr(mms_settings, "mms_extract_model", "fast-model")
    monkeypatch.setattr(mms_settings, "mms_expand_model", " ")  # 비우면 LLM_MODEL (None)
    _add_text(client, docs_url, owner)
    fake_llm.responses = [{"requirements": [_req("이메일 회원가입")]}, {"requirements": []}]

    assert _analyze(client, docs_url, owner).status_code == 202

    assert asked == ["fast-model", None]  # 뽑기, 보강
    assert client.get(f"{docs_url}/analysis", headers=owner).json()["status"] == "SUCCEEDED"


def test_large_document_uses_large_extract_model(client, db, owner, docs_url, fake_llm, monkeypatch):
    asked = []
    monkeypatch.setattr(runner, "get_chat_model", lambda *, api_key=None, model_name=None: asked.append(model_name) or fake_llm)
    monkeypatch.setattr(mms_settings, "mms_extract_model", "normal-model")
    monkeypatch.setattr(mms_settings, "mms_extract_model_large", "large-doc-model")
    monkeypatch.setattr(mms_settings, "mms_large_doc_chars", len(SECRET_TEXT) - 1)  # 이 문서가 "큰 문서"
    _add_text(client, docs_url, owner)
    fake_llm.responses = [{"requirements": [_req("이메일 회원가입")]}]

    assert _analyze(client, docs_url, owner).status_code == 202

    assert asked == ["large-doc-model"]
    assert client.get(f"{docs_url}/analysis", headers=owner).json()["status"] == "SUCCEEDED"


def test_small_document_keeps_extract_model(client, db, owner, docs_url, fake_llm, monkeypatch):
    asked = []
    monkeypatch.setattr(runner, "get_chat_model", lambda *, api_key=None, model_name=None: asked.append(model_name) or fake_llm)
    monkeypatch.setattr(mms_settings, "mms_extract_model", "normal-model")
    monkeypatch.setattr(mms_settings, "mms_extract_model_large", "large-doc-model")
    monkeypatch.setattr(mms_settings, "mms_large_doc_chars", len(SECRET_TEXT))  # 넘지 않음
    _add_text(client, docs_url, owner)
    fake_llm.responses = [{"requirements": [_req("이메일 회원가입")]}]

    assert _analyze(client, docs_url, owner).status_code == 202

    assert asked == ["normal-model"]


def test_fallback_model_after_retries_fail(client, db, owner, docs_url, fake_llm, monkeypatch, caplog):
    asked = []
    monkeypatch.setattr(runner, "get_chat_model", lambda *, api_key=None, model_name=None: asked.append(model_name) or fake_llm)
    monkeypatch.setattr(mms_settings, "mms_fallback_model", "backup-model")
    _add_text(client, docs_url, owner)
    fake_llm.responses = [LLMTimeoutError("LLM_TIMEOUT", "늦음"), {"requirements": [_req("이메일 회원가입")]}]

    with caplog.at_level(logging.WARNING, logger="app.features.maemusae"):
        assert _analyze(client, docs_url, owner).status_code == 202

    assert asked == [None, "backup-model"]  # 뽑기 모델(LLM_MODEL), 대체 모델
    assert len(fake_llm.calls) == 2
    assert client.get(f"{docs_url}/analysis", headers=owner).json()["status"] == "SUCCEEDED"
    assert "AI 분석 대체 모델로 시도 step=extract-1 code=LLM_TIMEOUT" in caplog.text


def test_fallback_not_used_for_errors_that_will_not_change(client, db, owner, docs_url, fake_llm, monkeypatch):
    from app.llm.errors import not_configured

    monkeypatch.setattr(mms_settings, "mms_fallback_model", "backup-model")
    _add_text(client, docs_url, owner)
    fake_llm.responses = [not_configured(), {"requirements": [_req("쓰이지 않음")]}]

    assert _analyze(client, docs_url, owner).status_code == 202

    assert len(fake_llm.calls) == 1
    assert client.get(f"{docs_url}/analysis", headers=owner).json()["error_code"] == "LLM_NOT_CONFIGURED"


# ---- 상세화: 짧게 뽑은 후보를 몇 개씩 자세한 명세로 ----


def test_detail_writes_specs_in_chunks_and_keeps_hidden_mark(client, db, owner, docs_url, fake_llm, monkeypatch):
    monkeypatch.setattr(mms_settings, "mms_analyze_expand", True)
    monkeypatch.setattr(mms_settings, "mms_analyze_detail", True)
    monkeypatch.setattr(runner, "DETAIL_CHUNK", 2)
    _add_text(client, docs_url, owner)
    fake_llm.responses = [
        {"requirements": [_req("이메일 회원가입", question="소셜 가입도?"), _req("카드 결제", quote="카드로 한다")]},
        {"requirements": [_hidden(1, "이메일 인증")]},
        # 후보 3개(회원가입, 이메일 인증, 카드 결제)를 2개·1개로 나눠 보냄
        {
            "items": [
                {"ref": 1, "description": "목적: 가입\n상세 동작:\n- 이메일 입력", "question": "새 질문"},
                {"ref": 2, "description": "목적: 인증\n완료 기준: 인증번호 확인", "question": "유효 시간은?"},
                {"ref": 3, "description": "다른 조각 번호 → 버림"},
            ]
        },
        {"items": [{"ref": 3, "description": "   "}]},  # 빈 답 → 짧은 설명 유지
    ]

    assert _analyze(client, docs_url, owner).status_code == 202

    assert len(fake_llm.calls) == 4  # 뽑기 + 보강 + 상세화 2번
    first_chunk = "\n".join(str(m.content) for m in fake_llm.calls[2])
    assert "[1] 이메일 회원가입 (FUNCTIONAL, HIGH)" in first_chunk and "근거: \"이메일로 가입한다\"" in first_chunk
    assert "이미 있는 질문: 소셜 가입도?" in first_chunk
    assert "[숨은 요구사항]" not in first_chunk  # 표시는 서버가 지킴
    progress = client.get(f"{docs_url}/analysis", headers=owner).json()
    assert (progress["status"], progress["done_steps"], progress["total_steps"]) == ("SUCCEEDED", 3, 3)

    signup, verify, card = _requirements(db, docs_url)
    assert (signup.description, signup.ai_question) == ("목적: 가입\n상세 동작:\n- 이메일 입력", "소셜 가입도?")  # 있던 질문 유지
    assert verify.description == "[숨은 요구사항] '이메일 회원가입' 기능에 필요\n목적: 인증\n완료 기준: 인증번호 확인"
    assert verify.ai_question == "유효 시간은?"
    assert card.description == "카드 결제 설명"


def test_detail_failure_fails_run(client, db, owner, docs_url, fake_llm, monkeypatch):
    monkeypatch.setattr(mms_settings, "mms_analyze_detail", True)
    _add_text(client, docs_url, owner)
    fake_llm.responses = [{"requirements": [_req("이메일 회원가입")]}, LLMTimeoutError("LLM_TIMEOUT", "늦음")]

    assert _analyze(client, docs_url, owner).status_code == 202

    assert client.get(f"{docs_url}/analysis", headers=owner).json()["error_code"] == "LLM_TIMEOUT"
    assert _requirements(db, docs_url) == []


# ---- 실패 ----


def test_llm_error_fails_run_without_partial_results(client, db, owner, docs_url, fake_llm, monkeypatch, caplog):
    monkeypatch.setattr(mms_settings, "mms_batch_chars", 60)
    _add_text(client, docs_url, owner, "가" * 50)
    _add_text(client, docs_url, owner, "나" * 50)
    fake_llm.responses = [
        {"requirements": [_req("첫 묶음 후보", quote=None)]},
        LLMTimeoutError("LLM_TIMEOUT", "AI 응답이 늦어지고 있습니다."),
    ]

    with caplog.at_level(logging.INFO, logger="app.features.maemusae"):
        assert _analyze(client, docs_url, owner).status_code == 202

    progress = client.get(f"{docs_url}/analysis", headers=owner).json()
    assert (progress["status"], progress["error_code"]) == ("FAILED", "LLM_TIMEOUT")
    assert progress["finished_at"] is not None
    assert client.get(docs_url, headers=owner).json()["status"] == "FAILED"
    assert _requirements(db, docs_url) == []  # 첫 묶음 결과도 남지 않음
    assert "code=LLM_TIMEOUT" in caplog.text


def test_failed_restart_keeps_previous_candidates(client, db, owner, docs_url, fake_llm):
    _add_text(client, docs_url, owner)
    fake_llm.responses = [{"requirements": [_req("회원가입")]}, LLMTimeoutError("LLM_TIMEOUT", "늦음")]
    assert _analyze(client, docs_url, owner).status_code == 202
    assert _analyze(client, docs_url, owner, restart=True).status_code == 202

    assert client.get(f"{docs_url}/analysis", headers=owner).json()["status"] == "FAILED"
    assert client.get(docs_url, headers=owner).json()["status"] == "READY"  # 기존 후보를 계속 씀
    assert [r.name for r in _requirements(db, docs_url)] == ["회원가입"]


# ---- 상태 확인 ----


def test_needs_sources(client, owner, docs_url, fake_llm):
    response = _analyze(client, docs_url, owner)
    assert (response.status_code, response.json()["code"]) == (400, "ANALYSIS_NO_SOURCES")


def test_restart_required_then_restart_deletes_all_and_numbers_from_one(client, db, owner, docs_url, fake_llm):
    """다시 분석하면 후보·직접 추가·입력을 모두 지우고 REQ-001 부터 (10/29 결정). 버전 기록은 그대로, saved_at 은 비움"""
    _add_text(client, docs_url, owner)
    fake_llm.responses = [{"requirements": [_req("회원가입"), _req("결제")]}]
    assert _analyze(client, docs_url, owner).status_code == 202
    manual = client.post(
        f"{docs_url}/requirements", json={"name": "직접 추가", "kind": "FUNCTIONAL", "priority": "LOW"}, headers=owner
    ).json()
    assert manual["code"] == "REQ-003"
    client.put(f"{docs_url}/requirements/{manual['id']}/notes/DESCRIPTION", json={"text": "메모"}, headers=owner)
    saved = client.post(f"{docs_url}/versions", headers=owner).json()
    assert saved["version_no"] == 1

    response = _analyze(client, docs_url, owner)
    assert (response.status_code, response.json()["code"]) == (409, "ANALYSIS_RESTART_REQUIRED")

    fake_llm.responses = [{"requirements": [_req("이메일 회원가입")]}]
    assert _analyze(client, docs_url, owner, restart=True).status_code == 202
    rows = db.scalars(select(Requirement).where(Requirement.document_id == _doc_id(docs_url))).all()
    assert [(r.seq, r.name, r.is_manual) for r in rows] == [(1, "이메일 회원가입", False)]
    assert db.scalars(select(RequirementNote)).all() == []
    document = client.get(docs_url, headers=owner).json()
    assert (document["saved_at"], document["last_version_no"], document["manual_count"]) == (None, 1, 0)
    # 남긴 버전은 그대로 (REQ-003 직접 추가와 입력 포함)
    version = client.get(f"{docs_url}/versions/{saved['id']}", headers=owner).json()
    assert [i["code"] for i in version["items"]] == ["REQ-001", "REQ-002", "REQ-003"]
    assert version["items"][2]["notes"][0]["text"] == "메모"


def test_manual_only_document_also_needs_restart(client, owner, docs_url, fake_llm):
    _add_text(client, docs_url, owner)
    client.post(f"{docs_url}/requirements", json={"name": "직접", "kind": "FUNCTIONAL", "priority": "LOW"}, headers=owner)
    response = _analyze(client, docs_url, owner)
    assert (response.status_code, response.json()["code"]) == (409, "ANALYSIS_RESTART_REQUIRED")


def test_busy_and_confirmed_documents(client, db, owner, docs_url, fake_llm, monkeypatch):
    _add_text(client, docs_url, owner)
    monkeypatch.setattr(runner, "run_analysis", lambda run_id: None)  # 분석이 계속 도는 상태로 둠

    assert _analyze(client, docs_url, owner).status_code == 202
    assert client.get(docs_url, headers=owner).json()["status"] == "ANALYZING"
    response = _analyze(client, docs_url, owner)
    assert (response.status_code, response.json()["code"]) == (409, "DOCUMENT_BUSY")
    # 분석 중에는 파일도 못 올림 (M2 규칙 그대로)
    assert client.post(f"{docs_url}/sources", data={"text": "추가"}, headers=owner).json()["code"] == "DOCUMENT_BUSY"

    db.execute(update(Document).where(Document.id == _doc_id(docs_url)).values(status="CONFIRMED"))
    db.commit()
    response = _analyze(client, docs_url, owner)
    assert (response.status_code, response.json()["code"]) == (409, "DOCUMENT_CONFIRMED")


def test_stale_running_analysis_is_cleaned_up(client, db, owner, docs_url, fake_llm, monkeypatch):
    _add_text(client, docs_url, owner)
    monkeypatch.setattr(runner, "run_analysis", lambda run_id: None)  # 서버가 재시작돼 멈춘 분석 흉내
    run_id = _analyze(client, docs_url, owner).json()["run_id"]

    assert client.get(f"{docs_url}/analysis", headers=owner).json()["status"] == "RUNNING"  # 아직 15분 안 지남
    old = datetime.now(UTC) - timedelta(minutes=mms_settings.mms_analyze_stale_minutes + 1)
    db.execute(update(AnalysisRun).where(AnalysisRun.id == run_id).values(updated_at=old))
    db.commit()

    progress = client.get(f"{docs_url}/analysis", headers=owner).json()
    assert (progress["status"], progress["error_code"]) == ("FAILED", "ANALYSIS_INTERRUPTED")
    assert client.get(docs_url, headers=owner).json()["status"] == "FAILED"

    monkeypatch.undo()
    monkeypatch.setattr(runner, "open_session", lambda: nullcontext(db))
    fake_llm.responses = [{"requirements": [_req("회원가입")]}]
    assert _analyze(client, docs_url, owner).status_code == 202  # 다시 누르면 처음부터


def test_result_is_dropped_when_run_was_cleaned_up_meanwhile(client, db, owner, docs_url, fake_llm, monkeypatch):
    _add_text(client, docs_url, owner)
    extract = runner._extract_all

    def cleaned_up_during_ai_call(db_, run, plan, book):
        candidates = extract(db_, run, plan, book)
        # AI 를 부르는 동안 진행률 읽기가 멈춘 분석으로 보고 정리한 상황
        db_.execute(update(AnalysisRun).values(status="FAILED", error_code="ANALYSIS_INTERRUPTED"))
        db_.commit()
        return candidates

    monkeypatch.setattr(runner, "_extract_all", cleaned_up_during_ai_call)
    fake_llm.responses = [{"requirements": [_req("회원가입")]}]
    assert _analyze(client, docs_url, owner).status_code == 202

    assert client.get(f"{docs_url}/analysis", headers=owner).json()["error_code"] == "ANALYSIS_INTERRUPTED"
    assert _requirements(db, docs_url) == []  # 늦게 끝난 결과는 저장하지 않음


def test_no_analysis_yet_returns_null(client, owner, docs_url):
    response = client.get(f"{docs_url}/analysis", headers=owner)
    assert (response.status_code, response.json()) == (200, None)


# ---- 권한 ----


def test_member_can_analyze_master_and_outsider_cannot(client, db, headers, owner, docs_url, fake_llm):
    _add_text(client, docs_url, owner)
    project_id = int(docs_url.split("/")[4])
    member = headers("member01")
    user = db.scalar(select(User).where(User.login_id == "member01"))
    db.add(ProjectMember(project_id=project_id, user_id=user.id, role=MEMBER))
    db.commit()
    master = headers("master01", admin=True)
    outsider = headers("outsider01")

    # MASTER 는 멤버가 아니면 진행률만 보고, 분석은 403 (프로젝트를 이미 볼 수 있으니 404 로 숨기지 않음)
    response = _analyze(client, docs_url, master)
    assert (response.status_code, response.json()["code"]) == (403, "PROJECT_MEMBER_REQUIRED")
    assert _analyze(client, docs_url, outsider).status_code == 404
    assert client.get(f"{docs_url}/analysis", headers=outsider).status_code == 404

    fake_llm.responses = [{"requirements": [_req("회원가입")]}]
    assert _analyze(client, docs_url, member).status_code == 202
    assert client.get(f"{docs_url}/analysis", headers=master).json()["status"] == "SUCCEEDED"


def test_logs_have_no_document_text_or_prompt(client, owner, docs_url, fake_llm, caplog):
    _add_text(client, docs_url, owner)
    fake_llm.responses = [{"requirements": [_req("비밀 후보 이름")]}]
    with caplog.at_level(logging.INFO, logger="app"):
        assert _analyze(client, docs_url, owner, prompt="비밀 지시문").status_code == 202
    assert "AI 분석 끝" in caplog.text
    for secret in ("이메일로 가입한다", "비밀 후보 이름", "비밀 지시문"):
        assert secret not in caplog.text


def test_retry_stops_when_analysis_already_failed():
    import threading

    sent = []
    run = runner._retrying(lambda: sent.append(1), "detail-1")
    stop = threading.Event()
    stop.set()  # 다른 호출이 실패해 분석이 끝난 뒤
    with pytest.raises(runner.AnalysisCancelledError):
        run(stop)
    assert sent == []  # 더 보내지 않음
