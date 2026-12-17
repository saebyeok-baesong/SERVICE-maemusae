"""로그인·이메일 인증 규칙. 토큰 발급은 core.security, 사용자 조회는 users.repository에 맡깁니다.

메일은 응답을 늦추지 않도록 BackgroundTasks 에 넣어 응답 뒤에 보냅니다.
"""

import logging
import math
from datetime import UTC, datetime, timedelta

from fastapi import BackgroundTasks
from sqlalchemy.orm import Session

from app.audit import service as audit_service
from app.auth import repository as auth_repository
from app.auth.models import (
    EmailVerification,
    LoginIdMail,
    PasswordResetToken,
    RefreshToken,
)
from app.core.config import settings
from app.core.exceptions import AppError
from app.core.security import (
    create_email_verification_token,
    create_token,
    decode_email_verification_token,
    decode_token,
    generate_code,
    generate_token,
    hash_password,
    hash_secret,
    secrets_match,
    verify_dummy_password,
    verify_password,
)
from app.crypto import InvalidPhoneError, email_index
from app.mail import send_mail
from app.users import repository
from app.users import service as user_service
from app.users.models import User

logger = logging.getLogger(__name__)


# 오류 코드 → HTTP 상태. 전역 핸들러(core.exceptions)가 이 값으로 응답합니다.
_STATUS = {
    "INVALID_CREDENTIALS": 401,
    "INACTIVE_USER": 401,
    "WITHDRAWN_USER": 401,
    "ACCOUNT_LOCKED": 429,
    "RATE_LIMITED": 429,
    "EMAIL_TAKEN": 409,
    "INVALID_CODE": 400,
    "INVALID_RESET_TOKEN": 400,
    "INVALID_PASSWORD": 400,
    "SAME_PASSWORD": 400,
    "PASSWORD_NOT_SET": 400,
    "EMAIL_VERIFICATION_REQUIRED": 400,
}


class AuthError(AppError):
    def __init__(self, code: str, message: str, *, retry_after: int | None = None):
        super().__init__(code, message, status_code=_STATUS.get(code, 400), retry_after=retry_after)


def _now() -> datetime:
    return datetime.now(UTC)


def _seconds_until(moment: datetime) -> int:
    return max(1, math.ceil((moment - _now()).total_seconds()))


def _locked_error(locked_until: datetime) -> AuthError:
    seconds = _seconds_until(locked_until)
    return AuthError(
        "ACCOUNT_LOCKED",
        f"로그인 시도가 너무 많습니다. {math.ceil(seconds / 60)}분 후 다시 시도해 주세요.",
        retry_after=seconds,
    )


def _record_login_failure(db: Session, user: User) -> bool:
    user.failed_login_count = (user.failed_login_count or 0) + 1
    max_attempts = settings.login_lock_max_attempts
    newly_locked = False
    if max_attempts > 0 and user.failed_login_count >= max_attempts:
        user.locked_until = _now() + timedelta(minutes=settings.login_lock_minutes)
        user.failed_login_count = 0
        newly_locked = True
    db.commit()
    return newly_locked


def authenticate(db: Session, login_id: str, password: str) -> User:
    user = repository.get_by_login_id(db, login_id.strip().lower())
    if user is None or user.deleted_at is not None or not user.has_password:
        verify_dummy_password(password)
        audit_service.record_event(
            db,
            event_name="auth.login_failed",
            level="WARN",
            outcome="failure",
            subject_login_id=login_id,
            error_code="INVALID_CREDENTIALS",
        )
        raise AuthError("INVALID_CREDENTIALS", "아이디 또는 비밀번호가 올바르지 않습니다.")
    if user.locked_until is not None and user.locked_until > _now():
        audit_service.record_event(
            db,
            event_name="auth.login_failed",
            level="WARN",
            outcome="failure",
            subject_login_id=login_id,
            rule_id="A-01",
            error_code="ACCOUNT_LOCKED",
        )
        raise _locked_error(user.locked_until)
    if not verify_password(password, user.hashed_password):
        newly_locked = _record_login_failure(db, user)
        if newly_locked and user.locked_until is not None:
            ev = audit_service.record_event(
                db,
                event_name="auth.login_failed",
                level="WARN",
                outcome="failure",
                subject_login_id=login_id,
                rule_id="A-01",
                error_code="ACCOUNT_LOCKED",
                failed_count=settings.login_lock_max_attempts,
                lock_threshold=settings.login_lock_max_attempts,
            )
            audit_service.open_incident(
                db,
                rule_id="A-01",
                severity="P4",
                detection_event=ev,
                detection_meta={
                    "attempts": settings.login_lock_max_attempts,
                    "lock_minutes": settings.login_lock_minutes,
                },
                resources=[("user", user.id, "affected")],
            )
            raise _locked_error(user.locked_until)
        audit_service.record_event(
            db,
            event_name="auth.login_failed",
            level="WARN",
            outcome="failure",
            subject_login_id=login_id,
            error_code="INVALID_CREDENTIALS",
            failed_count=user.failed_login_count,
        )
        raise AuthError("INVALID_CREDENTIALS", "아이디 또는 비밀번호가 올바르지 않습니다.")
    if user.deactivated_at is not None:
        audit_service.record_event(
            db,
            event_name="auth.login_failed",
            level="WARN",
            outcome="failure",
            subject_login_id=login_id,
            error_code="WITHDRAWN_USER",
        )
        raise AuthError("WITHDRAWN_USER", "탈퇴한 계정입니다.")
    if not user.is_active:
        audit_service.record_event(
            db,
            event_name="auth.login_failed",
            level="WARN",
            outcome="failure",
            subject_login_id=login_id,
            error_code="INACTIVE_USER",
        )
        raise AuthError("INACTIVE_USER", "비활성화된 계정입니다. 관리자에게 문의하세요.")

    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = _now()
    db.commit()
    audit_service.record_event(
        db,
        event_name="auth.login_succeeded",
        level="INFO",
        outcome="success",
        actor_user_id=user.id,
    )
    return user


# ---- 토큰 발급·갱신·로그아웃 (#55) ----

# 여러 탭이 거의 동시에 갱신하면 둘째 요청은 방금 바뀐 토큰을 들고 옵니다. 이 시간 안이면 도난으로 보지 않고
# 액세스 토큰만 다시 줍니다 (쿠키는 첫 요청이 받은 새 토큰 그대로)
REFRESH_REUSE_GRACE_SECONDS = 10


def _new_refresh_token(db: Session, user: User, family_id: str | None) -> tuple[str, RefreshToken]:
    token = create_token(user.id, "refresh")
    row = RefreshToken(
        user_id=user.id,
        token_hash=hash_secret(token),
        family_id=family_id or generate_token(),
        expires_at=_now() + timedelta(days=settings.refresh_token_expire_days),
    )
    auth_repository.add(db, row)
    return token, row


def issue_tokens(db: Session, user: User) -> tuple[str, str]:
    """로그인 성공: (액세스 토큰, 리프레시 토큰). 리프레시 토큰은 해시로 기록해 두고 새 family 를 엽니다"""
    refresh, _ = _new_refresh_token(db, user, None)
    db.commit()
    return create_token(user.id, "access"), refresh


def refresh_tokens(db: Session, token: str) -> tuple[str, str | None] | None:
    """리프레시 쿠키로 (새 액세스 토큰, 새 리프레시 토큰). 새 리프레시 토큰이 None 이면 쿠키를 그대로 둡니다.

    기록에 없거나 만료·폐기된 토큰, 막힌 회원이면 None. 이미 회전된 토큰이 유예 시간 뒤에 다시 오면 복사된 것으로 보고
    같은 family 를 모두 폐기합니다. 로그에는 토큰 값을 남기지 않습니다.
    """
    now = _now()
    row = auth_repository.get_refresh_token_by_hash(db, hash_secret(token))
    if row is None or row.expires_at <= now:
        return None
    user = user_from_token(db, token, "refresh")
    if user is None or user.id != row.user_id:
        if row.revoked_at is None:  # 비활성화·탈퇴·비밀번호 변경 전 토큰: 다시 쓰이지 않게 바로 폐기
            row.revoked_at = now
            db.commit()
        return None
    if row.revoked_at is not None:
        if row.replaced_by_id is None:  # 로그아웃·전체 폐기한 토큰
            return None
        if now - row.revoked_at <= timedelta(seconds=REFRESH_REUSE_GRACE_SECONDS):
            # 유예는 바뀐 새 토큰이 아직 살아 있을 때만 줍니다. 그 사이 로그아웃했으면 옛 쿠키로 다시 들어오지 못합니다
            replacement = auth_repository.get_refresh_token(db, row.replaced_by_id)
            if replacement is None or replacement.revoked_at is not None:
                return None
            return create_token(user.id, "access"), None
        revoked = auth_repository.revoke_refresh_family(db, row.family_id, now)
        db.commit()
        logger.warning("리프레시 토큰 재사용 감지: 같은 로그인의 토큰 폐기 user_id=%s revoked=%s", user.id, revoked)
        ev = audit_service.record_event(
            db,
            event_name="auth.refresh_reused",
            level="ERROR",
            outcome="failure",
            actor_user_id=user.id,
            rule_id="A-03",
            revoked_count=revoked,
        )
        audit_service.open_incident(
            db,
            rule_id="A-03",
            severity="P2",
            detection_event=ev,
            detection_meta={"revoked_count": revoked},
            resources=[("user", user.id, "affected")],
        )
        return None
    new_token, new_row = _new_refresh_token(db, user, row.family_id)
    row.revoked_at = now
    row.replaced_by_id = new_row.id
    db.commit()
    return create_token(user.id, "access"), new_token


def revoke_refresh_token(db: Session, token: str) -> None:
    """로그아웃: 이 기기(같은 로그인 family)의 리프레시 토큰을 모두 폐기 (다른 기기는 그대로).

    방금 회전돼 옛 토큰이 된 쿠키로 로그아웃해도 새 토큰까지 함께 막히도록 family 단위로 폐기합니다.
    """
    row = auth_repository.get_refresh_token_by_hash(db, hash_secret(token))
    if row is not None:
        auth_repository.revoke_refresh_family(db, row.family_id, _now())
        db.commit()


def user_from_token(db: Session, token: str, token_type: str) -> User | None:
    claims = decode_token(token, token_type)  # type: ignore[arg-type]
    if claims is None:
        return None
    user = repository.get_by_id(db, claims.user_id)
    if user is None or not user.is_active or user.deactivated_at is not None:
        return None
    # 비밀번호를 바꾸기 전에 발급된 토큰은 거부합니다 (iat가 초 단위라 같은 초에 발급된 토큰은 허용)
    if user.password_changed_at is not None and claims.issued_at < int(
        user.password_changed_at.timestamp()
    ):
        return None
    return user


# ---- 메일 발송 횟수 제한 (인증번호·비밀번호 재설정·아이디 찾기 공통) ----


def mail_retry_after(count_today: int, first_today: datetime | None, last: datetime | None) -> int | None:
    """보내면 안 되는 상황이면 기다려야 할 초, 보내도 되면 None"""
    now = _now()
    if last is not None and settings.mail_cooldown_seconds > 0:
        next_allowed = last + timedelta(seconds=settings.mail_cooldown_seconds)
        if next_allowed > now:
            return _seconds_until(next_allowed)
    if count_today >= settings.mail_daily_limit and first_today is not None:
        return _seconds_until(first_today + timedelta(days=1))
    return None


# ---- 가입 전 이메일 인증 ----

INVALID_CODE_MESSAGE = "인증번호가 올바르지 않거나 만료되었습니다."


def send_email_code(db: Session, tasks: BackgroundTasks, email: str) -> None:
    email = email.strip().lower()
    if repository.get_by_email(db, email):
        raise AuthError("EMAIL_TAKEN", "이미 가입된 이메일입니다.")
    count, first, last = auth_repository.email_codes_since(db, email, _now() - timedelta(days=1))
    retry_after = mail_retry_after(count, first, last)
    if retry_after is not None:
        raise AuthError("RATE_LIMITED", "잠시 후 다시 시도해 주세요.", retry_after=retry_after)

    code = generate_code()
    now = _now()
    auth_repository.add(
        db,
        EmailVerification(
            email_hash=email_index(email),
            code_hash=hash_secret(code),
            expires_at=now + timedelta(minutes=settings.email_code_expire_minutes),
            created_at=now,
        ),
    )
    db.commit()
    tasks.add_task(
        send_mail,
        email,
        "email_code",
        {"code": code, "expire_minutes": settings.email_code_expire_minutes},
    )


def verify_email_code(db: Session, email: str, code: str) -> str:
    """인증번호가 맞으면 가입에 붙일 증표(token)를 돌려줍니다."""
    email = email.strip().lower()
    row = auth_repository.latest_pending_email_code(db, email)
    if (
        row is None
        or row.expires_at <= _now()
        or row.attempts >= settings.email_code_max_attempts
    ):
        raise AuthError("INVALID_CODE", INVALID_CODE_MESSAGE)
    if not secrets_match(code.strip(), row.code_hash):
        row.attempts += 1
        db.commit()
        raise AuthError("INVALID_CODE", INVALID_CODE_MESSAGE)
    row.verified_at = _now()
    db.commit()
    return create_email_verification_token(row.id, email)


def issue_verified_email_proof(db: Session, email: str) -> str:
    """서비스가 다른 방법(예: 초대 링크 토큰)으로 메일함 소유를 이미 확인한 이메일에 가입 증표를 줍니다.

    인증번호 확인(verify_email_code)과 같은 "확인됨" 기록을 남기고 같은 1회용 증표를 돌려주므로,
    가입(signup)·만료·정리 명령은 그대로 동작합니다. HTTP로 열지 말고, 메일함 소유를 확인한 서비스 코드에서만 부르세요.
    """
    email = email.strip().lower()
    if repository.get_by_email(db, email):
        raise AuthError("EMAIL_TAKEN", "이미 가입된 이메일입니다.")
    now = _now()
    row = EmailVerification(
        email_hash=email_index(email),
        code_hash=hash_secret(generate_token()),  # 입력할 번호가 없으므로 아무도 모르는 값
        expires_at=now,
        verified_at=now,
        created_at=now,
    )
    auth_repository.add(db, row)
    db.commit()
    logger.info("확인된 이메일 증표 발급 verification_id=%s", row.id)
    return create_email_verification_token(row.id, email)


def consume_email_verification(db: Session, token: str | None, email: str) -> None:
    """가입할 때 증표를 확인하고 사용 처리합니다. commit은 가입과 함께 합니다."""
    decoded = decode_email_verification_token(token) if token else None
    row = None
    if decoded is not None and decoded[1] == email.strip().lower():
        row = auth_repository.get_email_verification(db, decoded[0])
    if row is None or row.verified_at is None or row.used_at is not None:
        raise AuthError(
            "EMAIL_VERIFICATION_REQUIRED", "이메일 인증을 완료해 주세요. (인증이 만료되었으면 다시 받아 주세요)"
        )
    row.used_at = _now()


def signup(db: Session, data: dict, *, verification_token: str | None) -> User:
    """가입. 이메일 인증 증표 확인 → 계정·약관 동의 저장을 한 트랜잭션으로 처리합니다."""
    verified = False
    if settings.signup_email_verification_required or verification_token:
        consume_email_verification(db, verification_token, data["email"])
        verified = True
    return user_service.create_user(db, **data, email_verified=verified)


# ---- 아이디 찾기 ----


def request_login_id(db: Session, tasks: BackgroundTasks, email: str) -> None:
    """가입한 이메일로 아이디를 메일로 보냅니다. 가입 여부를 알려 주지 않도록 어떤 경우에도 조용히 끝납니다.

    아이디는 메일 본문에만 넣고 로그에는 남기지 않습니다 (회원 번호만 남김).
    """
    user = repository.get_by_email(db, email.strip().lower())
    if user is None or not user.is_active or user.deactivated_at is not None or user.deleted_at is not None:
        return
    _send_login_id_mail(db, tasks, user)


def request_login_id_by_phone(db: Session, tasks: BackgroundTasks, name: str, phone: str) -> None:
    """이름과 전화번호가 맞는 계정마다 가입한 이메일로 아이디를 보냅니다 (계획 23 §8-2, 1단계).

    맞든 틀리든, 번호 형식이 틀려도 조용히 끝납니다 (가입 여부를 알려 주지 않음). 로그에는 회원 번호만 남깁니다.
    """
    try:
        users = repository.active_by_name_and_phone(db, name.strip(), phone)
    except InvalidPhoneError:
        return
    for user in users:
        _send_login_id_mail(db, tasks, user)


def _send_login_id_mail(db: Session, tasks: BackgroundTasks, user: User) -> None:
    """아이디 메일 1통 (같은 회원 60초 간격·하루 10회, 이메일·전화번호 찾기가 같은 한도를 씀)"""
    count, first, last = auth_repository.login_id_mails_since(db, user.id, _now() - timedelta(days=1))
    if mail_retry_after(count, first, last) is not None:
        logger.info("아이디 찾기 메일 제한으로 건너뜀 user_id=%s", user.id)
        return
    auth_repository.add(db, LoginIdMail(user_id=user.id, created_at=_now()))
    db.commit()
    tasks.add_task(
        send_mail,
        user.email,
        "login_id",
        {
            "name": user.name,
            "login_id": user.login_id,
            "has_password": user.has_password,
            "login_link": settings.frontend_base_url.rstrip("/"),
        },
    )


# ---- 비밀번호 찾기·재설정·변경 ----

INVALID_RESET_MESSAGE = "링크가 만료되었거나 이미 사용되었습니다."


def _set_password(db: Session, user: User, new_password: str) -> None:
    now = _now()
    user.hashed_password = hash_password(new_password)
    user.has_password = True  # 소셜 가입 계정도 재설정 메일로 비밀번호를 만들면 아이디 로그인 가능
    user.password_changed_at = now  # 이전에 발급된 토큰(다른 기기 로그인)은 더 이상 통하지 않음
    user.failed_login_count = 0
    user.locked_until = None
    auth_repository.expire_reset_tokens(db, user.id, now)
    auth_repository.revoke_user_refresh_tokens(db, user.id, now)  # 모든 기기 로그아웃


def request_password_reset(db: Session, tasks: BackgroundTasks, email: str) -> None:
    """가입 여부를 알려 주지 않도록 어떤 경우에도 조용히 끝납니다 (라우터는 항상 같은 응답)."""
    user = repository.get_by_email(db, email.strip().lower())
    if user is None or not user.is_active or user.deactivated_at is not None:
        return
    count, first, last = auth_repository.reset_tokens_since(db, user.id, _now() - timedelta(days=1))
    if mail_retry_after(count, first, last) is not None:
        logger.info("비밀번호 재설정 메일 제한으로 건너뜀 user_id=%s", user.id)
        return

    raw = generate_token()
    now = _now()
    auth_repository.expire_reset_tokens(db, user.id, now)  # 이전 링크는 무효
    auth_repository.add(
        db,
        PasswordResetToken(
            user_id=user.id,
            token_hash=hash_secret(raw),
            expires_at=now + timedelta(minutes=settings.password_reset_expire_minutes),
            created_at=now,
        ),
    )
    db.commit()
    link = f"{settings.frontend_base_url.rstrip('/')}/reset-password?token={raw}"
    tasks.add_task(
        send_mail,
        user.email,
        "password_reset",
        {"name": user.name, "link": link, "expire_minutes": settings.password_reset_expire_minutes},
    )


def reset_password(db: Session, token: str, new_password: str) -> None:
    row = auth_repository.get_reset_token_by_hash(db, hash_secret(token))
    if row is None or row.used_at is not None or row.expires_at <= _now():
        raise AuthError("INVALID_RESET_TOKEN", INVALID_RESET_MESSAGE)
    user = repository.get_by_id(db, row.user_id)
    if user is None or not user.is_active or user.deactivated_at is not None:
        raise AuthError("INVALID_RESET_TOKEN", INVALID_RESET_MESSAGE)
    _set_password(db, user, new_password)
    db.commit()


def change_password(db: Session, user: User, current_password: str, new_password: str) -> None:
    if not user.has_password:
        raise AuthError("PASSWORD_NOT_SET", "비밀번호가 없는 계정입니다. 비밀번호 찾기로 먼저 설정해 주세요.")
    if not verify_password(current_password, user.hashed_password):
        raise AuthError("INVALID_PASSWORD", "현재 비밀번호가 올바르지 않습니다.")
    if current_password == new_password:
        raise AuthError("SAME_PASSWORD", "새 비밀번호가 현재 비밀번호와 같습니다.")
    _set_password(db, user, new_password)
    db.commit()
