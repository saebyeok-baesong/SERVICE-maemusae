# Watch냥

> 밤새 지켜보고, 아침에 보고서 한 장으로 말합니다.

Watch냥은 보안 이벤트와 장애 로그를 쌓아 두고, 사람이 아침에 한 번에 확인할 수 있는 보고서로 만들어 주는 서비스입니다. 인프라·보안·서비스 합반 프로젝트의 **서비스(풀스택)** 저장소입니다.

## 왜 만들었나

- 문제: 보안·장애 로그를 매일 사람이 직접 모으고 정리해 보고하는 일이 반복됩니다. 급한 장애는 누가 언제 조치했는지 흩어져 남습니다.
- 해결: 로그를 자동으로 모아 보고서 초안을 만들고, 사람이 검토·승인한 뒤에만 전달합니다. "AI가 대신 쓰는 것"보다 **"믿고 쓸 수 있는 것"** 을 우선합니다.

## 보고서 2종

| 보고서 | 내용 |
| --- | --- |
| 일일 보고서 | 전날 보안·장애 기록을 요약합니다. 긴급 조치가 있었다면 사후 보고로 함께 적습니다. |
| 긴급 장애 조치 보고서 | 장애가 나면 Discord로 알리고, OPS의 장애 DB를 확인해 초안을 만듭니다. 서비스 쪽 답이 30분 넘게 없으면 먼저 조치한 뒤 보고합니다. |

## 원칙

- 보고서의 모든 항목에 근거(원본 로그 ID 또는 장애 번호)를 연결합니다.
- 사람이 검토·승인한 뒤에만 전달합니다.
- 권한 검증과 조회 기록이 있을 때만 원문을 보여 줍니다.

## 역할 분담

| 팀 | 맡는 일 |
| --- | --- |
| 풀스택(이 저장소) | 대시보드, 로그 목록/상세, 보고서 생성, 검토·승인·전달 |
| 인프라 | 로그 수집, 장애 원인 분석·수정 제안, 배포·운영 |
| 보안 | 로그 형식, 민감정보 마스킹, 공격 검증, 위협 모델링 |

## 흐름

```text
앱(stdout JSON 로그) → 수집 → S3 → 하루 1회 보안 DB → Watch냥(보고서 초안 → 검토·승인 → 전달)
```

## 기술 스택

- 프론트엔드: Next.js (`frontend/`)
- 백엔드: FastAPI, SQLAlchemy, Alembic (`backend/`)
- DB: PostgreSQL 17
- 로그: stdout JSON → S3 → 보안 DB
- 배포: EKS

그 밖의 세부 구성은 추후 업데이트합니다.

## 폴더 구조

```text
frontend/             Next.js + shadcn/ui
backend/              FastAPI + SQLAlchemy + Alembic + PostgreSQL
docker-compose.yml    로컬 DB, 전체 컨테이너 실행(profile app)
compose/              전체 컨테이너 실행용 설정 (backend.env, nginx)
```

## 로컬에서 실행하기

필요한 것: Docker, Node.js, [uv](https://docs.astral.sh/uv/)

```bash
cp backend/.env.example backend/.env
cp frontend/.env.example frontend/.env
docker compose up -d db
cd backend && uv sync && uv run alembic upgrade head && uv run python -m app.users.seed
uv run uvicorn app.main:app --reload
# 다른 터미널
cd frontend && npm install && npm run dev
```

`backend/.env`는 DB 접속정보 등 로컬 기본값 그대로 써도 동작합니다. 실제 AI 분석이 필요하면 `LLM_PROVIDER=openai`와 `OPENAI_API_KEY`를 채우세요(비워 두면 `fake`로 동작).

| 서비스 | 주소 |
| --- | --- |
| 프론트엔드 | http://localhost:3000 |
| 백엔드 API 문서 | http://localhost:8000/docs |

로컬용 관리자 계정은 `backend/.env`의 `SEED_ADMIN_EMAIL`, `SEED_ADMIN_PASSWORD`입니다. **로컬 전용**이니 운영에서는 반드시 바꾸세요.

### 컨테이너로 한 번에 실행하기

백엔드, 프론트엔드, DB, 메일함, 파일 저장소, 앞단 프록시를 모두 컨테이너로 띄웁니다. 운영(EKS)과 같은 경로 구조로 확인할 때 씁니다.

```bash
docker compose --profile app up -d --build --wait
```

| 주소 | 내용 |
| --- | --- |
| http://localhost:8080 | 화면. `/api`는 api 컨테이너로, 나머지는 web 컨테이너로 갑니다 |
| http://localhost:8000/docs | API 문서 |
| http://localhost:8025 | 가입 인증 메일 (Mailpit) |
| http://localhost:9090 | 파일 저장소 (S3Mock) |

- 설정 값은 `compose/backend.env`에 있습니다. 로컬 전용 값만 둡니다.
- AI 분석은 기본이 가짜 LLM(`LLM_PROVIDER=fake`)입니다.
- 포트가 겹치면 루트 `.env`에서 `DB_PORT`, `API_PORT`, `PROXY_PORT`, `S3_PORT`를 바꿉니다.
- 내리기: `docker compose --profile app down` (DB까지 지우려면 `-v`)

### 앞단 프록시 대역 (`FORWARDED_ALLOW_IPS`)

api 이미지는 이 환경 변수에 적은 주소에서 온 요청만 `X-Forwarded-For`, `X-Forwarded-Proto`를 믿습니다. 감사 로그의 접속자 IP(`ip_ref`)가 이 값으로 정해집니다. 쉼표로 여러 개를 적을 수 있고 `10.50.200.0/24` 같은 대역도 됩니다.

| 실행 환경 | 값 |
| --- | --- |
| 호스트에서 `uv run uvicorn` | 필요 없음. 비우면 이 컴퓨터(`127.0.0.1`, `::1`)만 믿습니다 |
| `docker compose --profile app` | `*`. `compose/backend.env`에 들어 있습니다 |
| Render | `*`. Render 환경 변수에 직접 넣습니다 |
| EKS | 로드밸런서가 있는 서브넷 대역. INFRA 저장소의 `api-config`에서 정합니다 |

`*`는 접속자가 직접 보낸 `X-Forwarded-For`도 그대로 믿어 IP를 속일 수 있습니다. 프록시 대역을 아는 환경에서는 쓰지 않습니다.

### 예전 PostgreSQL 16 볼륨이 있다면

DB 이미지가 `postgres:17`로 올라, 16으로 만든 `pgdata` 볼륨은 그대로 시작하지 못합니다. 로컬 데이터를 지워도 되면 아래처럼 새로 만듭니다.

```bash
docker compose down -v
docker compose up -d --wait db
cd backend && uv run alembic upgrade head && uv run python -m app.users.seed
```

데이터를 남겨야 하면 16에서 `pg_dump`로 백업한 뒤 17에 `pg_restore`로 복원합니다.

## 개발할 때

- 작업 규칙은 [`CLAUDE.md`](CLAUDE.md)에 있습니다. 사람도 같은 규칙을 따릅니다.
- 기능 하나당 PR 하나로 올리고, PR의 base는 이 저장소의 `main`입니다.
- 로그 형식 상세는 SPEC 저장소(`saebyeok-baesong/SPEC-watch-nyang`)와 로그 합의 문서를 봅니다.

## 알아 두세요

- 이 저장소는 SNACKCUP/maemusae(MeerKit 스타터)를 포크해 시작했습니다. 코드 곳곳에 `meerkit`, `maemusae` 이름이 남아 있으며, 점차 Watch냥 기준으로 정리합니다.
- 개발 중이라 일부 API는 바뀔 수 있습니다.
