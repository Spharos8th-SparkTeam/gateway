# gateway

ReSpark API Gateway입니다. 클라이언트 요청을 서비스로 라우팅하고, Access Token을 검증한 뒤 내부 식별 헤더를 붙입니다.

## 채팅 REST / WebSocket

| 경로 | 대상 |
| :--- | :--- |
| `/api/v1/chats/**` | `lb://backend-chat` |
| `/ws`, `/ws/**` (Upgrade: websocket) | `lb:ws://backend-chat` |

- 채팅 REST는 Gateway에서 회원 Access Token을 검증한다.
- WebSocket 핸드셰이크는 Gateway 필터를 통과하고, STOMP `CONNECT` Authorization은 backend-chat이 회원 Access Token으로 검증한다.
- `JWT_SECRET_BASE64`·`JWT_ISSUER`·`JWT_AUDIENCE`는 **회원 서비스와 동일**해야 한다. 기본값 Secret만 쓰면 로컬 채팅이 401이 난다.

## 실행 방법

### 사전 준비

- JDK 17
- Eureka
- `.env.example`을 복사해 프로젝트 루트 `.env`를 구성한다 (`spring.config.import`로 로드)

### 환경변수

| 변수 | 설명 |
| :--- | :--- |
| `JWT_SECRET_BASE64` | 회원 Access Token HS256 Secret(Base64) |
| `JWT_ISSUER` | Access Token iss |
| `JWT_AUDIENCE` | Access Token aud |
| `GATEWAY_INTERNAL_TOKEN_SECRET` | Internal Token Secret (Access Token Secret과 달라야 함) |
| `EUREKA_CLIENT_SERVICEURL_DEFAULTZONE` | Eureka 주소. 로컬은 `http://127.0.0.1:8761/eureka/` 권장 |
| `SERVER_PORT` | 기본 `8000` |

### 실행

```bash
./gradlew bootRun
```

## 협업 및 Git 브랜치 전략

- 브랜치는 `main` / `develop` / `feature`만 사용한다.
- Issue 생성 후 `feature`에서 작업하고 `develop`으로 PR한다.
