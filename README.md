# BLACKWALL

BLACKWALL은 관리 중인 HTTP 서비스 앞에서 동작하는 Rust 기반 자동 방어 데몬입니다. ARTEX의 에셋 그래프와 활동 이력을 연결하는 구조를 가져와, 같은 에셋 ID로 서비스 의존성, 현재 상태, 방어 관측, 에이전트 제안, 집행 결과를 조회합니다.

```mermaid
flowchart LR
    Client["HTTP 클라이언트"] --> Reflex["Reflex · 요청 입장 판단"]
    Reflex -->|허용| Upstream["지정된 업스트림"]
    Reflex -->|한도 초과| Limited["HTTP 429"]
    Reflex -. "표본 이벤트" .-> Graphs["에셋 그래프 · 상태·이벤트 그래프"]
    Upstream -. "응답 상태" .-> Graphs
    Graphs --> Rules["Reflex · 결정론적 병렬 분석"]
    Graphs -. "관측 요약" .-> Cerebral["Cerebral · LLM 계획 및 병렬 위임"]
    Rules --> Policy["Policy · 권한과 집행 범위"]
    Cerebral --> Policy
    Policy -. "기간 한정 IP·경로 정책" .-> Reflex
    Graphs --> Socket["운영자용 Unix 소켓"]
    Socket -. "권한 우회 · 데이터 노출 · 무결성 위반 신고" .-> Reflex
    Upstream --> Contract["응답 형식 · 크기 검사"]
    Contract -. "위반 표본" .-> Graphs
```

| 크레이트 | 역할 |
| --- | --- |
| `blackwall-reflex` | 고정 크기 IP 테이블과 토큰 버킷으로 요청을 판정합니다. 별도 스레드에서 세 규칙 워커가 요청 압력·서비스 무결성·의존성 영향을 검사합니다. 최근 10초 안에 같은 IP의 초과 표본이 세 건 이상이면 추가 대응을 검토합니다. |
| `blackwall-cerebral` | LLM 플래너가 사건별 질문을 만들고 2~3개의 전문 에이전트를 병렬 호출합니다. 보고서를 종합해 정책에 제안합니다. 설정이 없으면 모델을 호출하지 않습니다. |
| `blackwall-graph` | 두 엔진이 공유하는 에셋·상태·이벤트 그래프와 제안 및 집행 기록을 정의합니다. |
| `blackwall-policy` | 관측·집행 모드, 요청 예산, 에이전트가 적용 가능한 제한과 기간을 시작 시 검증합니다. 중요 서비스에는 관측 모드만 허용합니다. |
| `blackwall-event`, `blackwall-daemon` | 공유 타입, HTTP/1 프록시, 제한된 큐, 실행기, 운영자 소켓을 제공합니다. |

Reflex는 에이전트의 응답을 기다리지 않습니다. 이벤트 큐가 차면 표본이나 실행기 응답이 유실될 수 있고, `metrics.dropped_messages`에 건수를 표시합니다. IP 테이블에서 해당 버킷에 새 항목을 넣을 공간이 없으면 미등록 IP에 공용 `overflow` 예산을 사용합니다. IP는 TCP 연결 상대를 기준으로 구분하므로 NAT나 앞단 프록시를 공유하는 클라이언트는 같은 예산을 사용합니다. HTTP 429 응답에는 `Retry-After: 1`과 `Cache-Control: no-store`를 넣습니다. [RFC 6585 §4](https://www.rfc-editor.org/rfc/rfc6585.html#section-4)

### 공유 IP에서의 요청 배분

Reflex는 HTTP/1.1 연결마다 최근 요청 간격을 추적합니다. 기본 IP 예산의 절반 이하 속도에 해당하는 간격이 연속 두 번이면 저속 흐름으로 봅니다. 이후 1초 동안 기본 속도를 초과하는 간격이 세 번 연속인 흐름은 버스트가 2 이상인 기본·임시 버킷에서 마지막 토큰 한 개를 남깁니다. 새 연결을 열어도 IP 예산은 늘어나지 않습니다. 연결 종료 시 개별 이력은 사라지며 클라이언트가 보낸 헤더나 경로를 식별자로 쓰지 않습니다.

이는 연결별 속도에 따른 우선 처리입니다. 한 연결에 여러 사용자가 섞이거나 연결을 자주 교체하면 구분이 어렵습니다. 여러 저속 흐름이 합쳐서 한도를 넘으면 일부 요청이 거부될 수 있습니다. 기본 한도 초과는 우선 처리나 임시 제한과 별개의 버킷으로 측정합니다.

## 에이전트 접근 경고

BLACKWALL은 비인가 접근이 금지되며 위법일 수 있다는 고정 문구를 서비스 로그에 기록합니다. 권한이 없다면 중단하고 소유자의 승인을 받으라는 안내입니다. 경고는 정보 제공용입니다. 외부 도구가 HTTP 응답을 모델에 전달하는지, 해당 모델이 작업을 중단하는지는 보장할 수 없습니다. 경고 자체나 클라이언트의 자기 선언은 집행 권한을 부여하지 않습니다. 운영자가 확인한 출발지도 경로별 실제 거부 증거가 필요합니다.

[집행 모드 예제](examples/agent-notice.json)의 최상위 `agent_notice`가 기본 설정입니다. 설정 파일 변경 후 데몬을 재시작합니다.

| 근거 | 기록 기준 |
| --- | --- |
| `repeated_fast_pressure` | 같은 TCP 연결에서 고속 요청 중 기본 한도 초과 표본이 1~10초 간격으로 두 번 발생하면 2초 동안 고속 흐름의 자동화를 의심합니다. 공유 IP의 다른 연결이나 공용 overflow 표본은 근거로 쓰지 않습니다. |
| `declared_product` | User-Agent 첫 제품명이 `agent_products`와 일치하고 요청 압력 또는 거부가 확인된 경우입니다. 기본값 `ARTEX`는 설정 예시이며 실제 도구의 신원을 인증하지 않습니다. |
| `operator_confirmed` | 운영자가 별도로 검증한 전용 TCP 상대 주소를 `confirmed_agent_peers`에 지정하면 일반 요청도 관측으로 기록합니다. 공유 NAT나 프록시 주소를 지정하면 그 뒤의 모든 연결에 적용됩니다. |

앞의 두 근거는 `suspected`, 마지막 근거만 `confirmed`입니다. 자동화 여부와 접근 권한은 별개입니다. 한도 초과나 HTTP 거부만으로 위법성이나 LLM 사용을 단정하지 않습니다.

- `observe`에서는 감사 로그만 남깁니다. `enforce`에서는 대상 요청에 대한 Reflex 429 본문과 `Blackwall-Notice` 응답 헤더에도 안내합니다. 업스트림이 401·403·429로 거부하면 경고 헤더와 `Cache-Control: no-store`를 추가하고 상태 코드, 인증 챌린지와 본문은 유지합니다. 성공 응답에는 경고를 추가하지 않습니다. `Blackwall-Notice`는 예약 헤더이며 클라이언트나 업스트림에서 받은 값은 제거합니다.
- 서비스의 표준 오류에서 `blackwall.agent_notice` JSON 행을 수집합니다. 에셋 ID, 시작 후 경과 ms, TCP 상대 IP, 근거, 신뢰 수준, 처리 결과, 안내 문구가 포함됩니다. 원문 URL·본문·헤더 값은 경고에 포함하지 않습니다. IP를 포함하므로 로그 열람과 보존 기간을 제한하세요.
- 같은 IP·근거·결과의 로그는 60초에 한 번, 전체는 초당 최대 8건입니다. 별도 쓰기 스레드와 64건 큐를 사용합니다. 로그 제한은 HTTP 경고 빈도에 영향을 주지 않습니다. `blackwall status`의 `agent_notice`에서 큐에 넣은 수(`queued`), 억제 수(`suppressed`), 큐 초과·쓰기 오류 수(`dropped`)를 확인합니다. 비동기 로그는 종료 직전 유실될 수 있습니다. `enabled: false`로 경고를 끕니다.

## 실행

Linux에서 자체 테스트용 업스트림을 `127.0.0.1:8081`에 띄우거나 [예제 설정](examples/observe.json)의 `upstream`을 관리 중인 서비스 주소로 지정합니다. 예제는 루프백의 `8080`에서 관측 모드로 실행됩니다.

```sh
cargo build --locked --release
target/release/blackwall validate examples/observe.json
install -d -m 0700 ./run
target/release/blackwall serve examples/observe.json ./run/control.sock
```

다른 터미널에서 상태와 최근 판단 이력을 조회할 수 있습니다.

```sh
target/release/blackwall status ./run/control.sock
target/release/blackwall integrity ./run/control.sock 2 degraded
```

- `asset_graph.assets`는 ID별 에셋 목록입니다. `asset_graph.dependencies`의 `source`는 `target`에 의존합니다.
- `states`에는 에셋별 위협 상태와 무결성이 있습니다. 위협 상태는 최근 10초에 관측한 요청 압력을 기준으로 합니다. 업스트림 무결성은 마지막 응답 헤더의 상태 코드나 연결 결과를 반영합니다. `integrity` 명령은 등록된 의존 에셋의 운영자 관측치를 기록합니다.
- `event_graph`는 최근 이벤트의 순환 기록입니다. `previous_on_asset`은 같은 에셋의 이전 이벤트를, `caused_by`는 관측 → 제안 → 실행 결과의 관계를 나타냅니다. 시간은 프로세스가 시작된 뒤의 단조 시간(ms)입니다.
- 상태와 이력은 프로세스 메모리에 보관합니다. 소켓은 소유자 전용 디렉터리에 바인딩되고 권한은 `0600`입니다. `SIGTERM`과 `SIGINT`에서 기존 HTTP 연결에 최대 2초를 주고 소켓 파일을 정리합니다.

### Docker Compose 공식 배포

Linux에서 [기본 Compose 파일](compose.yaml)을 사용합니다. [배포 가이드](docs/compose.md)에 모델과 키 준비, 모드 전환, 상태 확인, 실제 배포 시험 절차가 있습니다.

| 구성 | 실행 서비스 | 사용 파일 |
| --- | --- | --- |
| 기본 관측 | `blackwall` | `compose.yaml` |
| 외부 추론 호스트 또는 관리형 API (운영 권장) | `blackwall` | 기본 파일과 [compose.api.yaml](compose.api.yaml) |
| 로컬 CPU 추론 | `blackwall`, `llm` | 기본 파일과 [compose.local.yaml](compose.local.yaml) |
| 로컬 NVIDIA CUDA 추론 | `blackwall`, `llm` | 로컬 CPU 구성에 [compose.cuda.yaml](compose.cuda.yaml) 추가 |

```sh
docker compose up --build -d --wait
docker compose exec -T blackwall blackwall status /run/blackwall/control.sock
docker compose down
```

기본값은 루프백 `127.0.0.1:8080`에서 `127.0.0.1:8081`로 전달하는 관측 모드입니다. Cerebral이 로컬 추론 서버와 외부 API 양쪽의 조사 계획, 병렬 분석, 최종 판단을 담당합니다. 운영 환경에서는 별도 추론 호스트나 관리형 HTTPS API에 연결하면 서비스 호스트에 모델 컨테이너, GGUF 파일, GPU가 필요 없습니다. 로컬 CUDA 구성에서는 추론 컨테이너에만 GPU를 할당합니다. 두 방식 모두 Reflex는 모델 응답을 기다리지 않고 요청을 처리합니다.

### 단일 OCI 컨테이너 직접 실행

전체 배포 단위는 [OCI 컨테이너](Dockerfile)입니다. Rust 프록시, Reflex, 정책, 그래프, Cerebral 클라이언트, 웹 대시보드와 CLI를 한 실행 파일로 빌드합니다. 호스트의 기존 서비스나 별도 모델 서버에 연결하며 이미지에는 모델 가중치와 API 키를 넣지 않습니다. HTTP·Unix 소켓, 파일 권한, SIGTERM·SIGHUP, Tokio·Rayon 스레드를 그대로 사용하기 위해 Linux 컨테이너를 선택했습니다. 전체 데몬의 WASM 이식에는 이 기능을 제공하는 호스트 연동이 필요합니다. 향후 독립적인 정책 계산을 이식할 때 WASM을 다시 평가할 수 있습니다.

아래는 Linux 호스트와 루프백을 공유하는 예입니다. 호스트 네트워크를 쓰면 데몬에서 호스트의 다른 로컬 서비스에도 접근할 수 있습니다. 격리가 필요한 환경은 서비스와 같은 Pod에서 루프백을 공유하거나 별도 네트워크와 적절한 숫자 IP를 구성합니다. 대시보드는 루프백 전용입니다.

```sh
docker build -t blackwall:local .
python3 -B tests/container_smoke.py
docker run -d --rm --name blackwall --network host --read-only --cap-drop ALL \
  --security-opt no-new-privileges \
  --tmpfs /run/blackwall:rw,noexec,nosuid,nodev,mode=0700,uid=65532,gid=65532 \
  --mount "type=bind,src=$PWD/examples,dst=/etc/blackwall,readonly" \
  blackwall:local serve /etc/blackwall/observe.json /run/blackwall/control.sock
docker exec blackwall blackwall status /run/blackwall/control.sock
docker logs blackwall
docker stop blackwall
```

위 예제는 관측 모드입니다. 경고 집행 시험은 `observe.json`을 `agent-notice.json`으로 교체합니다. 실배포에서는 전용 설정 디렉터리를 읽기 전용으로 마운트합니다. 기본 명령은 `/etc/blackwall/config.json`을 사용합니다. 기본 실행 계정은 UID·GID 65532이며 설정 파일과 대시보드 토큰을 이 계정이 읽을 수 있어야 합니다. 제어 소켓 디렉터리는 0700, 토큰 파일은 0600을 사용합니다. 호스트에서 구동하는 추론 서버가 GPU를 관리하면 BLACKWALL 자체에 GPU 장치를 마운트할 필요가 없습니다.

## 웹 대시보드

[대시보드 예제 설정](examples/dashboard.json)은 `127.0.0.1:8765`에 읽기 전용 운영 화면을 엽니다. 토큰 파일은 설정 파일 위치를 기준으로 해석합니다. 기존 토큰이 있으면 그대로 사용합니다.

```sh
cargo build --locked --release
install -d -m 0700 ./run
(umask 077 && set -C && openssl rand -hex 32 > ./run/dashboard.token)
target/release/blackwall serve examples/dashboard.json ./run/control.sock
```

브라우저에서 [로컬 대시보드](http://127.0.0.1:8765/)를 열고 `run/dashboard.token`의 값을 입력합니다. **Overview**는 최근 5분의 요청율과 워커별 최신 판단을 표시합니다. **Assets**에서는 에셋의 무결성과 의존 방향을 탐색하고, **Events**에서는 에셋·이벤트 유형·IP로 좁힌 뒤 대응 결과에서 원인 이벤트를 열 수 있습니다.

- `dashboard` 설정은 선택 사항이며 숫자로 된 루프백 주소를 받습니다. 환경에 설치된 Rust 바이너리가 HTML, CSS, JavaScript를 직접 제공합니다.
- 브라우저는 토큰을 열린 페이지의 메모리에 보관하고 `GET /api/status` 요청에만 전송합니다. 해당 API는 유효한 토큰과 로컬 주소를 확인합니다. 원격 확인이 필요하면 같은 포트로 SSH 로컬 포워딩한 뒤 브라우저에서 접속합니다.
- 운영 화면에서 연결이 끊기면 마지막 스냅샷을 `Stale`로 표시합니다. 설정 변경과 의존 에셋 무결성 입력은 로컬 CLI에서 수행합니다.
- 데스크톱 래퍼가 필요해지면 Weber를 사용합니다.

## Reflex의 규칙 기반 분석

코디네이터가 신호를 그래프에 기록하면 세 개의 고정 워커가 같은 읽기 전용 그래프 버전을 검사합니다. 요청 압력 분석은 동일 IP의 표본을 집계하고, 나머지 두 워커는 보호 중인 서비스와 도달 가능한 의존 에셋의 무결성을 각각 확인합니다. 워커들은 정책을 변경하거나 방어 조치를 직접 적용할 권한이 없습니다. 코디네이터는 제안 한 건을 정책에 제출하며, 장애가 확인되면 추가 제한 대신 점검을 선택합니다. 로컬에서 관측된 무결성 저하도 점검 제안으로 기록합니다.

워커 수는 세 개로 고정되어 있습니다. 요청 처리 경로에서는 기존처럼 제한된 큐에 표본을 전달하고 처리를 계속합니다. 대시보드의 `Active`는 최근 30초 안에 관련 신호를 분석한 워커를 뜻합니다. 워커별 결과와 평가 횟수는 CLI와 웹 스냅샷의 `agents`에서 함께 볼 수 있습니다.

## 자체 침해 징후 탐지

[웹 공격 유형별 방어 설계안](docs/web-defense-design.md)은 Reflex가 즉시 처리할 위반, Cerebral이 여러 사건을 묶어 판단할 위험, 서비스와 인프라가 직접 보장할 통제를 구분합니다. 현재 구현 범위와 다음 개발 순서도 정리했습니다.

[JSON 본문 및 세션 분석](docs/semantic.md)은 서비스의 별도 신고 없이 금지 속성, 요청과 응답의 객체 불일치, HTTP 성공 응답 안의 업무상 거부를 검사합니다. 같은 인증값으로 여러 객체에서 접근이 거부되면 Reflex가 새 객체 접근을 일시 제한하고, Cerebral이 무결성 위험과 정상 이용자 영향을 검토합니다. 해당 경로를 사용하는 다른 인증값은 이 제한을 받지 않습니다.

[P1 업무 상태 전이](docs/workflow.md)는 등록된 쓰기 단계를 연결해 정상 재시도, 중복 실행 시도, 멱등성 키 충돌, 순서 위반을 구분합니다. Reflex는 확인된 위반을 요청 단위로 막고, Cerebral은 누적된 사건을 검토합니다. [초안 → 승인 → 확정 예제](examples/workflow.json)에서 시작할 수 있습니다.

[P0 객체·필드 계약](docs/semantic.md#p0-경로별-객체필드-계약)은 읽기와 쓰기를 분리합니다. 허용한 JSON 키와 타입, 필수 값, 문자열·배열 크기를 검사하며 성공·오류 응답은 각자 다른 규격을 지정할 수 있습니다. 새 읽기 객체는 기존 거부 대상과 접두부가 같아도 제한된 재검사 기회를 얻습니다. 실제 접근 권한은 매번 서비스가 결정합니다.

[OpenAI Astra 30분 비교](benchmarks/2026-12-13-p0-api/README.md)에서 P0 읽기 경로의 선제 차단은 Reflex 단독 0/900건, 판단 대기 보호 91/900건, 연장 허용 87/900건이었습니다. 수정본에서는 모델이 정책 연장을 제안하지 않았습니다. 정상 오탐은 각 0/4,460건이었고 별도 시험에서 확인한 다른 그룹으로의 잘못된 제한을 수정했습니다. 이전 CUDA Qwen의 연장 허용 조건은 354/900건이었습니다. 정책·공급자·대기 시간이 모두 바뀌어 이 차이만으로 모델 성능을 비교할 수 없습니다.

[관측용 P0 예제](examples/semantic-p0.json) · [기존 설정 예제](examples/semantic.json) · [첫 CUDA Qwen 비교 시험](benchmarks/2026-12-12-semantic/README.md) · [조사 중 보호 유지와 오탐 재시험](benchmarks/2026-12-12-session-review/README.md) · [동일 세션 30분 혼합 시험](benchmarks/2026-12-12-session-soak/README.md)

Reflex는 인증값별 최근 허용 객체 8개와 개별 거부 이력을 독립적으로 관리합니다. Cerebral은 모델 판단 도중과 정책 집행 후에 서비스가 실제로 승인한 업무를 확인하고, 증거가 충분하면 제한 범위를 좁힙니다. [CUDA Qwen 30분 재시험](benchmarks/2026-12-12-session-feedback/README.md)에서 Cerebral 활성화 시 혼합 세션 정상 오탐은 310/860건에서 0/860건으로 줄었고, 이상 요청 차단율도 49.67%에서 39.33%로 낮아졌습니다. 별도 확인에서 거부 객체와 같은 그룹의 새 정상 객체는 차단됐습니다. 운영 적용 전 관측 모드에서 정상 업무의 영향을 확인하세요.

## 저빈도 보안 사건

[경로별 보안 설정](docs/route-security.md)을 사용하면 첫 요청부터 요청·응답의 미디어 유형과 크기를 검사합니다. 권한 우회, 데이터 노출, 무결성 위반은 서비스나 운영자가 전용 Unix 소켓으로 신고할 수 있습니다. Reflex는 집행이 허용된 경로를 즉시 5초간 중단하고, Cerebral은 무결성 위험과 정상 사용자 영향을 병렬로 검토해 연장 여부를 제안합니다. 경로 전체의 중단은 해당 메서드와 경로를 쓰는 정상 사용자에게도 적용됩니다.

기본 설정은 이 기능을 켜지 않습니다. [집행 예제](examples/route-security.json)와 실제 서비스의 경로·오류 응답 형식을 비교한 뒤 관측 모드부터 적용하세요.

## Cerebral의 LLM 분석

[모델 연결 예제](examples/cerebral.json)는 관측 모드입니다. `planner.endpoint`에 전체 요청 URL을, `model`에 실제 서버의 모델 이름을 넣습니다. 예제는 로컬 서버의 `blackwall-local` 별칭을 사용합니다. 모델 파일과 추론 서버는 별도로 준비합니다.

```sh
cargo build --locked --release
target/release/blackwall validate examples/cerebral.json
python3 -B tests/live_model.py examples/cerebral.json
```

마지막 명령은 별도 루프백 서비스와 임시 데몬을 띄워 의존 에셋에 합성 장애 한 건을 기록합니다. 설정된 공급자에 실제 요청 4~5건을 보내므로 외부 유료 모델을 지정하면 비용이 발생할 수 있습니다. 운영 실행에는 `serve` 명령에서 설정 경로만 바꿉니다. [로컬 Qwen 실측 기록](benchmarks/2026-12-12-cerebral/README.md)에서 모델 실행 명령과 판단 결과를 볼 수 있습니다.

### 공급자 선택과 교체

- `chat_completions`는 Chat Completions 호환 응답의 `choices[0].message.content`를, [Ollama](https://docs.ollama.com/api/chat)의 `ollama`는 `message.content`를 사용합니다. 각 프로필은 `format`으로 `schema`(기본), `json`, `prompt`를 지원합니다. 서버의 구조화 출력 지원에 맞춰 선택합니다. 세 방식 모두 수신 후 동일한 타입 검증을 거칩니다.
- [OpenAI Responses](https://developers.openai.com/api/reference/resources/responses/methods/create/)는 `api: "responses"`와 전체 `/v1/responses` 주소를 사용합니다. [P0 예제](examples/semantic-p0.json)는 표준 처리, 낮은 추론 강도와 `store: false`를 요청합니다. 완료된 응답에서 추론 항목을 건너뛰고 assistant의 단일 텍스트만 검증합니다.
- `cerebral.max_api_calls`를 지정하면 한 설정 세대의 HTTP 시도 횟수를 제한합니다. 플래너와 모든 워커가 공유하며 호출 실패도 포함됩니다. 재시작하거나 설정을 교체하면 초기화됩니다. `cerebral.api_usage`는 예약한 호출, 한도 초과, 사용량을 보고한 Responses 응답과 토큰 합계를 보여줍니다. 여러 프로세스의 총비용과 공급자 청구액은 별도로 확인합니다.
- 모델별 Bearer 인증은 `api_key_env`에 환경 변수 이름을 지정하거나 `api_key_secret`에 `/run/secrets/` 아래의 파일 이름을 지정합니다. 두 옵션을 동시에 사용하면 설정 검증에 실패합니다. 원격 주소는 HTTPS로 제한합니다. 숫자 루프백에는 HTTP를 허용합니다. URL의 인증 정보·쿼리·프래그먼트는 거부하고 HTTP 리다이렉트와 환경 프록시는 사용하지 않습니다.
- `cerebral.workers`에 역할별 프로필을 지정하면 해당 역할의 API와 모델을 별도로 선택할 수 있습니다. 생략한 역할은 플래너 프로필을 따릅니다. 다음은 `cerebral` 안에 추가할 예시입니다.

```json
"workers": {
  "traffic": {
    "api": "ollama",
    "endpoint": "http://127.0.0.1:11434/api/chat",
    "model": "local-traffic"
  },
  "integrity": {
    "api": "chat_completions",
    "endpoint": "https://inference.example/v1/chat/completions",
    "api_key_env": "BLACKWALL_INTEGRITY_KEY",
    "model": "service-review",
    "format": "json"
  }
}
```

실행 중에는 설정 파일을 교체한 뒤 데몬에 `kill -HUP <PID>`를 보냅니다. 새 설정에서 `cerebral`만 다시 적용하며 이전 세대의 진행 중인 분석을 취소합니다. 파싱·프로필 검증 실패 시 기존 설정을 유지합니다. 서버 접속 여부는 다음 분석에서 확인합니다. `cerebral`을 제거하고 다시 읽으면 모델 분석이 꺼집니다. 정책과 리스너 변경은 재시작해야 합니다.

### 조사와 집행 범위

**일반적인 요청량 초과는 Reflex가 독립 처리합니다.** Cerebral은 서비스·의존성 무결성 악화, 반복 접근 거부, 응답 규격 위반과 로컬 보안 신고를 조사합니다. 모델이 응답하지 않아도 Reflex의 IP 예산과 초기 보호는 계속 동작합니다.

[읽기 사건 재조사](docs/continuous-read.md)는 경로별로 `continuous_read`를 켜면 동작합니다. 보호 종료 후 서비스가 서로 다른 새 객체의 조회를 다시 거부하면 Reflex가 범위를 확인하고 Cerebral이 이전 예측과 새 근거를 대조합니다. 대시보드에서 장애 경로, 영향 가능성이 있는 서비스 수, 회차별 예측과 집행 결과를 볼 수 있습니다.

1. [관측용 외부 API 예제](examples/external-api.json)와 [로컬 예제](examples/cerebral.json)는 `access_routes`에 `POST /login`을 등록합니다. 실제 서비스에 맞춰 메서드와 경로를 지정하세요. 미지정 시 경로별 보호는 꺼집니다.
2. [집행 예제](examples/access-guard.json)는 로컬 모델과 비중요 서비스용입니다. `enforce`에서 등록한 경로의 반복 401·403에 Reflex가 먼저 대응합니다. 추가 정책은 `policy.agent_limit`과 `cerebral.allow_rate_limit: true`가 모두 필요합니다. 외부 API에도 같은 정책을 쓸 수 있습니다. 배포 전 관측 모드에서 정상 재시도와 공유 IP 영향을 확인하세요.
3. Cerebral은 2~3개 역할을 병렬 호출합니다. 반복 접근 거부 조사에서는 트래픽과 정상 이용자 영향 검토가 필수입니다. 모델은 관찰·점검·한시적 경로 보호 중 하나와 근거 유형을 제안합니다. Policy가 승인한 경우 Reflex가 같은 사건의 최신 근거를 확인한 뒤 반복 거부된 출발지에만 더 긴 재시도 간격을 적용합니다.
4. 동시 조사는 1건, 대기 항목은 최대 16건입니다. `interval_ms`는 시작 간 최소 간격(1초~1시간), `timeout_ms`는 전체 조사 제한(250ms~5분)입니다. 한 조사당 모델 호출은 최대 5회이며 호출별 출력은 기본 384토큰을 요청합니다. Responses에서는 요청 JSON을 12,000바이트로 제한하고 추론을 포함해 출력 최대 1,536토큰을 요청합니다. HTTP 응답 본문은 64 KiB, 모델 메시지는 8 KiB까지 허용합니다.
5. 기존 과다 요청 실험을 재현하려면 `cerebral.review_pressure: true`를 사용합니다. [30분 부하 시험 도구](tests/soak.py)는 이 옵션을 명시합니다. 해당 경로의 IP 제한은 기존 정책과 초과 표본 재검증을 유지합니다.

[상세한 동작·운영 제약](docs/access-guard.md) · [CUDA Qwen 기능 시험과 병렬 판정 비용](benchmarks/2026-12-12-access-guard/README.md)

엣지 추론을 연결할 때는 [Provider](crates/core/cerebral/src/lib.rs)에서 모델 이름과 비동기 생성 함수를 구현하고 `Coordinator::new`에 주입합니다. 네이티브 추론은 취소 가능한 별도 실행 경로에서 처리해야 합니다. [인프로세스 테스트](crates/core/cerebral/tests/provider.rs)는 HTTP 없는 계약을 검증합니다. 특정 엣지 장치용 추론 런타임은 아직 포함하지 않습니다.

## 정책

`policy.mode`가 `observe`이면 요청 예산 초과를 기록하면서 정상 형식의 요청을 업스트림에 전달합니다. `enforce`로 설정하면 Reflex가 초과 요청에 429를 반환합니다. 에이전트의 추가 대응까지 허용하려면 같은 `policy`에 `agent_limit`을 명시합니다.

```json
"agent_limit": {
  "budget": {"per_second": 10, "burst": 15},
  "duration_ms": 15000
}
```

추가 예산의 초당 요청 수는 기본 IP별 예산보다 엄격해야 하며, 제한 기간은 1~60초입니다. 실행기는 기존에 추적 중인 동일 IP에만 제한을 적용하고, 2초가 지난 증거나 적용 중인 제한의 연장을 거부합니다. 제한은 만료 시 기본 예산으로 복귀합니다. 규칙 엔진 확장 지점은 `blackwall_reflex::Agent`와 `blackwall_daemon::serve_with_agent`입니다. 구현체는 그래프를 읽고 제안만 반환하며, 실제 조치는 데몬의 정책 검사를 통과합니다.

기본값은 IP 슬롯 4,096개(`peer_sets` 1,024), 이벤트 1,024개, 동시 인입 연결 256개입니다. `limits`에서 `peer_sets`, `event_capacity`, `max_connections`, `request_header_timeout_ms`(기본 5초), `upstream_header_timeout_ms`(기본 15초)를 설정합니다. 업스트림 시간 제한에는 응답 헤더가 오기 전의 요청 업로드 시간이 포함됩니다.

## 구현 범위와 검증

[ARTEX 하네스 조사](docs/artex-review.md), [병렬·저빈도 위험과 대응 검토](docs/artex-session-defense.md), [Cerebral 방어 하네스 설계안](docs/cerebral-design.md)에 조사 이력, 사후 효과 검증, 향후 격리 워게임의 비교 기준을 정리했습니다. 조사 시도 기록과 제한된 후속 판단의 구현 범위는 [경로 보호 문서](docs/access-guard.md)에서 확인할 수 있습니다.

[Compose CUDA와 네이티브 30분 비교](benchmarks/2026-12-12-compose-cuda/README.md)에서 Compose의 과다 요청 차단율은 Reflex 단독 81.4483%, Cerebral 활성화 81.4566%였습니다. 정상 오탐은 각각 2건(0.001068%), 전체 p99는 639 µs와 633 µs였습니다. 두 실행의 llama.cpp 빌드가 달라 지연 차이의 원인은 분리하지 못했습니다.

[공유 IP 개선 후 CUDA Qwen 30분 시험](benchmarks/2026-12-12-shared-ip/README.md)에서 두 조건 모두 공유 IP 정상 요청 14,400건 중 2건이 거부됐습니다. 모델 제안 54건 중 9건을 적용했습니다. 전체 과다 요청 차단율은 Reflex 단독 81.4523%, Cerebral 활성화 81.4481%였습니다.

[재검증 도입 후 30분 혼합 부하 시험](benchmarks/2026-12-12-revalidation/README.md)에서 Reflex 단독과 Cerebral 활성화 조건의 차단율, 오탐률, p99, 자원 사용량을 비교했습니다. [도입 전 CUDA 시험](benchmarks/2026-12-12-cuda-mixed/README.md)의 제한 제안도 별도 루프백 환경에서 재현했습니다.

현재 어댑터는 한 데몬당 하나의 고정 HTTP/1 업스트림을 보호합니다. 요청과 응답의 데이터 프레임을 스트리밍하며 일반 요청 경로와 쿼리를 보존합니다. 업스트림으로 전달하는 `Host`는 기본적으로 설정된 주소이며 `upstream_host`로 지정할 수 있습니다. TLS 종료, HTTP/2, WebSocket, HTTP 트레일러, 호스트 방화벽 집행, 영구 이벤트 저장은 현재 구현 범위 밖입니다. 인라인으로 배치하면 실행 중인 BLACKWALL 프로세스가 서비스 경로에 필요합니다.

```sh
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo run --locked --release -p blackwall-reflex --example latency
cargo test --locked -p blackwall-cerebral --no-default-features
cargo build --locked --release
python3 -B -m unittest discover -s tests -p 'test_*.py' -v
```

마이크로벤치마크는 인메모리 요청 판정만 측정합니다. p50과 p99는 각각 512회 판정을 묶어 측정한 2,000개 배치의 요청당 평균 시간 분포입니다. 루프백 테스트는 빌드된 릴리스 바이너리, 로컬 TCP, Unix 소켓을 사용합니다.

Intel Core Ultra 9 185H의 단일 에이전트 빌드 기준 측정에서 Reflex의 p50은 40.1 ns, p99는 59.6 ns였습니다. Python HTTP 업스트림에 연결을 재사용해 경로별로 1,800회 순차 요청을 보냈을 때 직접 연결은 p50 228.1 µs, p99 439.9 µs였고, 관측 모드 프록시 경유는 p50 242.1 µs, p99 481.7 µs였습니다. 실서비스 장기 부하와 무중단 재시작은 추가 검증이 필요합니다.
