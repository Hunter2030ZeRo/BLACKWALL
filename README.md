# BLACKWALL

BLACKWALL은 관리 중인 HTTP 서비스 앞에서 동작하는 Rust 기반 자동 방어 데몬입니다. ARTEX의 에셋 그래프와 활동 이력을 연결하는 구조를 가져와, 같은 에셋 ID로 서비스 의존성, 현재 상태, 방어 관측, 에이전트 제안, 집행 결과를 조회합니다.

```mermaid
flowchart LR
    Client["HTTP 클라이언트"] --> Reflex["Reflex · 요청 입장 판단"]
    Reflex -->|허용| Upstream["지정된 업스트림"]
    Reflex -->|한도 초과| Limited["HTTP 429"]
    Reflex -. "표본 이벤트" .-> Graphs["에셋 그래프 · 상태·이벤트 그래프"]
    Upstream -. "응답 상태" .-> Graphs
    Graphs --> Cerebral["Cerebral · 상관분석 에이전트"]
    Cerebral --> Policy["Policy · 권한과 집행 범위"]
    Policy -. "만료 시각이 있는 IP별 한도" .-> Reflex
    Graphs --> Socket["운영자용 Unix 소켓"]
```

| 크레이트 | 역할 |
| --- | --- |
| `blackwall-reflex` | 네트워크 경로에서 고정 크기 IP 테이블과 토큰 버킷으로 요청을 판정합니다. 정상 트래픽의 판정에는 힙 할당이나 로그 기록이 없습니다. |
| `blackwall-cerebral` | 코디네이터와 요청 압력·서비스 무결성·의존성 영향의 세 병렬 분석 워커를 제공합니다. 최근 10초 안에 같은 IP의 초과 표본이 세 건 이상이면 추가 대응을 검토합니다. 의존성 경로에 장애가 있거나 원본 IP를 특정할 수 없는 공용 버킷 이벤트에는 점검을 제안합니다. |
| `blackwall-policy` | 관측·집행 모드, 요청 예산, 에이전트가 적용 가능한 제한과 기간을 시작 시 검증합니다. 중요 서비스에는 관측 모드만 허용합니다. |
| `blackwall-event`, `blackwall-daemon` | 공유 타입, HTTP/1 프록시, 제한된 큐, 실행기, 운영자 소켓을 제공합니다. |

Reflex는 에이전트의 응답을 기다리지 않습니다. 이벤트 큐가 차면 표본이나 실행기 응답이 유실될 수 있고, `metrics.dropped_messages`에 건수를 표시합니다. IP 테이블에서 해당 버킷에 새 항목을 넣을 공간이 없으면 미등록 IP에 공용 `overflow` 예산을 사용합니다. IP는 TCP 연결 상대를 기준으로 구분하므로 NAT나 앞단 프록시를 공유하는 클라이언트는 같은 예산을 사용합니다. HTTP 429 응답에는 `Retry-After: 1`과 `Cache-Control: no-store`를 넣습니다. [RFC 6585 §4](https://www.rfc-editor.org/rfc/rfc6585.html#section-4)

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

## 병렬 분석과 집행

코디네이터가 신호를 그래프에 기록하면 세 개의 고정 워커가 같은 읽기 전용 그래프 버전을 검사합니다. 요청 압력 분석은 동일 IP의 표본을 집계하고, 나머지 두 워커는 보호 중인 서비스와 도달 가능한 의존 에셋의 무결성을 각각 확인합니다. 워커들은 정책을 변경하거나 방어 조치를 직접 적용할 권한이 없습니다. 코디네이터는 제안 한 건을 정책에 제출하며, 장애가 확인되면 추가 제한 대신 점검을 선택합니다. 로컬에서 관측된 무결성 저하도 점검 제안으로 기록합니다.

워커 수는 세 개로 고정되어 있습니다. 요청 처리 경로에서는 기존처럼 제한된 큐에 표본을 전달하고 처리를 계속합니다. 대시보드의 `Active`는 최근 30초 안에 관련 신호를 분석한 워커를 뜻합니다. 워커별 결과와 평가 횟수는 CLI와 웹 스냅샷의 `agents`에서 함께 볼 수 있습니다.

## 정책

`policy.mode`가 `observe`이면 요청 예산 초과를 기록하면서 정상 형식의 요청을 업스트림에 전달합니다. `enforce`로 설정하면 Reflex가 초과 요청에 429를 반환합니다. 에이전트의 추가 대응까지 허용하려면 같은 `policy`에 `agent_limit`을 명시합니다.

```json
"agent_limit": {
  "budget": {"per_second": 10, "burst": 15},
  "duration_ms": 15000
}
```

추가 예산의 초당 요청 수는 기본 IP별 예산보다 엄격해야 하며, 제한 기간은 1~60초입니다. 실행기는 기존에 추적 중인 동일 IP에만 제한을 적용하고, 2초가 지난 증거나 적용 중인 제한의 연장을 거부합니다. 제한은 만료 시 기본 예산으로 복귀합니다. 범용 에이전트 확장 지점은 `blackwall_cerebral::Agent`와 `blackwall_daemon::serve_with_agent`입니다. 구현체는 그래프를 읽고 제안만 반환하며, 실제 조치는 데몬의 정책 검사를 통과합니다.

기본값은 IP 슬롯 4,096개(`peer_sets` 1,024), 이벤트 1,024개, 동시 인입 연결 256개입니다. `limits`에서 `peer_sets`, `event_capacity`, `max_connections`, `request_header_timeout_ms`(기본 5초), `upstream_header_timeout_ms`(기본 15초)를 설정합니다. 업스트림 시간 제한에는 응답 헤더가 오기 전의 요청 업로드 시간이 포함됩니다.

## 구현 범위와 검증

현재 어댑터는 한 데몬당 하나의 고정 HTTP/1 업스트림을 보호합니다. 요청과 응답의 데이터 프레임을 스트리밍하며 일반 요청 경로와 쿼리를 보존합니다. 업스트림으로 전달하는 `Host`는 기본적으로 설정된 주소이며 `upstream_host`로 지정할 수 있습니다. TLS 종료, HTTP/2, WebSocket, HTTP 트레일러, 호스트 방화벽 집행, 영구 이벤트 저장은 현재 구현 범위 밖입니다. 인라인으로 배치하면 실행 중인 BLACKWALL 프로세스가 서비스 경로에 필요합니다.

```sh
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo run --locked --release -p blackwall-reflex --example latency
python3 -B -m unittest discover -s tests -p test_loopback.py -v
```

마이크로벤치마크는 인메모리 요청 판정만 측정합니다. p50과 p99는 각각 512회 판정을 묶어 측정한 2,000개 배치의 요청당 평균 시간 분포입니다. 루프백 테스트는 빌드된 릴리스 바이너리, 로컬 TCP, Unix 소켓을 사용합니다.

Intel Core Ultra 9 185H의 단일 에이전트 빌드 기준 측정에서 Reflex의 p50은 40.1 ns, p99는 59.6 ns였습니다. Python HTTP 업스트림에 연결을 재사용해 경로별로 1,800회 순차 요청을 보냈을 때 직접 연결은 p50 228.1 µs, p99 439.9 µs였고, 관측 모드 프록시 경유는 p50 242.1 µs, p99 481.7 µs였습니다. 실서비스 장기 부하와 무중단 재시작은 추가 검증이 필요합니다.
