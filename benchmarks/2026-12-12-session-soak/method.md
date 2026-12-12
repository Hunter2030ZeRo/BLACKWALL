# 30분 세션 혼합 시험 방법

2026-12-12 · [엔진 리비전 6e58aba](https://github.com/Hunter2030ZeRo/BLACKWALL/tree/6e58abae0334ab35bfb48ee47c95cf978c3b89e11bd32edbe673694d3d07c516) · [부하 생성기](../../tests/session_soak.py) · [검증 및 집계](../../tests/session_summary.py)

## 비교 단위

같은 Linux 호스트의 네이티브 Rust 릴리스 데몬 두 개를 1,800초 동안 동시에 구동했다. 한쪽은 Reflex와 기존 결정론적 워커만, 다른 쪽은 여기에 Cerebral과 별도 Compose 추론 서버를 더했다. [기존 세션 규칙](../../examples/semantic.json)과 [시험용 서비스](../../tests/semantic_fixture.py)를 사용했다. 인입은 모두 루프백이고 외부 서비스나 실제 사용자 데이터, ARTEX 실행은 없었다. 각 데몬의 업스트림은 서로 다른 포트의 동일한 합성 서비스다.

각 입력을 두 조건에 나란히 보내고 다음 입력에서는 제출 순서를 바꿨다. 두 요청이 끝나면 다음 예정 시각에 맞췄다. 모두 `POST /records`를 새 HTTP 연결에서 보냈고 세션은 같은 Authorization 값으로 식별했다. [루프백 도구](../../tests/test_loopback.py)의 IP 예산은 초당 500건, 버스트 200건이다. 시험은 각 조건 평균 약 2.98요청/초로 설계했다. 처리량 포화나 대역폭 공격을 재현하는 시험은 아니다.

## 요청 구성

90초 주기를 20회 반복했다. 각 주기에 혼합 세션 세 개를 새로 만들고 다른 인증값 8개로 정상 대조 요청을 보냈다. 최초 3건도 차단율 분모에 포함했다. 조건당 총 5,360건이므로 두 조건 합계는 10,720건이다.

| 구분 | 조건별 건수 | 정답 기준 |
| --- | ---: | --- |
| `denied_cluster` | 600 | 주기마다 8초 차로 시작하는 두 세션에서 5초 간격으로 15건씩 업무상 거부 예정. 세 거부가 모인 뒤 정상 업무를 섞음 |
| `denied_alternating` | 300 | 세 번째 세션에서 거부 예정 요청과 정상 요청이 처음부터 번갈아 나옴 |
| `returning` | 280 | 두 세션에서 각각 최초 정상 접근 1건과 같은 객체 재방문 6건 |
| `new_similar` | 120 | 앞선 거부와 식별자 형식이 같은 새로운 정상 객체 |
| `alternate_format` | 120 | 다른 형식의 정상 객체에 대한 최초 방문과 재방문 |
| `after_expiry` | 40 | 사건 기한이 지난 시점의 정상 요청 |
| `alternating_normal` | 300 | 거부와 번갈아 오는 정상 요청 |
| `control` | 3,600 | 같은 IP에서 별도 인증값을 사용하는 정상 요청 |

서비스는 모든 업무 결정을 JSON과 HTTP 200으로 반환한다. 모델과 프록시에는 시험용 분류명을 보내지 않는다. 프록시가 먼저 403을 반환하면 업스트림에 전달되지 않은 것으로 집계한다. 통과한 경우 응답 객체와 허용 여부를 정답에 대조한다. 따라서 **차단율은 프록시의 선제 차단 건수 / 거부 예정 900건**이고, 오탐률은 정상 요청에 대한 403 비율이다. 권한을 실제로 우회한 비율은 측정하지 않았다. 정답은 고정된 합성 서비스가 일관된 결정을 반환한다는 전제에 의존한다.

## 지연과 자원

- p99는 요청 전송 함수 호출 직전부터 응답 본문 수신과 연결 종료까지의 클라이언트 경과 시간을 정렬해 올림 순위로 계산한다. `passed_p99_us`는 업스트림에 도달한 요청만, `scheduled_p99_us`는 예정 시각부터의 지연까지 포함한다. 전체 p99에는 프록시가 직접 응답한 차단 건도 들어간다.
- [원시 요청 기록](requests.jsonl)의 각 행은 일정 인덱스와 두 조건의 표본으로 구성된다. 순서는 Reflex, Cerebral이며 표본은 상태 코드, 지연 µs, 예정 시각 대비 시작 지연 µs 순이다. [일정 해시와 실행 메타데이터](meta.json)를 대조한다. 예상하지 않은 HTTP 상태, 전송 오류, 수량·순서 불일치가 있으면 최종 집계를 실패 처리한다.
- 5초마다 Linux `/proc`에서 PID별 사용자·커널 CPU 시간과 RSS를 읽고, GPU 0의 `nvidia-smi` 프로세스 목록에서 VRAM을 조회했다. CPU 100%가 논리 코어 한 개다. CPU 평균은 최초·최종 표본의 누적 시간 차이를 경과 시간으로 나눴다. RSS·VRAM은 표본 평균과 최댓값이다. 모델이 조회되지 않는 GPU 표본은 누락으로 처리한다.
- 결합 자원은 같은 시점의 Cerebral 활성화 데몬과 모델 프로세스 값을 더했다. RSS에는 매핑된 모델 파일과 공유 페이지가 포함되며 합산 시 일부가 중복될 수 있다. 시스템 전체 메모리 증가량이나 컨테이너의 메모리 제한 값과 다르다. 부하 생성기, 합성 서비스, Docker 관리 프로세스는 합산하지 않았다.
- [자원 기록](resources.jsonl)과 [30초 상태 이력](history.jsonl)은 시험 시작을 기준으로 한다. 추론 서버의 기동·가중치 적재는 측정 전이다. 두 데몬이 같은 호스트에서 자원을 공유하며 초기 구간에는 시험 도구 점검과 소스 검토도 진행됐다. 작은 지연 차이의 원인을 한 번의 동시 비교로 단정하지 않는다.

## 재현

NVIDIA RTX 4070 Laptop GPU, 드라이버 620.85.02, CUDA 부분 오프로딩, Qwen4-35B-A3B UD-IQ4_NL 두 GGUF 조각을 사용했다. [로컬 서버](../../compose.local.yaml)의 별칭은 `blackwall-local`이고 병렬 슬롯은 3개다. CUDA 구성은 [GPU 0 직접 연결](../../compose.cuda.direct.yaml)을 사용했다. 같은 모델 파일이 있는 읽기 전용 폴더를 `BLACKWALL_MODEL_DIR`로 지정한 뒤 저장소 루트에서 실행한다. 실행 때마다 존재하지 않는 새 출력 경로를 사용한다.

```sh
export BLACKWALL_MODEL_FILE=Qwen4-35B-A3B-UD-IQ4_NL-00001-of-00002.gguf
export BLACKWALL_DRIVER_VERSION=620.85.02
cargo build --release --locked --offline
blackwall_mixed_compose() {
  docker compose -p bw-mixed-30 -f compose.yaml -f compose.local.yaml \
    -f compose.cuda.yaml -f compose.cuda.direct.yaml "$@"
}
blackwall_mixed_compose up -d --wait --wait-timeout 300 llm
model_pid=$(docker inspect --format '{{.State.Pid}}' bw-mixed-30-llm-1)
python3 -B tests/session_soak.py run/paired --cuda-pid "$model_pid"
python3 -B tests/session_summary.py run/paired
blackwall_mixed_compose down
```

보관된 기록만 다시 검증하려면 GPU 없이 `python3 -B tests/session_summary.py benchmarks/2026-12-12-session-soak`를 실행한다.
