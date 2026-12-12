# ARTEX 하네스 조사와 BLACKWALL의 설계 격차

2026-12-12 · 정적 조사 · [방어 하네스 설계와 평가 계획](cerebral-design.md)

**먼저 보강할 기능은 조사 이력과 결과 검증이다.** BLACKWALL도 모델이 작업을 나눠 병렬로 판단한다. 그러나 새 신호가 들어왔을 때 어떤 질문이 아직 열려 있는지, 어떤 근거가 이전 결론을 뒤집었는지, 집행 이후 서비스가 회복됐는지는 현재의 신호 → 제안 → 집행 기록만으로 연결하기 어렵다.

## 조사 범위

- [ARTEX 로컬 기준](https://github.com/BaaRai/ARTEX/tree/76f8125601451e5b5d2f74dfe63107075ef455ad)과 [조사 시점 공개 main](https://github.com/BaaRai/ARTEX/tree/ba0b0fea90ea88520457502262c5c7a329c9fea0)을 대조했다. 공개판이 288커밋 앞서 있어 아래 코드 참조는 공개판에 고정했다. BLACKWALL 기준은 [712c494](https://github.com/Hunter2030ZeRo/BLACKWALL/tree/712c494bec74639a9bfd3299846a73faff9b52f21fbe370568c4cb94c286b006)이다.
- Git이 추적하는 전체 Go 파일과 `docs/**/*.md`, 루트 README·RSI, DB 스키마를 대상으로 파일·선언 목록을 집계했다. 최신판은 파일별 Git 객체 해시를 대조했다. 로컬판 Go 1,093개에서 공개판 1,215개로 늘었다. 공개판의 비테스트 Go 438개 중 149개는 로컬판과 내용이 다르거나 추가됐다.
- ARTEX는 로컬 코드 그래프 인덱스가 없어 소스와 문서를 직접 검색했다. BLACKWALL은 인덱스에서 호출 경로를 찾고 비동기 경계와 미해결 호출을 원문에서 확인했다. 아래는 **전체 파일 목록 조사와 주요 경로의 구현 검토** 결과다. 모든 함수의 정합성 감사, 웹 UI·개별 스킬 전수 평가, ARTEX 실행 및 성능 검증은 범위에서 제외했다. 테스트 파일 수는 통과한 테스트 수를 뜻하지 않는다.

| ARTEX 상위 경로 | 비테스트 Go | 테스트 Go | 조사한 책임 |
| --- | ---: | ---: | --- |
| `agent` | 79 | 155 | 계획, 작업 분리, 문맥, 가설, 종료 조건 |
| `server` | 140 | 281 | 실행 수명, 작업 소유권, 운영자 제어 |
| `db` | 83 | 117 | 증거, 상태 전이, 집계와 복구 |
| `llmpolicy`, `llmpool`, `llmrec` | 6 | 10 | 추론 경로 선택과 비용 관측 |
| `traffic`, `evidence`, `archivestore` | 40 | 58 | 근거의 보존과 파기 |
| `guard`, `intercept`, `sandbox`, `egress` | 42 | 103 | 권한과 실행 경계 |
| `chatbridge`, `notify`, `report`, `sidequestion` | 29 | 25 | 인계, 알림, 보고서 |
| 나머지 경로 | 19 | 28 | 설정, 진입점, 지식·통합 모듈 등 |
| 합계 | 438 | 777 | 별도 문서와 스키마 38개 |

## 실행 경로별 대조

아래 오른쪽 열은 BLACKWALL에 대한 제안이다. P0는 관측과 평가, P1은 제한된 조사 능력, P2는 운영과 장기 기억을 가리킨다.

| ARTEX에서 확인한 동작과 근거 | BLACKWALL의 현재 경계 | 방어에 필요한 설계 |
| --- | --- | --- |
| [에셋·탐색 그래프](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/docs/ARCHITECTURE.md#L8-L23)와 [판정 근거](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/db/finding_assets.go)를 연결한다. | [에셋과 순환 이벤트](../crates/core/graph/src/lib.rs#L93-L134)가 최근 상태와 단일 원인 참조를 보존한다. | P0 사건 ID 아래 여러 관측·가설·반증·판정을 연결한다. 최근 상태 그래프는 유지한다. |
| [가설](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/agent/hypothesis.go#L13-L41)과 [검증 상태](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/db/finding_verification.go#L19-L32)를 따로 다룬다. | [전문가 응답](../crates/core/cerebral/src/lib.rs#L155-L197)은 위험도와 요약 중심이다. | P1 관측 사실, 해석, 반례, 미확인 항목을 분리하고 근거 ID를 검증한다. |
| [계획과 작업 루프](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/server/engine.go#L1001-L1006), [실행 가능한 작업 선택](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/db/intent_schedule.go#L44-L69), [변화 없는 계획 생략](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/server/engine.go#L1037-L1056)이 구분된다. | [실행 중이거나 시작 간격 이내](../crates/daemon/src/model.rs#L88-L123)면 새 조사를 생략한다. | P0 생략 사유를 구분한다. P1 같은 사건의 변화를 병합하고 새 무결성 악화가 대기열에서 밀리지 않게 한다. |
| [작업 소유권 토큰](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/db/exploration.go#L22-L43)과 [만료 회수·갱신](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/server/engine.go#L1294-L1348)을 사용한다. | [설정 세대와 최초 이벤트 ID](../crates/daemon/src/model.rs#L137-L169)로 늦은 응답을 거른다. | P1 사건 버전·실행 시도 ID를 추가해 취소, 재시도, 재시작 후의 이전 결과를 무효화한다. |
| [워커별 그래프 투영](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/agent/worker_projection.go#L14-L47)과 [백그라운드 압축](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/agent/compaction.go#L34-L70)이 있다. | [Incident](../crates/core/cerebral/src/lib.rs#L89-L134)는 최근 이벤트 최대 256개에서 10초 압력 표본과 직접 의존성 최대 16개를 요약한다. | P1 역할별 최소 정보와 누락 개수·기간·관측 출처를 전달한다. 압축 요약으로 원본의 신선도를 대체하지 않는다. |
| [조사 범위 기록](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/db/coverage_ledger.go#L63-L105), [미확인 항목](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/db/coverage_frontier.go#L15-L32), [완료 조건](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/agent/coverage_frontier.go#L92-L119)을 분리한다. | [신호 종류](../crates/core/event/src/lib.rs#L80-L95)는 요청 압력과 무결성이다. 신호가 없으면 관측 가능 여부 판단이 어렵다. | P1 에셋별 필수 관측의 지원 여부, 지연, 공백을 표시한다. 관측이 불가능하면 정상으로 분류하지 않는다. |
| [상하위 예산](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/agent/budget.go#L44-L70), [실행 전 예산 확인](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/server/engine_budget.go#L56-L109), [반복 실패 인계](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/server/engine.go#L1894-L1915)가 있다. | [전체 시간 제한과 병렬 작업](../crates/core/cerebral/src/lib.rs#L254-L320)이 있고 한 워커 오류가 전체 조사 오류로 전파된다. | P0 실패한 단계와 역할을 기록한다. P1 총 호출 수·시간·비용을 제한하고 필수 근거 누락 시 보수적으로 종료한다. |
| [공급자 대체 경로](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/llmpool/pool.go#L21-L53)와 [문맥 사용량](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/llmrec/context_telemetry.go#L36-L80)을 관리한다. | [Provider](../crates/core/cerebral/src/lib.rs#L30-L45), [Chat Completions·Ollama](../crates/core/cerebral/src/http.rs#L177-L224), 역할별 설정과 세대 교체가 있다. | P0 공급자별 지연과 실패를 집계한다. P1 같은 데이터 반출 권한 안에서만 대체 경로를 허용한다. 자체 추론 런타임은 추가하지 않는다. |
| [외부 데이터 경계](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/agent/data_envelope.go#L11-L28)는 출처 구분을 돕고 명령 준수를 보장하지 않는다. | [접근 경고](../crates/daemon/src/notice.rs#L185-L211)는 운영자 확인·행동·자기 선언을 구분한다. | P0 경고 발송과 방어 성공을 분리한다. 상대 모델이 경고를 읽거나 거부할 것을 가정하지 않는다. 외부 텍스트는 정책 권한을 갖지 않는다. |
| [승인 이력과 실행 연결](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/db/intercept_execution.go#L16-L48), [중지와 재개](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/server/engine.go#L231-L257)를 제공한다. | [정책](../crates/core/policy/src/lib.rs#L90-L98)에 승인 필요 판정이 있다. [운영자 명령](../crates/daemon/src/control.rs#L25-L32)은 상태와 무결성이고 웹은 [읽기 전용](../crates/daemon/src/dashboard.rs#L143-L149)이다. | P1 사건 취소와 모델 집행 일시정지를 분리한다. P2 승인 요청에는 조치·대상·기한·정책 버전을 묶는다. 승인 필요 판정을 집행 허가로 해석하지 않는다. |
| [활동 전송 대기열](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/db/activity_outbox.go#L37-L58), [보존 기간](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/server/traffic_retention.go#L14-L45), [내보내기 검증](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/evidence/exportverify/verify.go#L195-L209)이 별도다. | [비동기 이벤트 전달](../crates/daemon/src/engine.rs#L194-L208)과 메모리 순환 이력은 유실 가능성을 카운터로 알린다. | P0 선택형 비동기 요약 기록과 누락 구간을 도입한다. 모델에 실제 요청 본문이나 전체 운영 로그를 넘기지 않는다. |
| [재검증 내역](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/db/finding_retests.go#L32-L76)과 [작업 성과·비용](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/db/task_outcome.go#L12-L55)을 집계한다. | [Reflex](../crates/core/reflex/src/lib.rs#L179-L236)가 집행 직전 초과 근거를 확인한다. [집행 결과](../crates/core/graph/src/lib.rs#L108-L120)는 적용 여부를 표현한다. | P0 조치 전·중·후 서비스 지표와 비교군을 기록해 실제 회복, 정상 이용자 영향과 비용을 판정한다. |
| [알림 전달 상태](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/db/notification_delivery.go#L122-L158)와 [운영자 질의 스냅샷](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/db/side_questions.go#L43-L85)을 보존한다. | [대시보드](../README.md#웹-대시보드)는 요약과 이벤트를 보여준다. | P2 중복 알림을 묶고 담당자·접수 시각·미해결 질문·해제 조건을 사건과 연결한다. |
| [근거 철회가 가능한 교훈](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/db/lessons.go#L130-L145)과 [Dreamer 후보](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/agent/dreamer.go#L15-L69)의 권한이 다르다. | 최근 모델 조사 결과와 그래프 이벤트를 조회한다. | P2 재사용할 교훈은 출처·서비스 범위·만료·철회 사유를 갖는다. 모델이 만든 후보는 검토 전까지 운영 판단에 사용하지 않는다. |

### 최신판을 확인하면서 구분한 사항

- [워커 입력](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/agent/worker_projection.go#L14-L47)은 맡은 작업과 관련된 그래프 일부를 기본으로 사용한다. BLACKWALL에서는 모델이 필요한 추가 정보를 **사전에 정의한 읽기 전용 집계** 중에서 요청하도록 제한한다.
- [조사 공백 추적](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/db/coverage_frontier.go#L15-L32)은 목표 달성 모드와 전체 범위 점검 모드를 구별한다. 상시 방어 중에는 전체 공백이 사라질 때까지 하나의 사건을 무기한 열어 두지 않는다. 서비스 복구와 미해결 관측 공백을 별도로 추적한다.
- [Dreamer 설명](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/docs/dreamer-proposal.md#L5-L23), [후보 저장](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/db/dreamer.go#L13-L53), [읽기 API](https://github.com/BaaRai/ARTEX/blob/ba0b0fea90ea88520457502262c5c7a329c9fea0/server/dreamer.go#L39-L62)를 대조했다. 후보의 보관·조회와 자동 백그라운드 운용은 구현 단계가 다르다. 이 리비전에서 자동 실행은 후속 작업이다.

## 이전 실험에서 드러난 격차

[네이티브](../benchmarks/2026-12-12-shared-ip/results.json)와 [Compose](../benchmarks/2026-12-12-compose-cuda/results.json)의 `cerebral.reviews`를 다시 집계했다. 아래 수치는 기존 실험 기록이다.

| 지표 | 네이티브 | Compose |
| --- | ---: | ---: |
| 조사 시작 / 완료 / 실패 / 종료 시 진행 중 | 59 / 55 / 3 / 1 | 60 / 53 / 6 / 1 |
| 조사 소요 시간 중앙값 | 25.949초 | 21.403초 |
| 제한 제안 중 이미 제한이 있던 비율 | 45/54 (83.3%) | 44/52 (84.6%) |
| 모델 제한 집행 | 9건 | 8건 |
| Reflex 단독 대비 실제 과다 요청 거부 차이 | −46건 | +89건 |
| 새 조사를 시작하지 않은 신호 | 16,687건 | 16,697건 |

1. 두 시험에서 제한 제안의 80% 이상이 기존 제한과 겹쳤다. 중복 확인은 올바른 집행 결과다. 모든 신호를 추가 추론에 보내야 한다는 근거도 없다. 건너뛴 신호 수는 놓친 사건 수와 다르다.
2. Compose의 실패 6건은 최종 상태만으로 원인을 복원할 수 없다. [다음 조사 시작 시 최근 오류가 초기화](../crates/daemon/src/model.rs#L106-L116)되고 [여러 HTTP 실패가 같은 분류로 반환](../crates/core/cerebral/src/http.rs#L202-L221)된다. 단계·유형·역할별 이력이 우선이다.
3. [Compose 측정](../benchmarks/2026-12-12-compose-cuda/README.md)의 제한 구간 중 기본 버킷 대비 순증 980건과 두 비교군 전체의 차이 89건은 분모와 비교 대상이 다르다. 워게임의 주 지표는 보호 대상의 업무 성공과 무결성으로 둔다.

ARTEX의 범용 실행 도구, 공격 작업, 원문 트래픽 저장, 대규모 영구 DB를 서비스 호스트에 함께 배치할 이유는 없다. 채택할 설계는 **조사 과정의 추적 가능성, 제한된 권한, 증거에 따른 후속 판단**이다.
