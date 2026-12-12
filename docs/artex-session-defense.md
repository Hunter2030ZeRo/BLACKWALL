# ARTEX 구조에서 본 저빈도·병렬 행동과 BLACKWALL의 대응

2026-12-12 · [ARTEX 로컬 리비전 76f81256](https://github.com/BaaRai/ARTEX/tree/76f8125601451e5b5d2f74dfe63107075ef455ad) · [BLACKWALL 6e58aba](https://github.com/Hunter2030ZeRo/BLACKWALL/tree/6e58abae0334ab35bfb48ee47c95cf978c3b89e11bd32edbe673694d3d07c516)

> 이 검토는 첫 혼합 시험 시점의 설계를 기록한다. 이후 구현한 다중 허용 기록, 독립적인 거부 이력, 정책 효과에 따른 범위 조정은 [세션 방어 설명](semantic.md)을 참조한다.

**권고 순위는 정상 업무 보존, 객체 단위의 증거 수집, 병렬 사건의 우선순위 관리 순이다.** ARTEX의 구조상 여러 작업이 같은 장기 목표에 기여할 수 있다. BLACKWALL은 각 HTTP 요청이 정상인지, 서로 연결된 일련의 요청에 이상이 있는지, 조치가 정당한 이용자에게 미친 영향이 무엇인지 별도로 판단해야 한다.

## 조사 범위와 관측 한계

이번에는 로컬 Git 리비전의 문서와 실행 제어·증거 관리 관련 소스만 읽었다. [이전 조사](artex-review.md)는 별도 시점의 공개판도 다룬다. 아래의 가능한 행동은 방어 설계를 위한 가설이다. 실제 ARTEX를 실행하거나 실서비스를 대상으로 검증하지 않았다. 정상적인 보안 점검, 일괄 처리, 권한 설정 오류에서도 같은 신호가 나타날 수 있다. IP나 사용자 에이전트 문자열만으로 모델의 개입 또는 공격 의도를 확정하지 않는다.

| 구조와 소스 근거 | 방어 관점에서 중요한 의미 |
| --- | --- |
| [에셋·탐색 그래프](https://github.com/BaaRai/ARTEX/blob/76f8125601451e5b5d2f74dfe63107075ef455ad/docs/ARCHITECTURE.md#L8-L19), [에셋에 연결된 결과](https://github.com/BaaRai/ARTEX/blob/76f8125601451e5b5d2f74dfe63107075ef455ad/db/finding_assets.go#L14-L27) | 자원 관계와 작업 결과를 분리해 기록한다. 한 경로의 최근 요청만 보면 서비스 사이의 연관성을 놓칠 수 있다. |
| [계획 루프와 복수 워커](https://github.com/BaaRai/ARTEX/blob/76f8125601451e5b5d2f74dfe63107075ef455ad/server/engine.go#L968-L1014), [실행 가능 작업 선택](https://github.com/BaaRai/ARTEX/blob/76f8125601451e5b5d2f74dfe63107075ef455ad/db/intent_schedule.go#L38-L74) | 동시에 진행되거나 시간차를 두고 재개되는 작업이 있다. 한 번에 한 사건을 조사하는 방어 엔진에서는 추론 대기 시간도 비용이다. |
| [작업 소유권과 결과 기록](https://github.com/BaaRai/ARTEX/blob/76f8125601451e5b5d2f74dfe63107075ef455ad/db/exploration.go#L1399-L1464), [가설의 근거와 재검토](https://github.com/BaaRai/ARTEX/blob/76f8125601451e5b5d2f74dfe63107075ef455ad/agent/hypothesis.go#L13-L44) | 증거가 바뀌면 작업의 의미도 달라진다. 방어 정책 역시 동일 사건 번호, 최신 증거와 유효 기간에 묶어야 한다. |
| [관측 범위 장부](https://github.com/BaaRai/ARTEX/blob/76f8125601451e5b5d2f74dfe63107075ef455ad/db/coverage_ledger.go#L12-L34), [검증 상태](https://github.com/BaaRai/ARTEX/blob/76f8125601451e5b5d2f74dfe63107075ef455ad/db/finding_verification.go#L7-L30), [재검사](https://github.com/BaaRai/ARTEX/blob/76f8125601451e5b5d2f74dfe63107075ef455ad/db/finding_retests.go#L197-L211) | 관측하지 못한 것, 근거가 부족한 것, 검증한 것을 구별한다. 방어 쪽에서도 정책 설치와 실제 차단 효과를 분리한다. |
| [도구 출력의 신뢰 경계](https://github.com/BaaRai/ARTEX/blob/76f8125601451e5b5d2f74dfe63107075ef455ad/agent/untrusted_boundary.go#L8-L23), [작업 결과와 비용](https://github.com/BaaRai/ARTEX/blob/76f8125601451e5b5d2f74dfe63107075ef455ad/db/task_outcome.go#L5-L47) | 서비스 경고를 읽은 상대 모델의 자발적 중단을 전제할 수 없다. 직접 집행한 정책과 측정한 비용만 방어 성과로 집계한다. |

## 예상 위험과 대응

| 위험 가설 | BLACKWALL이 직접 관측할 신호 | 현재 대응과 다음 보강 |
| --- | --- | --- |
| 여러 경로의 동시 이상 접근 | 같은 에셋에 속한 여러 작업에서 비슷한 시각의 권한 거부, 응답 규격 위반 | Reflex의 경로별 제한은 유지한다. 같은 서비스의 시간대별 집계와 에셋 관계를 Cerebral에 제공해 연관성만 조사한다. 다른 경로에 자동으로 제한을 전파하지 않는다. |
| 정상 이용과 섞인 저빈도 객체 접근 이상 | 한 세션 안에서 서로 다른 객체에 대한 거부와 정상 허용의 공존 | [세션 이력](../crates/core/reflex/src/sequence.rs)은 사건 전 허용 시 누적 이력을 지운다. 별도 시간 창에서 거부 객체 수와 정상 업무 이력을 함께 집계하고 이 신호만으로는 자동 집행하지 않는다. |
| 역할·속성 경계를 넘는 데이터 접근이나 변경 | 금지 속성, 예상하지 않은 응답 필드, 요청과 응답의 객체 불일치 | [JSON 검사](../crates/daemon/src/semantic.rs)에 경로별 허용 필드와 읽기·쓰기 구분을 추가한다. 권한은 매 요청마다 서비스가 최종 검증한다. 정상 형식의 잘못된 허용까지 프록시만으로 판정할 수 없다. |
| 업무 절차 남용이나 중복 처리 | 정상적인 요청량에서도 관측되는 상태 전이 순서 불일치와 중복 결과 | 승인된 업무별 전이 규칙을 두고 초기에는 관측만 한다. 상태 변경이 끝난 뒤 응답을 보류해도 이미 발생한 변경은 되돌릴 수 없다. 원자적 처리와 중복 방지는 서비스 경계에서 보장한다. |
| 동일 유형의 이상이 간헐적으로 재발 | 제한 만료 후 같은 에셋에 반복되는 거부, 재검증 결과 변화 | 과거 사건의 비식별 요약과 반증을 제한된 기간 보존한다. 자동 재차단에는 현재의 독립적인 근거가 필요하다. |
| 동시 조사 수요 증가로 방어 지연 | 조사 대기 시간, 만료, 누락, 동일 에셋의 중복 조사와 모델 비용 | [현재 큐](../crates/daemon/src/model.rs)는 실행 1건과 대기 16건이다. 동일 사건을 병합하고 만료가 임박한 고위험 사건과 장애 사건에 처리 예산을 보장한다. 모델 정지 시 Reflex의 고정 상한을 유지한다. |
| 신뢰할 수 없는 입력에 의한 판단 왜곡 | 모델 제안과 독립 워커 평가 간 충돌, 지원되지 않는 행동이나 근거 | [정형 사건](../crates/core/cerebral/src/lib.rs)과 [정책 검사](../crates/daemon/src/engine.rs)를 유지한다. 원문 명령, 토큰, 새로운 대상이나 기간을 모델 출력으로 수용하지 않는다. |

객체별 인가와 필드별 최소 공개는 [OWASP API1](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/) 및 [API3](https://api-security.owasp.org/editions/2023/en/0xa3-broken-object-property-level-authorization/)의 권고에 따른다. 업무 흐름을 먼저 정의하고 위험에 맞춰 보호하는 기준은 [API6](https://api-security.owasp.org/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/)를, 세션 식별값과 토큰을 로그에서 제외하는 기준은 [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#data-to-exclude)를 참고했다.

## 구현 우선순위와 승인 기준

1. **정상 업무 보존**. [당시 한 칸짜리 최근 승인 기록](https://github.com/Hunter2030ZeRo/BLACKWALL/blob/6e58abae0334ab35bfb48ee47c95cf978c3b89e11bd32edbe673694d3d07c516/crates/core/reflex/src/sequence.rs#L77-L108)을 세션별 소수 객체의 만료 캐시로 바꾼 후보를 비교한다. 승인 기록은 업스트림에 재확인할 근거로만 쓰고 거부 즉시 해당 항목을 무효화한다. 요청당 힙 할당을 늘리지 않고 동일 객체 재방문 오탐이 줄며 세션 간 오인 허용이 없어야 한다.
2. **객체 이력과 오탐 측정**. 거부와 허용을 독립적으로 누적한 관측 전용 후보에서 정상·거부 교차 세션의 감지율을 측정한다. 정상 위주 세션, 공유 인증값, 권한 변경도 포함한다. 호스트가 거부한 요청에 대해서는 실제 업스트림 결정이 없으므로 운영 오탐률은 별도 정답이 확보된 표본에서만 계산한다.
3. **조사 성과의 귀속**. 사건 대기 시작·추론 시작·판정·집행·해제 시각과 차단 결과를 한 사건 ID로 연결한다. Reflex 단독, 판단 대기 보호만 적용, 모델 승인까지 적용한 세 조건을 비교해야 모델의 순효과와 대기 시간의 효과를 구분할 수 있다. 단순히 워커를 늘리기 전에 대기 지연 및 모델 실패율과 서비스 p99를 함께 평가한다.

이 문서의 보강안은 설계 검토 결과이며 [30분 혼합 시험](../benchmarks/2026-12-12-session-soak/README.md) 중 엔진 정책은 변경하지 않았다. 이 시험에서는 40개 혼합 세션 모두에서 기존 정상 업무의 오탐이 발생했고, 별도의 20개 교차 세션에서는 이상 요청 300건이 모두 업스트림까지 전달됐다. 이 두 결과가 1·2순위 개선의 근거다.
