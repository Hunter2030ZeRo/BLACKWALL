# Cerebral 로컬 모델 연동 시험

2026-12-12에 Qwen4-35B-A3B (UD-IQ4_NL) 한 모델을 CPU로 실행했다. 임시 BLACKWALL 데몬에 의존 에셋 하나의 무결성 저하를 기록하고 [실제 모델 호출 시험](../../tests/live_model.py)으로 최종 제안이 최초 신호와 연결되는지 확인했다. 관측 모드이며 실서비스 요청과 고객 정보는 사용하지 않았다.

| 단계 | 결과 |
| --- | --- |
| 관측 | `asset_2`가 degraded, 보호 서비스 `asset_1`의 상태는 unknown |
| 계획 | 모델이 traffic, dependencies, collateral을 선택하고 서로 다른 질문 3개를 생성 |
| 병렬 분석 | llama-server 슬롯 0, 1, 2에서 각각 작업 447, 448, 449가 동시에 실행됨 |
| 종합 | 플래너가 세 보고서를 받고 `inspect` 제안, 최초 신호와 연결된 `model_review` 확인 |
| 시간 | 데몬 시작 후 136.760초에 결과 기록. 시작 직후 신호를 보냈으므로 조사에 약 137초 소요 |

[최종 실행 상태와 모델 응답](review.json)은 한 번의 관측 결과다. 요청당 지연이나 방어 성공률을 측정한 값이 아니다. 서버가 모델을 메모리에 올린 시간은 제외했다. 모델의 설명은 추론 결과이며 장애 원인이 확인된 것은 아니다.

처음에는 OpenVINO 경고가 반복돼 서버를 중단했다. 데몬이 해당 분석을 `unavailable`로 기록했다. CPU 전용으로 전환한 첫 조사에서 모델은 숫자 ID 2를 장애 수로 해석했다. 이후 입력 필드를 명시하고 ID를 `asset_2`처럼 표기하자 재시험에서는 두 에셋을 구분했다. 이 한 사례로 다른 모델이나 입력의 정확도를 보장할 수 없다.

## 재현

llama-server 빌드 12977 (1579b02545)을 사용했다. 두 GGUF 조각을 같은 디렉터리에 두고 `MODEL` 환경 변수에 첫 조각의 경로를 지정한다. 추론 API는 인증 없는 로컬 전용 테스트 서버이며 테스트 종료 후 중지한다.

```sh
llama-server -m "$MODEL" -ngl 0 --device none --no-op-offload --no-kv-offload \
  --temp 0 --host 127.0.0.1 --port 18976 --no-webui -t 6 -np 3 -c 6144 \
  --reasoning off --no-warmup -a blackwall-local
```

모델 로딩이 끝나면 다른 터미널의 저장소 루트에서 실행한다.

```sh
cargo build --release --locked
python3 -B tests/live_model.py examples/cerebral.json
```

프로토콜 교체·타임아웃·정책 집행 시험은 [별도의 모의 공급자](../../tests/test_cerebral.py)를 사용했다. 실제 원격 유료 API나 엣지 장치에서는 시험하지 않았다.
