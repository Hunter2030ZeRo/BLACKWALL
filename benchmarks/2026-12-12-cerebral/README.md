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

## CUDA 부분 오프로딩

동일한 Qwen4-35B-A3B 가중치와 장애 입력을 사용해 RTX 4070 Laptop GPU(8 GB)에서 한 번 더 실행했다. 각 조건의 `last_ms`는 임시 데몬 시작부터 검토 결과 기록까지의 시간이며 모델 로딩 시간은 포함하지 않는다.

| 조건 | 결과 기록 | 병렬 역할 | 제안 |
| --- | ---: | --- | --- |
| CPU | 136.760초 | traffic, dependencies, collateral | inspect |
| CPU + CUDA | 24.841초 | traffic, dependencies, collateral | inspect |

두 실행의 시간 비율은 5.51배로 CUDA 실행에서 81.8% 단축됐다. 각각 한 번씩 실행했고 생성 문구와 토큰 수가 달라질 수 있다. 추론 처리량이나 HTTP 응답 지연의 개선율로 해석할 수 없다. 이 조사 시간은 Reflex의 2초 증거 유효기간보다 길다. 관측 모드에서 점검만 제안했으며 실제 차단은 시험하지 않았다.

- 서버가 기록한 계획 시간은 9.108초, 병렬 호출 3개의 개별 시간은 6.963~8.417초, 종합 시간은 7.228초다. 세 호출은 서로 다른 슬롯에서 1ms 이내에 시작했다.
- CUDA0 모델 버퍼는 5,784.19 MiB였다. 서버가 42/42 레이어 오프로딩을 보고했지만 일부 전문가 가중치는 호스트 메모리에 남았다.
- `nvidia-smi`로 시험 프로세스 실행 전후를 포함해 1초 간격으로 수집한 26개 표본에서 GPU 전체 메모리 사용량은 최대 6,651 MiB, GPU 온도는 최대 60.64°C였다. 데몬 단독 자원 사용량과 구분해야 한다.
- [CUDA 측정 데이터와 응답](cuda.json)에 서버별 작업 시간, GPU 표본, 검토 결과를 담았다. 서버 종료 후 전원 관리는 `auto`, 장치는 `suspended`와 `D3cold` 상태였다.

## 재현

llama-server 빌드 12977 (1579b02545)을 사용했다. 두 GGUF 조각을 같은 디렉터리에 두고 `MODEL` 환경 변수에 첫 조각의 경로를 지정한다. 추론 API는 인증 없는 로컬 전용 테스트 서버이며 테스트 종료 후 중지한다.

```sh
llama-server -m "$MODEL" -ngl 0 --device none --no-op-offload --no-kv-offload \
  --temp 0 --host 127.0.0.1 --port 18976 --no-webui -t 6 -np 3 -c 6144 \
  --reasoning off --no-warmup -a blackwall-local
```

CUDA 조건에서는 위 CPU 서버 대신 아래 명령을 사용한다. 시험에는 드라이버 620.85.02와 기존 GGML 버전에 맞는 CachyOS `ggml-cuda` 1.2.0-1.1을 사용했다. 패키지 SHA-256을 로컬 패키지 목록과 대조하고 임시 경로에 추출했다. `CUDA_BACKEND`는 추출한 `libggml-cuda.so`의 절대 경로다. 이미 CUDA 백엔드가 설치되어 있으면 환경 변수 지정은 생략할 수 있다.

```sh
GGML_BACKEND_PATH="$CUDA_BACKEND" llama-server -m "$MODEL" \
  --device CUDA0 -ngl auto --fit on --fit-target 1280 \
  --temp 0 --host 127.0.0.1 --port 18976 --no-webui -t 6 -np 3 -c 6144 \
  --reasoning off --no-warmup -a blackwall-local -lv 4
```

모델 로딩이 끝나면 다른 터미널의 저장소 루트에서 실행한다.

```sh
cargo build --release --locked
python3 -B tests/live_model.py examples/cerebral.json
```

프로토콜 교체·타임아웃·정책 집행 시험은 [별도의 모의 공급자](../../tests/test_cerebral.py)를 사용했다. 실제 원격 유료 API나 엣지 장치에서는 시험하지 않았다.
