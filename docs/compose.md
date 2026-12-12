# Linux에서 BLACKWALL 배포하기

저장소 루트에서 Docker Engine과 Docker Compose를 사용합니다. [기본 파일](../compose.yaml)만 사용하거나 아래 용도별 파일을 순서대로 추가하세요. BLACKWALL은 호스트 네트워크를 사용하므로 원래 TCP 상대 주소를 보고 호스트의 루프백 업스트림과 통신할 수 있습니다. 호스트의 다른 로컬 서비스에도 접근할 수 있다는 점을 고려하세요.

요청 수신 기본값은 `127.0.0.1:8080`, 업스트림은 `127.0.0.1:8081`입니다. 보호할 서비스는 별도로 실행합니다. 예제는 모두 관측 모드이며 원격 차단 권한은 꺼져 있습니다. 운영 전 `listener`, `upstream`, 에셋, 한도와 집행 모드를 확인하세요. `--wait`는 컨테이너 준비 상태를 확인합니다. 업스트림 응답이나 유료 API 호출을 자동 시험하지 않습니다.

## 1. 모델 없이 관측

```sh
docker compose up --build -d --wait
docker compose ps
docker compose exec -T blackwall blackwall status /run/blackwall/control.sock
docker compose down
```

[observe.json](../examples/observe.json)을 기본으로 사용합니다. 별도 파일을 쓰려면 `BLACKWALL_CONFIG`에 경로를 지정하세요. 이 옵션은 로컬 추론 모드에서도 기본 예제를 대체합니다. 모델이 필요한 경우 해당 파일에 `cerebral` 설정이 있어야 합니다.

## 2. 별도 추론 호스트 또는 관리형 API 연결 (운영 권장)

Cerebral이 로컬과 원격 모두에서 조사 계획을 세우고 병렬 분석과 최종 판단을 수행합니다. 운영 시에는 서비스 호스트에서 BLACKWALL만 실행하고 별도 추론 서버나 관리형 API를 지정하세요. 서비스 호스트에 모델 가중치나 GPU 드라이버가 필요 없습니다. 원격 추론의 지연은 조사 완료 시점에 영향을 줍니다. Reflex는 요청 처리를 계속하며 제한 제안을 집행하기 전에 최신 관측치를 다시 확인합니다.


[API 구성](../compose.api.yaml)은 BLACKWALL만 실행합니다. [외부 공급자 예제](../examples/external-api.json)를 복사하고 `cerebral.planner.endpoint`와 `model`을 실제 공급자에 맞게 변경합니다. 예제의 `inference.example`은 자리표시자입니다. 원격은 HTTPS만 허용하며 API 유형과 출력 형식은 [공급자 설정](../README.md#공급자-선택과-교체)을 따릅니다.

```sh
install -d -m 0700 ./run/api
cp examples/external-api.json ./run/api/config.json
export BLACKWALL_API_CONFIG="$PWD/run/api/config.json"
export BLACKWALL_API_KEY_FILE="$PWD/run/api/blackwall_api_key"
```

`BLACKWALL_API_KEY_FILE`이 가리키는 파일에 Bearer 토큰 값만 한 줄로 준비하세요. 파일은 최대 8 KiB입니다. 호스트의 비공개 디렉터리에 두고 컨테이너 UID 65532에 읽기 권한을 주세요. 예를 들어 Linux에서 아래처럼 파일 소유자와 권한을 지정할 수 있습니다. 키 값은 명령 인수, 환경 파일이나 JSON에 넣지 않습니다.

```sh
sudo install -o 65532 -g 65532 -m 0400 /path/to/private-token "$BLACKWALL_API_KEY_FILE"
docker compose -f compose.yaml -f compose.api.yaml config --services
docker compose -f compose.yaml -f compose.api.yaml up --build -d --wait
docker compose -f compose.yaml -f compose.api.yaml exec -T blackwall blackwall status /run/blackwall/control.sock
```

`config --services`에는 `blackwall` 하나만 표시됩니다. Compose가 키를 `/run/secrets/blackwall_api_key`에 마운트하며 `api_key_secret`에는 이 파일 이름만 사용합니다. 허용 문자는 영문·숫자·밑줄·하이픈입니다. 키, 설정 파일 교체 후에는 같은 파일 조합으로 `up -d --force-recreate --wait`를 실행해 마운트와 인증 정보를 다시 읽으세요. 인증이 필요 없는 API는 기본 파일만 사용하고 `BLACKWALL_CONFIG`로 시크릿 참조가 없는 공급자 설정을 지정합니다.

```sh
docker compose -f compose.yaml -f compose.api.yaml down
```

## 3. 로컬 모델 서버를 별도 컨테이너로 실행

[로컬 구성](../compose.local.yaml)은 [cerebral.json](../examples/cerebral.json)과 다이제스트를 고정한 llama.cpp CPU 서버를 사용합니다. GGUF는 사용자가 준비하며 이미지에는 포함되지 않습니다. 모델 디렉터리와 그 안의 파일은 UID 65532가 읽을 수 있어야 합니다. 모델 파일을 나눠 받았으면 모든 조각을 같은 디렉터리에 두고 첫 파일을 선택합니다.

```sh
export BLACKWALL_MODEL_DIR=/srv/blackwall/models
export BLACKWALL_MODEL_FILE=model.gguf
docker compose -f compose.yaml -f compose.local.yaml up --build -d --wait --wait-timeout 300
docker compose -f compose.yaml -f compose.local.yaml ps
docker compose -f compose.yaml -f compose.local.yaml logs --tail 30 llm
```

- `BLACKWALL_MODEL_FILE`은 마운트 루트 기준 상대 경로입니다. Hugging Face 캐시에 마운트 밖을 가리키는 링크가 있으면 실제 파일을 별도 디렉터리에 준비합니다. 예를 들어 `cp -L --reflink=auto /path/to/snapshot/quant/*.gguf "$BLACKWALL_MODEL_DIR/"`로 복사할 수 있습니다. 복제 기능이 없는 파일 시스템에서는 실제 디스크 공간이 필요합니다.
- 호스트 포트는 `127.0.0.1:18976`에만 게시합니다. Cerebral은 `http://127.0.0.1:18976/v1/chat/completions`로 모델 별칭 `blackwall-local`을 호출합니다. 이 서버에는 인증이 없으므로 신뢰하는 단일 호스트에서 사용하세요. 외부 공개용 서비스가 아닙니다.
- 모델은 3개 슬롯과 총 6,144 토큰 컨텍스트, CPU 스레드 6개를 사용합니다. 모델 크기와 메모리에 맞게 조정하세요. `llm`이 늦게 뜨거나 중단돼도 BLACKWALL은 시작 및 요청 처리를 계속합니다. 이때 모델 호출은 실패할 수 있습니다.
- 두 서비스의 상태를 확인한 뒤 종료하거나 다른 모드로 전환하려면 다음을 실행합니다.

```sh
docker compose -f compose.yaml -f compose.local.yaml down
```

## 4. 로컬 NVIDIA CUDA 추론

앞 절의 모델 환경 변수 두 개와 NVIDIA GPU를 사용할 수 있는 Docker Engine이 필요합니다. [CUDA 구성](../compose.cuda.yaml)을 로컬 구성 뒤에 적용하면 추론 이미지만 CUDA 빌드로 교체하고 GPU 한 개를 예약합니다. 모델 경로, 슬롯, 컨텍스트, 루프백 포트는 CPU 구성과 같습니다. GPU와 모델은 BLACKWALL 컨테이너에 마운트하지 않습니다.

```sh
export BLACKWALL_GPU_ID=0
export BLACKWALL_GPU_HEADROOM_MIB=1280
bw_cuda() {
  docker compose -f compose.yaml -f compose.local.yaml -f compose.cuda.yaml "$@"
}
bw_cuda run --rm --no-deps llm --list-devices
bw_cuda up --build -d --wait --wait-timeout 300
bw_cuda ps
docker inspect --format '{{.State.Pid}}' "$(bw_cuda ps -q llm)"
nvidia-smi --query-compute-apps=pid,process_name,used_gpu_memory --format=csv
bw_cuda down
```

장치 목록에서 컨테이너의 `CUDA0`을 확인한 뒤 기동하세요. 호스트 GPU 번호는 `BLACKWALL_GPU_ID`로 지정하며 기본값은 0입니다. 서버는 `--fit on`과 `--n-gpu-layers auto`로 가용 메모리에 맞게 일부 연산을 CPU에 남길 수 있습니다. `BLACKWALL_GPU_HEADROOM_MIB`는 남겨 둘 VRAM 목표치입니다. 준비 상태와 별개로 서버 PID와 GPU 할당 PID가 일치하는지 확인하세요.

### 표준 GPU 예약을 사용할 수 없는 시험 호스트

이번 시험 호스트에서는 Docker가 NVIDIA CDI 장치를 찾지 못했습니다. [직접 연결 구성](../compose.cuda.direct.yaml)은 Linux x86-64, GPU 0, `/usr/lib` 아래 버전별 드라이버 파일이 있는 동일한 배치에서만 사용하세요. Compose의 `!reset` 지원이 필요합니다. 표준 예약을 제거하고 추론 서버에 장치 세 개와 읽기 전용 드라이버 라이브러리 네 개를 연결합니다. 이 경로에서는 `BLACKWALL_GPU_ID`로 장치를 바꿀 수 없습니다. 드라이버 업데이트 후 버전과 경로를 다시 확인하세요.

```sh
export BLACKWALL_DRIVER_VERSION="$(nvidia-smi -i 0 --query-gpu=driver_version --format=csv,noheader)"
bw_direct() {
  docker compose -f compose.yaml -f compose.local.yaml -f compose.cuda.yaml -f compose.cuda.direct.yaml "$@"
}
bw_direct run --rm --no-deps llm --list-devices
bw_direct up --build -d --wait --wait-timeout 300
bw_direct ps
bw_direct down
```

## 운영과 검증

같은 프로젝트에서 구성을 바꿀 때는 기존 파일 조합으로 먼저 `down`을 실행하세요. API 모드로 전환한 뒤 이전 로컬 서버가 남는 상황을 방지합니다. 서비스는 비루트로 실행하며 루트 파일 시스템은 읽기 전용입니다. 제어 소켓은 전용 0700 tmpfs를 사용합니다. 대시보드 토큰 등 추가 파일은 별도로 읽기 전용 마운트합니다.

아래 [재현 시험](../tests/compose_smoke.py)은 임시 프로젝트와 루프백 업스트림을 만들고 정상 종료 시 제거합니다. 기본 시험은 인증을 검사하는 모의 API를 사용합니다. 로컬 시험은 위의 두 모델 환경 변수와 비어 있는 18976 포트가 필요하며 실제 GGUF를 로드합니다.

```sh
docker compose build blackwall
python3 -B tests/compose_smoke.py
python3 -B tests/compose_smoke.py --local
```

CUDA 시험은 CPU 시험의 `--local` 대신 표준 예약에서 `--cuda`, 직접 연결에서 `--cuda-direct`를 사용합니다. 로컬 Docker 호스트에서 `nvidia-smi`로 추론 서버 PID의 VRAM 할당을 확인하고, 실제 모델 판단 후 추론 컨테이너를 멈춰도 Reflex가 동작하는지 검사합니다.

별도 루프백 서버로 실모델 API를 시험하려면 `blackwall-local` 별칭과 시험용 키로 Chat Completions 서버를 준비하고 `BLACKWALL_API_KEY_FILE`을 지정한 뒤 `python3 -B tests/compose_smoke.py --live-api-port 18987`을 실행합니다. 이 시험은 해당 포트로 키를 전송하므로 직접 시작한 서버와 임시 키만 사용하세요.

## 2026-12-12 배포 시험 결과

[CUDA 추가 후 검증](https://github.com/Hunter2030ZeRo/BLACKWALL/tree/90b0d50b94d2363a8b116431f3052b6c16b3e651bf51a1d0712532a38fa2ccd7)에서 운영 이미지를 다시 빌드하고 `--cuda-direct`로 Qwen4-35B-A3B UD-IQ4_NL의 GPU 0 할당을 확인했습니다. 의존성·정상 사용자 영향 분석과 `inspect` 제안까지 19.3초가 걸렸습니다. 추론 컨테이너 중단 후 정상 200·한도 초과 429를 확인했습니다. BLACKWALL 단독 구성에서도 인증을 요구하는 모의 API 시험을 통과했습니다. [30분 혼합 부하 시험](../benchmarks/2026-12-12-compose-cuda/README.md)은 별도 시험 이미지로 수행했습니다.

### CUDA 추가 전 CPU 및 API 검증

[검증한 커밋](https://github.com/Hunter2030ZeRo/BLACKWALL/tree/d77c10f4adbf69cf5bc39db52e0885a47a87ad36d50e32702a3aea2ee087e208) 기준 Linux amd64, Docker Engine 29.10.1, Compose 5.8.1에서 실행했습니다. 실모델은 Qwen4-35B-A3B UD-IQ4_NL 두 조각을 CPU로 구동했습니다. 임시 서비스의 의존 에셋에 합성 장애 신호를 한 번 기록하고 이벤트 그래프에서 원본 신호와 연결된 `model_review` 제안을 확인했습니다.

| 구성 | Compose 서비스 | 확인 결과 |
| --- | --- | --- |
| 기본 | blackwall | 모델 파일·키 없이 빌드와 상태 검사 통과 |
| 로컬 추론 | blackwall, llm | 두 서비스 모두 healthy. 의존성·정상 사용자 영향 분석 후 `inspect` 제안. 추론 컨테이너 중단 후에도 정상 200·한도 초과 429 확인 |
| 외부 API 경로 | blackwall | 별도 프로세스의 Qwen 서버가 무인증 요청에 401 반환. 시크릿 인증 후 트래픽·정상 사용자 영향 분석과 `inspect` 제안, 200·429 확인 |
| 모의 API | blackwall | 임시 Bearer 키를 요구하는 모의 공급자에서 계획·하위 분석 2개·최종 판단 성공 |

로컬 서버는 llama.cpp 빌드 13186, 별도 서버는 빌드 12977을 사용했습니다. 재현 스크립트에서 신호 등록 후 완료 확인까지 각각 97.9초, 100.6초가 걸렸습니다. 모델과 출력이 달라질 수 있는 단일 기능 시험입니다. 외부 API 경로는 같은 호스트의 독립적인 루프백 HTTP 서버에서 검증했습니다. 원격 상용 공급자의 HTTPS·과금·호환성은 시험하지 않았습니다.
