# ColdTrace

컴파일된 바이너리에서 취약점을 찾고, 샌드박스에서 실행해 증명하는 에이전트입니다. Ghidra로 바이너리를 분석하고 Claude Code 위에서 동작합니다.

**조사는 LLM이 자유롭게, 판정은 코드가 엄격하게, 승인은 사람이 합니다.**

> 허가받은 대상에만 사용하세요. 본인 소유의 프로그램, 오픈소스, 버그 바운티 범위 안의 대상이 여기에 해당합니다.

## 동작 방식

```mermaid
flowchart TD
    A["경로 뽑기<br/>입력 → 위험한 함수"] --> B["summarize<br/>함수 요약"]
    B --> C["reason<br/>실험실에서 조사, 가설"]
    C -->|문제 없음| S["Orchestrator의 판단"]
    C -->|가설| D["check<br/>주장 대조, 재현"]
    D -->|틀린 주장, 재현됨| S
    D -->|틀린 주장 없음| E["emulate<br/>함수 단위 실행"]
    E --> S
    S -->|원인이 있는 곳부터 다시| C
    S -->|문제 없음, 탈락 확정| A
    S -->|진행| F["dup-checker<br/>공개 여부 검색"]
    F -->|새로운 결함 후보| G{{"관문 1: 사람"}}
    F -->|이미 공개됨| J["recorder<br/>기록"]
    G -->|accept| H["poc-writer<br/>PoC 작성과 시험"]
    G -->|reject| J
    H --> I["prove<br/>샌드박스 증명"]
    H -->|가져온 값으로 증명할 때| L["normal-use<br/>정상 기능으로 시도"]
    L --> I
    I --> T["Orchestrator의 판단"]
    T -->|PoC 다시| H
    T -->|가설 다시| C
    T -->|결과 확정, 기록 다시| J
    J --> T
    T -->|기록 확정| K{{"관문 2: 사람"}}
    K -->|다음 경로| A

    classDef llm fill:#fde7d3,stroke:#c2703d,color:#222
    classDef code fill:#dcebf7,stroke:#3f77a6,color:#222
    classDef human fill:#e3f1dc,stroke:#5b8f3e,color:#222
    class B,C,F,H,J,L llm
    class A,D,E,I code
    class G,K human
```

주황은 LLM, 파랑은 코드, 초록은 사람입니다. 색이 없는 칸은 창(Orchestrator)이 하는 판단입니다. 예외 전이는 생략했습니다.

1. **경로 뽑기:** 외부 입력이 들어오는 곳에서 위험한 함수까지의 호출 경로를 뽑아 순위를 매깁니다.
2. **조사:** LLM이 네트워크가 끊긴 실험실에서 대상을 자유롭게 실행해 보고 가설을 냅니다. 경로 근처에서 더 나은 결함을 찾으면 그것을 내도 됩니다.
3. **확인:** 코드가 가설의 주장을 바이너리와 대조하고, 재현 스크립트가 있으면 새 환경에서 직접 다시 실행합니다.
4. **증명:** 사람이 승인하면 PoC를 만들어 별도의 샌드박스에서 실행합니다. 실행마다 바뀌는 표식이 공격 입력 두 번에서 모두 나오고 정상 입력에서는 나오지 않아야 `confirmed`입니다.
5. **기록:** 결과에서 얻은 교훈은 사람이 승인해야 다음 분석에 쓰입니다.

`poc-writer`는 승인된 그 결함을 트리거하는 일만 합니다. 다른 결함으로 성공한 PoC는 내지 못하고, 보게 된 다른 결함은 메모로만 남깁니다. 다음 단계는 코드가 저장된 상태를 보고 정하며, 가설을 되돌릴지는 Orchestrator가 코드가 허용한 길 안에서 고릅니다. 구조와 설계 이유는 [docs/overview.md](docs/overview.md)에 있습니다.

### LLM 에이전트

| 에이전트 | 하는 일 | 모델 |
|---|---|---|
| `summarize` | 경로에 있는 함수를 사실만 요약 | DeepSeek v4.1 flash |
| `reason` | 조사와 가설, 재현 스크립트 | Claude Sonnet 5.6 |
| `dup-checker` | 이미 공개된 버그인지 웹 검색 | Claude Haiku 5.5 |
| `poc-writer` | PoC와 비교용 정상 입력 작성 | DeepSeek v4.1 flash |
| `normal-use` | 결함을 모르는 채 정상 기능만으로 같은 값을 얻어 보기. 얻으면 증명을 인정하지 않음 | Claude Sonnet 5.6 |
| `recorder` | 결과와 교훈 기록 | DeepSeek v4.1 flash |

사용자가 보는 창(Orchestrator)은 Claude Opus 5.6으로 동작합니다. 에이전트를 부르고 결과를 제출하는 일 외에, 가설, PoC, 기록 단계가 끝날 때마다 그 단계가 목적을 이뤘는지, 못 이뤘다면 왜인지 찾습니다. 결과가 틀렸는지, 모자란지, 시험 자체가 성립하지 않았는지를 구분해 근거와 함께 남기고, 원인이 있는 단계로 되돌립니다. 기록에 언급된 다른 결함과 끝까지 보지 못한 곳은 새 경로로 추가합니다. 판정을 바꾸거나, 탈락하지 않은 가설을 버리거나, 검증과 관문을 건너뛸 수는 없습니다. 판단과 이유는 관문과 보고서에 나옵니다.

## 현재 상태

첫 릴리스(0.1.0, 2026-12) 기준입니다. 무엇이 확인됐고 무엇이 아닌지를 구분해 적습니다.

- **확인한 것**
  - 공개된 결함을, 볼 위치(호출)를 지정해 주었을 때 찾아서 PoC까지 냈습니다. 위치를 알려 주지 않은 것은 아니며, 모델이 그 CVE를 알고 있을 수 있습니다.
  - 위치를 알려 주지 않고 바이너리만 준 실행에서 심어 둔 결함을 찾았습니다. 도중에 실험실이 공식 소스를 받았으므로 바이너리만으로 찾은 것으로 보지 않습니다. 실행 통제는 보이지 못했습니다.
  - 메모리 손상이 아닌 결함 하나를 심은 작은 프로그램에서, 바이너리만으로 그 결함을 찾아 `confirmed`까지 갔고 결함 없는 짝에서는 PoC가 실패했습니다. 실행 한 번이며 관문은 검토 없이 승인했습니다.
  - CVSS 9.8인 공개 CVE 15개 가운데 10개가 분석 후보 200개 안에 듭니다. 후보에 든다는 뜻이지 찾아냈다는 뜻은 아닙니다.
- **확인하지 못한 것**
  - `confirmed`는 에이전트가 만든 장면에서 공격이 성공했다는 뜻이며 장면이 현실적이라는 보장은 아닙니다. 위 실행의 `confirmed` 9개 중 특별한 조건 없이 믿을 수 있는 것은 심은 결함 1개였습니다.
  - 실제 소프트웨어의 알려지지 않은 결함을 찾는다는 증거는 아직 없습니다.
  - 이번에 더한 관점, 단계마다의 판단, 결과 순서, 권한 상승 증명은 기능 하나하나의 효과를 따로 재지 않았습니다.

| 대상 | 분석 | 증명 |
|---|---|---|
| Linux ELF x86_64 | 지원 | 지원 |
| Linux ELF, 다른 아키텍처 | 지원 | qemu-user 사용 (ARM만 확인) |
| 펌웨어 이미지 | 안의 ELF를 꺼내 분석 | 프로그램 단위만 |
| Windows PE | 코드는 있으나 실제 대상으로 확인하지 않음 | 미지원 |
| Android, .NET, 웹 | 미지원 | 미지원 |

## 설치

Ubuntu 26.04(WSL2)에서만 확인했습니다.

**필요한 것**
- Python 3.13과 [uv](https://docs.astral.sh/uv/)
- Ghidra 12.2와 JDK 25
- Docker (`sudo` 없이 `docker` 명령이 되어야 함): PoC 작성, 시험, 증명
- `bubblewrap`, `gdb`, `strace`: 그 앞의 조사와 재현
- 다른 아키텍처를 조사할 때: `gdb-multiarch`, `qemu-user`
- 펌웨어 이미지를 분석할 때: `binwalk`
- [Claude Code](https://code.claude.com/docs) (로그인된 상태)
- OpenCode API 키 (DeepSeek 모델용)

**설치 명령**

저장소 폴더에서 한 번 실행합니다.
```bash
bin/coldtrace setup
```
빠진 프로그램과 설치 명령을 알려 주고, Ghidra를 찾아 Python 패키지를 설치하고, API 키를 물어 저장하고, `~/.local/bin/coldtrace`를 만들어 어느 폴더에서나 쓸 수 있게 합니다. 여러 번 실행해도 됩니다.

- Ghidra를 찾지 못하면 위치를 알려 주세요: `bin/coldtrace setup --ghidra /path/to/ghidra`. 위치는 `coldtrace.toml`에 저장됩니다.
- 바꾸지 않고 설치·도구 상태만 진단할 때: `coldtrace doctor` (`coldtrace setup --check`도 동일)
- API 키는 `~/.config/snitch/opencode.key`에 본인만 읽을 수 있게 저장됩니다. 환경 변수 `COLDTRACE_OPENCODE_KEY`로 줘도 됩니다. `snitch`는 이 프로젝트의 옛 이름입니다.
- `sudo`가 필요한 설치는 명령만 알려 주고 직접 실행하지 않습니다.

PoC 단계의 도구는 `infra/docker/Dockerfile`로 고정한 이미지에 들어 있습니다. 처음 필요할 때 자동으로 만들어지고, 미리 만들려면 다음을 실행합니다.
```bash
coldtrace setup --docker
```

`reason`의 실험실에 Valgrind와 gef를 넣으려면 한 번만 실행합니다(선택, 약 93MB).
```bash
coldtrace setup --lab-tools
```

## 사용법

```bash
coldtrace ./target --product uftpd --version 2.11   # 새 분석 시작 (옵션을 앞에 써도 됨)
coldtrace                                           # 하던 분석 이어가기
coldtrace resume uftpd                              # 대상 이름(또는 번호)으로 바로 이어가기
coldtrace status uftpd                              # 분석·서비스 상태 한눈에 보기
coldtrace list                                      # 대상별 분석 목록 (list uftpd로 필터)
coldtrace report uftpd                              # 대상 이름으로 결과 보기 (번호도 가능)
coldtrace report uftpd --path p0001                 # 특정 경로의 상세 자료(review.md) 바로 보기
```

제품 이름과 버전은 선택이며, 이미 공개된 취약점인지 찾을 때 씁니다. 주지 않으면 LLM이 바이너리 안에서 찾은 이름을 쓰고, 그 이름이 실제로 들어 있는지는 코드가 확인합니다. 첫 실행 뒤에는 창을 먼저 열고 바이너리의 절대 경로를 말해도 됩니다. 공백이나 한글이 든 경로는 터미널에서 `coldtrace <경로>`로 시작하세요.

- **다른 대상으로 바꾸기:** 끝나지 않은 분석이 있으면 이어갈지, 보관하고 새로 시작할지 묻습니다. 묻지 않고 바꾸려면 `--force-switch`를 붙입니다.
- **보관한 분석으로 돌아가기:** `coldtrace`를 실행해 고르거나, `coldtrace resume <대상|번호>`로 바로 이어갑니다. 끝나지 않은 분석이 현재 것 하나뿐이면 묻지 않고 이어갑니다.
- **오류로 멈췄을 때:** 원인을 고치고 `coldtrace`를 다시 실행하면 멈춘 단계부터 이어집니다.

이후는 자동으로 진행되고, 진행 상황은 상태 줄에 나옵니다. 답이 필요한 후보가 생기면 창에 알리고(공격자가 얻는 결과가 큰 후보는 설명까지 바로), 목록은 결과가 큰 순서로 보여 주며, 답을 기다리는 동안 다음 후보를 계속 분석합니다. 바로 답해도 되고 나중에 모아서 답해도 됩니다. 답한 후보는 보던 경로가 끝나는 대로 이어지고, 분석할 것이 더 없으면 멈춰서 남은 후보를 모두 보여 줍니다.

| 입력 | 관문 1: 증명해 볼까요? | 관문 2: 기억에 남길까요? |
|---|---|---|
| `accept` 또는 `승인` | PoC를 만들어 샌드박스에서 실행 | 교훈을 다음 분석에 사용 |
| `reject 이유` 또는 `거절 이유` (이유는 선택) | 증명하지 않고 기록만 남김 | 교훈을 저장하지 않음 |

여러 후보가 기다리면 경로를 함께 적습니다. `accept p0003`, `reject p0004 이유`, `accept p0003 p0005`처럼 쓰거나 한 줄에 하나씩 씁니다. 기다리는 목록은 `coldtrace status`, 후보의 설명은 `coldtrace report --path p0003`으로 봅니다.

관문에서는 무엇을 찾았는지, 코드가 무엇을 확인했는지, 무엇을 주의해야 하는지 창에 설명이 나옵니다. 재현 스크립트 같은 자세한 자료는 `runs/<run>/<경로>/<관문>/a1/review.md`에 있습니다.

### 결과

분석이 끝나면 창에 결과가 나오고, `coldtrace report`로 언제든 다시 볼 수 있습니다. 경로마다 판정, 버그의 종류와 위치, 자세한 자료의 위치가 나옵니다.

| 판정 | 뜻 |
|---|---|
| `confirmed` | 공격자가 얻는 결과를 샌드박스에서 증명함: 명령 실행, 더 높은 권한으로의 상승, 지켜지던 값이나 내부 메모리의 유출, 지켜야 할 데이터의 변조. 실행 통제나 메모리 쓰기까지만 보이면 `danger_possible`. 무엇을 증명했는지는 관문 2에 나옴 |
| `danger_possible` | 통제까지는 못 보였지만, 메모리 덮어쓰기처럼 위험한 행동이 가능한 손상을 확인함 |
| `crash_only` | 죽기는 하지만 통제했다는 증거가 없음 |
| `same_defect` | 이번 분석의 앞선 경로에서 이미 다룬 버그 |
| `duplicate` | 이미 공개된 버그 |
| `rejected` | 검증을 통과하지 못함. 진짜 버그가 섞일 수 있으니 직접 확인하세요 |
| `no_issue` | 문제를 찾지 못함. 안전하다는 보장은 아닙니다 |

`confirmed`도 PoC가 실제로 무엇을 했는지 관문 2에서 확인하세요.

## 설정

기본값은 `vh/config.py`에 있고, `coldtrace.toml`에 적은 값만 바뀝니다.

| 키 | 기본값 | 뜻 |
|---|---|---|
| `enumerate.max_paths` | 200 | 검사할 경로 수 상한 |
| `enumerate.views` | `{ write = 60, names = 30, rights = 30, queries = 10 }` | 위 상한과 별도로, 다른 관점이 더 검사할 경로 수의 상한. `write`는 반복문이 직접 쓰거나 힙으로 바로 읽는 곳, `names`는 다른 파일로 바뀔 수 있는 이름, `rights`는 권한과 인증, `queries`는 입력이 섞이는 질의문. 0이면 끔 |
| `dup.search` | `"names"` | 웹 검색 범위. `"off"`는 검색 안 함, `"open"`은 검색어 제한 없음 |
| `dup.osv` | `true` | 제품 이름과 버전으로 osv.dev의 공개 취약점을 조회해 중복 검사에 줄지. `dup.search = "off"`면 하지 않음 |
| `lab.fetch` | `true` | LLM의 실험실이 요청한 패키지를 밖에서 받아 올지 |
| `graph.N_PROVE` | 3 | 가설 하나에 PoC를 시도하는 횟수 |
| `graph.steer` | `true` | Orchestrator가 판단할지. `false`면 코드 규칙만으로 진행 |
| `graph.stages` | `true` | 탈락한 가설, PoC, 기록까지 단계마다 판단할지. `false`면 통과한 가설과 "문제없음"만 판단하고 재시도는 횟수로 정함 |
| `graph.N_RETURN` | 4 | 경로마다 되돌릴 수 있는 횟수의 합 |
| `graph.N_ASK` | 2 | 그중 `reason`부터 다시 하는 횟수(요약부터 다시 하는 것 포함) |
| `graph.N_FIX` | 2 | 그중 재현 스크립트만 다시 만드는 횟수 |
| `graph.N_SURVEY` | 3 | 실행이 끝날 때 보지 못한 곳에서 추가할 수 있는 경로 수 |
| `graph.N_FOLLOW_UP` | 3 | 경로마다 새로 추가할 수 있는 경로 수 |
| `prove.backend` | `"docker"` | PoC 단계를 실행할 곳. `"bwrap"`이면 이 컴퓨터에 설치된 도구를 씀 |
| `lab.poc_calls` | 30 | PoC 시도 한 번에 `poc-writer`가 실험실을 쓸 수 있는 횟수 |
| `lab.normal_calls` | 15 | `normal-use`가 실험실을 쓸 수 있는 횟수 |
| `graph.normal_use` | `true` | 가져온 값으로 증명할 때 정상 사용과 비교할지 |

에이전트의 모델은 `.claude/agents/*.md`의 `model`에서 바꿉니다. 창의 모델은 환경 변수 `COLDTRACE_ORCHESTRATOR_MODEL`로 바꿉니다. 에이전트마다 쓴 모델은 분석을 시작할 때 `runs/<id>/config.json`의 `models`에 남습니다.

## 안전장치와 외부로 나가는 정보

에이전트의 도구 호출은 실행 전에 훅이 검사하며, 허용 목록에 없으면 거부합니다. 관문은 사람이 입력한 답만 인정합니다.

- **실험실과 샌드박스:** 외부 네트워크가 없고, 호스트의 개인 파일은 보이지 않습니다. PoC는 무해한 표식만 남깁니다.
- **모델 제공자:** 디컴파일된 코드와 분석 내용이 Anthropic과 OpenCode로 전송됩니다.
- **웹 검색:** 기본 설정에서는 제품과 프로그램 이름, CVE 번호, 일반적인 버그 용어만 검색합니다. 미공개 대상이라면 `dup.search = "off"`를 권합니다.
- **패키지 요청:** 실험실에서 필요한 라이브러리나 소스는 바깥의 별도 프로그램이 배포판 저장소, PyPI, GitHub 등 정해진 곳에서만 받습니다. 무엇을 찾는지가 그 서버에 드러납니다. `lab.fetch = false`로 끌 수 있습니다.

모델 요청은 로컬 프록시(`infra/model_router.py`)를 거치며, Claude 요청에는 Claude Code의 로그인이 그대로 쓰입니다. 이 방식이 구독 약관에 맞는지는 확인하지 않았습니다.

## 저장소 구조

```
bin/coldtrace     실행 명령
AGENTS.md         Orchestrator 규칙
.claude/agents/   LLM 에이전트 6개
.claude/hooks/    도구 호출 검사, 관문 답 기록
.mcp.json         에이전트가 쓰는 Ghidra와 실험실 연결
vh/graph/         상태, 전이, 관문
vh/nodes/         코드 노드와 에이전트 입력 묶음
vh/schemas/       에이전트 출력 형식
vh/ghidra/        Ghidra 서비스와 에뮬레이션
vh/lab/           LLM이 대상을 자유롭게 실행해 보는 실험실과 재현
vh/sandbox/       PoC 실행과 판정
vh/kb/            실행 사이의 기억
infra/            설치와 목록 같은 사용자 명령, 모델 라우터, 창 설정, 패키지 받기, PoC 도구 이미지
docs/             설계 설명과 명세
```

실행하면 `runs/`(분석 기록), `kb/`(기억), `work/`(작업 파일)가 생깁니다. 대상의 분석 내용이 들어 있으므로 git에 올리지 않습니다.

회귀 테스트와 평가 사례는 `tests/`와 `eval/cases/`에 있습니다([tests/README.md](tests/README.md)). 개발 중의 실험 코드와 예전 테스트는 포함하지 않으며, 명세와 코드 주석에 그 파일 이름이 남아 있을 수 있습니다.

- [docs/overview.md](docs/overview.md): 구조와 설계 이유
- [docs/SPEC.md](docs/SPEC.md): 상세 명세와 결정 기록
