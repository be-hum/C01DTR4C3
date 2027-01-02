# ColdTrace 구현 명세 (SPEC)

- 이름 (2026-12-23): 프로젝트 이름은 ColdTrace다(이전 이름 snitch). 저장된 데이터와 PoC가 쓰는 식별자는 옛 이름을 유지한다: 스키마 ID `snitch/<node>/v1`, 샌드박스의 `SNITCH_*` 변수와 `/snitch_marker`, Ghidra 프로젝트 이름, 키 폴더 `~/.config/snitch`. 저장소 폴더는 `coldtrace`이고, 옛 경로 `snitch-2`는 저장된 run의 절대 경로 때문에 링크로 남긴다.
- 원본: `snitch_build_prompt.md` (이하 "지시서"). 지시서와 충돌하면 **지시서가 우선**한다.
- 이 문서는 지시서를 "무엇을 어떤 형태로 만드는가" 수준까지 구체화한다. 지시서 2장(불변 원칙)은 다시 쓰지 않고 장 번호로 가리킨다(예: `지§2.6`).
- 표기
  - **D-xx**: 이 명세가 내린 구현 결정. 지시서의 범위 안이며, 리뷰에서 뒤집을 수 있다.
  - **Q-xx**: 지시서에 답이 없거나 서로 맞지 않아 사용자에게 물은 것. 모두 답을 받았다(18장 결정 기록).
- 작성일: 2026-12-21 · **상태: 확정 (M0 착수 가능)**
- 이후 바꿀 때는 18장에 날짜와 함께 기록하고, 해당 절을 고친다.

---

## 1. 확인된 개발 환경 (2026-12-21 실측)

| 항목 | 값 | 비고 |
|---|---|---|
| OS | Ubuntu 26.04.1 LTS on WSL2 (kernel 6.18) | |
| 시스템 Python | 3.14.4 | **PyGhidra 의존성 jpype1 1.5.2 wheel이 cp313까지만 있다** → 사용 불가 |
| uv Python | 3.13.15, 3.12.14 설치됨 | **D-01: 3.13 고정** (`requires-python = "==3.13.*"`) |
| Ghidra | 12.2 PUBLIC, `/opt/tools/ghidra_12.2_PUBLIC` | `application.java.min=25` |
| JDK | OpenJDK 25.0.5.1 | Ghidra 요구 충족 |
| PyGhidra | Ghidra 동봉 `pyghidra-3.2.0` (`Ghidra/Features/PyGhidra/pypkg/dist`) | 이 wheel을 로컬 경로로 설치 |
| gdb | `gdb`, `gdb-multiarch` | |
| QEMU user | `qemu-arm`, `qemu-mips`, `qemu-mipsel`, `qemu-aarch64` | |
| 크로스 컴파일러 | `arm-linux-gnueabihf-gcc` 15, `x86_64-linux-gnu-gcc` 15 | **MIPS 크로스 gcc 없음** |
| 샌드박스 | bubblewrap 0.11.1 (비특권 userns 동작), Docker 29.9 (접근 가능) | 아래 실험 참조 |
| 기타 | binwalk, 6코어, 15 GiB RAM | |

**샌드박스 실험 (D-02의 근거)**: 바깥 `bwrap --unshare-all`(loopback만 있는 netns) 안에서 대상 역할 프로세스가 표식 디렉토리를 bind-mount한 채 127.0.0.1:9999에서 대기하고, 안쪽에 중첩한 `bwrap --unshare-user --unshare-pid --unshare-ipc --tmpfs /tmp`(net은 공유) 클라이언트가 접속했다. 결과: 클라이언트는 **표식 디렉토리를 볼 수도 쓸 수도 없었고**(`No such file or directory`), 루프백 TCP는 통했으며, 표식은 대상 프로세스만 만들었다. → 지§7.7 조건 4를 마운트 네임스페이스 분리로 강제할 수 있다.

---

## 2. 기술 스택

| 용도 | 선택 | 이유 |
|---|---|---|
| 패키징 | `uv` + `pyproject.toml` (hatchling) | 이미 설치됨 |
| CLI | `argparse` (표준 라이브러리) | 의존성 최소화. 하위 명령이 10개 남짓 |
| 스키마 | `jsonschema` (Draft 2020-12) | |
| 설정·규칙 | `tomllib`(설정), `PyYAML`(`mark_rules.yaml`) | 지시서가 yaml을 지정 |
| Ghidra | `pyghidra` 3.2.0 (동봉 wheel) | |
| MCP | `mcp` Python SDK (FastMCP, streamable HTTP) | D-07 참조 |
| 테스트 | `pytest`, `pytest-timeout` | |
| 잠금 | `fcntl.flock` | Linux 전용으로 충분 |

외부 네트워크를 쓰는 라이브러리(HTTP 클라이언트 등)는 넣지 않는다(지§2.9). `vh` 코드에 `socket.connect`는 Ghidra 서비스 로컬 소켓과 샌드박스 내부 준비 확인 외에는 없어야 하며, 이를 정적 검사 테스트(`tests/test_no_network.py`: `vh/` 아래 `urllib|requests|httpx|socket.create_connection` 사용처를 허용 목록과 대조)로 고정한다. 실험실이 요청한 패키지를 받는 일은 `vh/` 밖의 별도 프로세스 `infra/lab_fetch.py`가 한다(11.8).

---

## 3. 저장소 레이아웃 (파일 단위)

지§3.3 구조를 따르며, 추가되는 파일만 이유와 함께 적는다.

```
snitch/
├─ AGENTS.md                     # 짧게: 불변 원칙 요약 + Orchestrator 루프 (14.1)
├─ pyproject.toml
├─ coldtrace.toml                   # D-03: 설정 (15장). 기본값은 vh/config.py에 있고 이 파일은 덮어쓰기만
├─ .mcp.json                     # ghidra MCP (HTTP), lab MCP (stdio) 등록
├─ infra/lab_fetch.py            # 실험실이 요청한 패키지를 받는 바깥쪽 프로그램. vh/ 밖 (11.8)
├─ infra/osv_lookup.py           # osv.dev에서 제품의 공개 취약점 조회. vh/ 밖 (13.4)
├─ infra/model_router.py         # D-17: 모델 이름으로 Anthropic/OpenCode 라우팅. vh/ 밖 (10.4)
├─ vh/
│  ├─ __init__.py
│  ├─ cli.py
│  ├─ config.py                  # 설정 로드 + 기본값 (N_CHECK 등)
│  ├─ ids.py                     # 주소·함수 ID·run_id·path_id 형식 (4장)
│  ├─ jsonio.py                  # 결정적 JSON 쓰기(정렬 키, 원자적 쓰기), sha256
│  ├─ graph/
│  │  ├─ edges.py                # 전이 표 (7.2) — 유일한 흐름 정의
│  │  ├─ effects.py              # 전이에 붙는 state 변경 (7.3)
│  │  ├─ runner.py               # next / commit / 코드 노드 자동 실행 / replay
│  │  └─ state.py                # 로드·저장·잠금
│  ├─ schemas/
│  │  ├─ envelope.v1.json
│  │  ├─ state.v1.json
│  │  └─ <node>.v1.json          # 노드별 body 스키마 (6.3)
│  ├─ nodes/
│  │  ├─ classify.py  ingest.py  mark.py  enumerate.py
│  │  ├─ check.py     check_types.py      # 주장 타입 ↔ 검증기 1:1 (9.5)
│  │  ├─ emulate.py   handoff.py  prove.py
│  │  ├─ bundles.py              # LLM 노드 입력(in.json) 조립 (10.2)
│  │  ├─ views.py                # 위험한 호출이 아닌 관점 (9.3.1)
│  │  └─ mark_rules.yaml
│  ├─ ghidra/
│  │  ├─ service.py  ops.py  mcp_server.py  run_script.py
│  │  ├─ rpc.py                  # 코드 노드용 로컬 RPC 클라이언트/프로토콜 (8.3)
│  │  ├─ loop_writes.py          # 반복문이 주소를 옮기며 쓰는 곳 (9.3.1)
│  │  ├─ behaviours.py           # 공개된 취약점과 같은 데이터 흐름의 호출 (9.3.1)
│  │  └─ stubs.py                # emulate용 외부 호출 스텁 (9.6)
│  ├─ sandbox/
│  │  ├─ base.py                 # Runner 인터페이스, Evidence (11.2)
│  │  ├─ elf_user.py             # 1차 러너 (bwrap + native/qemu-user + gdb)
│  │  ├─ driver.py               # 샌드박스 안에서 도는 조정 스크립트 (11.4)
│  │  ├─ marker.py               # nonce, 표식 유도·확인 (11.5)
│  │  ├─ firmware_system.py      # 인터페이스만 (NotImplemented)
│  │  └─ windows_vm.py           # 인터페이스만
│  ├─ lab/                       # reason의 실험실 (11.8): box.py, server.py, attach.py
│  ├─ kb/
│  │  ├─ store.py                # fn_summaries / records / patterns / pending / scripts_log
│  │  └─ select.py               # reason용 관련 기록 선택 (12.3)
│  └─ evalh/                     # vh eval (16.3). 'eval'은 내장 함수와 겹쳐 evalh
├─ .claude/
│  ├─ agents/  summarize.md reason.md dup-checker.md poc-writer.md normal-use.md review.md recorder.md
│  ├─ hooks/   guard.py          # D-15: 훅은 단일 진입점 하나 (13장)
│  └─ settings.json
├─ runs/   kb/   eval/cases/   work/<바이너리명>/   # 대상별 폴더: ghidra/, rootfs/ (D-06, D-18)
├─ work/ghidra/service.{sock,pid,log}           # 서비스 런타임 파일
└─ tests/
   ├─ fixtures/  src/*.c  Makefile  bin/  launch/   # 16.1
   ├─ golden/                    # 전이·순위·check 골든 파일
   └─ test_*.py
```

---

## 4. 공통 규약

### 4.1 식별자

| 대상 | 형식 | 예 |
|---|---|---|
| run_id | `r<UTC yyyymmddHHMMSS>-<sha256 앞 6자>` | `r20261221093000-a1b2c3` |
| path_id | `p<4자리 0패딩>`, enumerate가 순위 순으로 부여 | `p0007` |
| 프로그램 ID | Ghidra 프로젝트 안 프로그램 이름(파일명). 충돌 시 `name@sha8` | `httpd`, `libcgi.so` |
| **함수/주소 ID (D-04)** | `<프로그램 ID>!0x<16진 소문자, 0패딩 없음>` | `httpd!0x4012a0` |
| 호출 지점 | 호출 명령 주소, 같은 형식 | `httpd!0x4013f4` |
| 임포트 심볼 참조 | `<이름>@<호출 지점 ID>` | `recv@httpd!0x4013c0` |

- D-04 근거: 지§6.1은 실행 파일과 공유 라이브러리를 한 프로젝트에 넣고 경계를 넘는 경로를 요구한다. 바이너리마다 주소 공간이 겹치므로 프로그램 한정자가 없으면 경로·주장·요약 키가 모호해진다(이전 프로젝트 ADR 0010과 같은 결론). 지시서 예시의 `"0x..."`는 이 형식으로 읽는다.
- 모든 스키마는 주소 필드에 패턴 `^[A-Za-z0-9._@+-]+!0x[0-9a-f]+$`를 강제한다.

### 4.2 해시
- 파일: `sha256` 16진 소문자.
- `fn_hash` (D-05): `sha256(arch_id + "\0" + 함수 본문 바이트를 주소 순으로 이어 붙인 것)`. 아키텍처를 넣어 다른 ISA의 우연한 일치를 막는다. 재배치 마스킹은 하지 않는다(v1). 펌웨어 버전 간 재사용률이 낮으면 M6 이후 마스킹 버전(`fn_hash_v2`)을 제안한다.

### 4.3 결정적 JSON
- 모든 산출물은 `json.dumps(obj, sort_keys=True, ensure_ascii=False, indent=2)` + 끝 줄바꿈.
- 쓰기는 `같은 디렉토리의 임시 파일 → fsync → os.replace` (원자적).
- 결정성이 필요한 출력(전이, 경로 순위, check 판정)에는 시각·PID·무작위 값을 넣지 않는다. 시각은 `history[].at`처럼 별도 필드에만 두고, 골든 비교에서 제외한다.

### 4.4 시간 상한과 크기 상한
모든 상한은 15장 설정 키로 둔다. 코드에 숫자를 직접 쓰지 않는다.

---

## 5. State

### 5.1 `runs/<run_id>/state.json`

지§5.1의 필드에 아래를 더한다(`+`).

```json
{
  "schema": "snitch/state/v1",
  "run_id": "r20261221093000-a1b2c3",
  "target": { "sha256": "...", "format": "elf", "arch": "x86_64", "endian": "le",
              "vendor": null, "platform": null, "product": null, "version": null,
              "programs": [ { "id": "srv", "path": "...", "sha256": "...", "role": "main" },
                            { "id": "libparse.so", "path": "...", "sha256": "...", "role": "lib" } ],
              "launch": "runs/<run_id>/launch.json" },
  "node": "reason",
  "status": "running",
  "pending": { "kind": "agent", "agent": "reason",
               "in": "runs/<id>/p0006/reason/a1/in.json",
               "out": "runs/<id>/p0006/reason/a1/out.json",
               "commit_tries": 0 },
  "path_queue": [ { "path_id": "p0007", "nodes": ["srv!0x401200","srv!0x4012a0"],
                    "source": "recv@srv!0x401230", "sink": "memcpy@srv!0x4012f0",
                    "score": 0.82 } ],
  "current": { "path_id": "p0006",
               "attempt": { "check": 1, "emu": 0, "prove": 0 },
               "feedback": null,
               "grade_hint": null },
  "results": [ { "path_id": "p0001", "verdict": "no_issue", "record": "kb/records/..." } ],
  "history": [ { "seq": 12, "from": "check", "to": "reason", "edge": "check->reason:mismatch",
                 "reason": "claim c2 mismatch", "at": "2026-12-21T09:31:02Z" } ]
}
```

- `+status`: `running | awaiting_agent | awaiting_gate | ask_user | done | failed`.
- `+pending`: `vh next`가 멈춘 이유. `vh commit`과 훅(13장)이 이 값을 기준으로 판정한다.
- `+history[].edge`: 전이 표의 행 ID(7.2). replay와 커버리지 측정이 문자열이 아닌 행 ID로 한다.
- `+current.grade_hint`: `not_emulatable`일 때 `"lowered"`.
- `node`는 "다음에 실행할 노드"를 뜻한다. END면 `"END"`.

### 5.2 활성 run
- D-06: Ghidra 서비스가 한 번에 한 프로젝트만 연다(잠금 때문). 그래서 동시에 진행하는 run은 하나다. `runs/ACTIVE`(run_id 한 줄)가 활성 run을 가리킨다. `--run`을 생략하면 이 값을 쓴다. 다른 run이 `done/failed`가 아닌데 `vh run`을 하면 거부한다(`--force-switch`로만 전환).

### 5.3 잠금
- `runs/<id>/state.lock`에 `flock(LOCK_EX)`를 잡고 `읽기 → 변경 → 원자적 쓰기`를 한다. 잠금은 `vh` 프로세스 하나의 한 명령 동안만 유지한다.
- 잠금 대기 상한 10초. 넘으면 `{"ok":false,"error":"state_locked"}`.
- state를 쓰는 함수는 `state.py`의 `transaction(run_id)` 컨텍스트 매니저 하나뿐이다(테스트로 다른 쓰기 경로가 없음을 grep 고정).

---

## 6. 봉투와 스키마

### 6.1 봉투
지§5.2 그대로. 추가 규칙:
- `schema`는 `snitch/<node>/v1`. 노드 이름은 `snake_case`(에이전트 파일명은 `kebab-case`, 대응표는 `bundles.py`에 하나).
- LLM은 `body`와 `note`만 쓴다. 나머지 봉투는 commit이 `in.json`에서 채운다(2026-12-24: 베껴 쓰게 했더니 형식 오류의 가장 큰 원인이었고 경로를 통째로 버리게 했다). commit은 `inputs` 각 파일의 현재 sha256이 그대로인지 확인한다.
- 자유 칸의 글자 수 상한은 폭주만 막는 값(20,000자)이다. 300자 같은 좁은 상한은 내용이 맞는 출력을 거절하게 해서 없앴다(2026-12-24).

### 6.2 코드 노드 산출물
코드 노드도 같은 봉투를 쓴다(`note.reasoning`은 비워 둔다). 그래서 replay·eval·recorder가 노드 종류와 무관하게 같은 방식으로 읽는다.

### 6.3 노드별 body 스키마 (요지)
전체 JSON Schema는 `vh/schemas/`에 둔다. 여기서는 지시서와 다른 점, 지시서가 비워 둔 점만 적는다.

| 노드 | 지시서 대비 결정 |
|---|---|
| summarize | 지§7.2 그대로. `addr`는 D-04 형식, `fn_hash`는 in.json에서 받은 값만 허용(commit이 대조) |
| reason | **D-08**: `hypothesis.input_format`을 문자열이 아니라 구조체로 정의(아래). 주장 `type`은 `check_types.py`에 등록된 이름의 `enum` (스키마를 코드에서 생성) |
| check | `{claims:[{id, type, result: verified|mismatch|unverifiable, actual, evidence_ops:[...]}], all_verified}` |
| emulate | `{result: local_trigger|no_trigger|not_emulatable, observed:[...], stop:{pc, reason, steps}, stubs_hit:[...]}` |
| dup_checker | 지§7.5 + 조건부 스키마(`if/then`)로 개수 규칙 강제 + 13.6의 검색 실행 대조 |
| poc_writer | 지§7.6 + `launch`(11.7) + `marker: {addr}`(`mem_write`일 때 필수, 그 외 금지). `addr`는 handoff의 가설·검증된 주장에 나온 주소 중 하나여야 한다(commit이 대조) — Q-07 |
| prove | `{verdict, conditions:{c1..c4: bool}, runs:[...], nonce_ids:[...], evidence_dir}` |
| normal_use | `{code, tried:[{feature, result}]}` — `code`는 Python 문법 검사만 한다(11.12) |
| recorder | `{record:{environment, cause, repro_steps}, kb_proposal:{vendor, platform, cwe, sink, outcome, why}}` — `verdict` 필드 없음(vh가 복사) |

**D-08 `input_format` 구조**:
```json
{ "channel": "tcp|file|argv|env|stdin",
  "entry": "srv!0x401200",
  "fields": [ { "name": "len",  "offset": 0, "size": 2, "endian": "be", "role": "length", "value": "0x0400" },
              { "name": "body", "offset": 2, "size": 1024, "role": "payload", "fill": "A" } ],
  "emu_args": [ { "param": "param_1", "points_to": "body" }, { "param": "param_2", "value": "0x400" } ],
  "emu_globals": [ { "addr": "srv!0x61c0f8", "text": "/srv/www" } ] }
```
`emu_globals`(선택)는 에뮬레이션에서 비어 있는 전역 변수의 값이다(`text`의 포인터, 필드 포인터, 또는 `value`+`size`). LLM의 가정이므로 트리거가 나와도 등급은 `lowered`이고 handoff에 `assumed_globals`로 보인다. 필드의 `value`는 16진수나 평범한 글자, `fill`은 여러 글자도 된다.
emulate(9.6)는 이 구조로만 초기 상태를 만든다. 자유 텍스트를 vh가 해석하는 일은 없다(지§2.3). 사람이 읽을 설명은 `hypothesis.summary`에 둔다.

### 6.4 commit 절차 (`vh commit <node>`)
1. `pending.kind == agent`이고 `pending.agent == <node>`인지 확인. 아니면 거부.
2. `pending.out` 읽기 → 봉투 스키마 → body 스키마 → 의미 검증(아래) 순서.
3. 실패: `pending.commit_tries += 1`, 오류 목록을 `in.json`의 `retry_errors`에 적고 같은 지시를 다시 낸다(앞선 시도의 오류도 남긴다. M6 f2 실행에서 두 오류가 번갈아 재발했다). 거절된 출력의 경로는 `rejected_out`에 적는다: 새로 불린 에이전트가 처음부터 다시 만들지 않고 그 파일을 고치게 한다(uftpd 2.17 run에서 한 줄짜리 거절 3번에 148분 중 57분을 썼다). 3번째 실패(재호출 2회 후, 지§4.3)면 노드 결과를 `{commit_failed: true}`로 두고 전이 표를 평가한다 → E33(경로를 `error`로 기록하고 다음 경로로).
4. 성공: body를 state/kb에 반영(노드별 효과), 전이 표 평가, `history` 추가, 다음 코드 노드 자동 실행은 하지 않는다(그건 `vh next`의 몫).

의미 검증 예: summarize의 `fn_hash` 대조, reason 주장의 주소가 프로젝트에 실제 존재하는 프로그램 ID인지, poc_writer 코드가 허용된 채널 규약(11.3)만 쓰는지(문법, 채널, 표식 변수. IP 주소 금지는 없앴다: 샌드박스에 네트워크가 없고, 주소가 입력의 일부일 수 있다).

### 6.5 자유 메모 전달 (D-20, 사용자 제안 2026-12-23)
봉투의 `note`(`reasoning`, `rejected`, `open_questions`)를 뒤 LLM 노드에 `in.json`의 `prior_notes`로 전달한다. 어떤 메모를 누구에게 줄지는 코드(`bundles.prior_notes`)가 정한다.

| 받는 노드 | 받는 메모 |
|---|---|
| reason | 경로 함수들의 summarize 메모(요약과 함께 `kb/fn_summaries/`에 저장해 재사용 때도 전달), 같은 경로의 이전 reason 시도 |
| poc_writer | 같은 경로의 마지막 reason 시도(기각된 가설의 메모는 보내지 않는다), 이전 poc_writer 시도 |
| dup_checker | **없음** — 외부 검색을 하므로 추론 내용이 검색어로 새는 것을 막는다 |
| recorder | 없음(모든 봉투를 입력으로 받으므로 원본에서 본다) |

- 항목 형식: `{from, attempt, verified: false, note}`. 빈 메모는 보내지 않는다. handoff의 `claims_verified`와 섞지 않는다.
- 메모는 힌트다. 엣지·검증기·판정은 메모를 읽지 않는다(state에도 들어가지 않음, `test_m5_notes.py`가 메모 유무로 전이 이력과 결과가 같음을 고정). 메모의 내용을 사실로 쓰려면 주장(claim)으로 올려 check를 통과해야 한다.
- 재시도 입력: reason과 poc_writer는 자기 이전 out도 `inputs`로 받는다. prove 증거는 요약본만 `feedback`으로 준다(지§7.7).

---

## 7. 그래프 엔진

### 7.1 데이터 구조

```python
@dataclass(frozen=True)
class Edge:
    id: str              # "check->reason:mismatch"
    src: str             # 노드 이름 또는 "START"
    dst: str             # 노드 이름 또는 "END"
    guard: Callable[[State, Body | None, Config], bool]   # 순수 함수
    effect: str | None   # effects.py의 함수 이름
    reason: Callable[[State, Body | None], str]           # history용 한 줄
```

- `EDGES: tuple[Edge, ...]`가 `edges.py`의 유일한 공개 값이다.
- 평가: 현재 노드의 출발 엣지 중 guard가 참인 것이 **정확히 하나**여야 한다. 0개 또는 2개 이상이면 `GraphError`(버그). 순서 의존 평가를 쓰지 않으므로 표의 행 순서가 결과를 바꾸지 않는다.
- guard는 state와 방금 끝난 노드의 body만 본다. 파일 시스템, 시각, 외부 상태를 보지 않는다.
- 횟수 비교는 지시서의 `== N`을 `>= N`으로 구현한다(같은 의미, 설정값을 run 중에 줄여도 멈추지 않게).

### 7.2 전이 표 (행 ID 포함)

| ID | from → to | guard (state 값) | effect |
|---|---|---|---|
| E01 | START → classify | 항상 | — |
| E02 | classify → END | `body.format ∉ {elf,pe}` | `finish(unsupported)` |
| E03 | classify → ingest | 지원 형식 **AND** `body.ambiguous == false` | `set_target` |
| E04 | ingest → mark | 항상 | — |
| E05 | mark → enumerate | 항상 | — |
| E06 | enumerate → summarize | 큐 비지 않음 AND 꺼낸 경로에 요약 없는 함수 있음 | `pop_path` |
| E07 | enumerate → reason | 큐 비지 않음 AND 꺼낸 경로의 요약 모두 있음 | `pop_path` |
| E08 | enumerate → END | 큐 빔 AND run 설정에 `graph.coverage`가 없음(coverage 도입 전 run의 replay용) | `finish(done)` |
| E09 | summarize → reason | 현재 경로 요약 모두 존재 | — |
| E10 | reason → enumerate | `verdict == no_issue` | `record_result(no_issue)` |
| E11 | reason → check | `verdict == hypothesis` | — |
| E12 | check → emulate | 틀린 주장 없음 AND verified가 하나 이상 | `note_check` |
| E36 | check → handoff | 틀린 주장이 있거나 verified가 없음 AND 재현됨(11.8) | `note_check`, `grade_hint(lowered)` |
| E13 | check → reason | E36의 앞 조건 AND 재현 안 됨 AND `attempt.check < N_CHECK` | `feedback(check)` |
| E14 | check → enumerate | E36의 앞 조건 AND 재현 안 됨 AND `attempt.check >= N_CHECK` | `record_result(rejected)` |
| E15 | emulate → handoff | `result ∈ {local_trigger, not_emulatable}` | `grade_hint` |
| E37 | emulate → handoff | `no_trigger` AND 재현됨 | `grade_hint(lowered)` |
| E16 | emulate → reason | `no_trigger` AND 재현 안 됨 AND `attempt.emu < N_EMU` | `feedback(emulate)` |
| E17 | emulate → enumerate | `no_trigger` AND 재현 안 됨 AND `attempt.emu >= N_EMU` | `record_result(rejected)` |
| E18 | handoff → dup_checker | 항상 | — |
| E19 | dup_checker → gate1 | `status ∈ {not_found, distinct, unverifiable}` | — |
| E20 | dup_checker → recorder | `status == duplicate` | — |
| E21 | gate1 → poc_writer | 사람 승인 | — |
| E22 | gate1 → recorder | 사람 거절 | — |
| E23 | poc_writer → prove | 비교할 것이 없음 | — |
| E90 | poc_writer → normal_use | 표식이 `goal`, `mem_read`, `rights`, `change`이고 이 환경에서 비교한 적이 없음(11.12) | — |
| E91 | normal_use → prove | 항상 | — |
| E33z | normal_use → prove | `commit_failed == true`. 비교가 없으므로 `confirmed`가 될 수 없다 | — |
| E92 | prove → review | `verdict == confirmed` AND `graph.stages` AND `graph.review` AND `other_defect` 없음 AND 얻는 것이 `stop`/`none`이 아님 (이때 E54는 거짓) (11.14) | `stage(proof)` |
| E93 | review → steer | 항상 | 검토를 현재 증명에 붙임 |
| E94 | prove → review | E92와 같은 조건이되 `graph.stages`가 아님 (이때 E24는 거짓) | `set_grade_from_body` |
| E95 | review → recorder | `graph.stages`가 아님 | 검토를 현재 증명에 붙임 |
| E33x | review → recorder | `commit_failed == true` AND `graph.stages` 아님 | — |
| E33y | review → steer | `commit_failed == true`. 검토 없이 진행하고 관문 2에 그렇게 표시 | — |
| E24 | prove → recorder | `verdict ∈ {confirmed, danger_possible}` | — |
| E25 | prove → poc_writer | `verdict ∈ {failed, crash_only, launch_error}` AND `effect_shown` 아님 AND `attempt.prove < N_PROVE` | `feedback(prove)` |
| E26 | prove → recorder | `verdict ∈ {failed, crash_only, launch_error}` AND (`effect_shown` OR `attempt.prove >= N_PROVE`) | — |
| E27 | recorder → gate2 | 항상 | — |
| E28 | gate2 → enumerate | 사람 승인 | `apply_kb_pending`, `record_result(<최종 등급>)` |
| E29 | classify → END | 지원 형식 AND `body.ambiguous == true` | `finish(ask_user)` — Q-05 |
| E30 | summarize → summarize | 현재 경로에 요약 없는 함수가 아직 있음 | (없음) — Q-03 |
| E31 | prove → recorder | `verdict == not_runnable` | (없음) — Q-01 |
| E32 | gate2 → enumerate | 사람 거절 | `discard_kb_pending`, `record_result(<최종 등급>)` — Q-02 |
| E33 | {summarize, reason, dup_checker, poc_writer, recorder} → enumerate | `commit_failed == true` | `record_result(error)` — Q-04 (노드마다 한 행: E33a~E33e) |
| E34 | enumerate → coverage | 큐 빔 AND `graph.coverage` | — |
| E35 | coverage → END | E70, E84가 아님 | `set_coverage`, `finish(done)` |
| E38 | prove → dup_checker | `verdict ∈ {confirmed, danger_possible}` AND `other_defect` 있음 (이때 E24는 거짓) | `set_grade_from_body`, `note_other` |
| E39 | dup_checker → recorder | 현재 경로가 다른 버그로 증명됨 (이때 E19, E20은 거짓). 등급은 그대로 둔다 | — |
| E40 | reason → enumerate | 이 run의 앞선 경로가 이미 다룬 버그(`defect_site`와 `cwe`가 같음; 이때 E11은 거짓) | `record_result(same_defect)` |
| E41 | reason → steer | `verdict == no_issue` AND `graph.steer` (이때 E10은 거짓) | `stage` |
| E42 | reason → handoff | E40의 조건 AND 다시 묻기 전 가설이 있음(`kept`; 이때 E40은 거짓) | `restore` |
| E43 | check → steer | E36의 조건 AND `graph.steer` (이때 E36은 거짓) | `note_check`, `grade_hint`, `stage` |
| E44 | check → handoff | E14의 조건 AND `kept` 있음 (이때 E14는 거짓) | `restore` |
| E45 | emulate → steer | E15 또는 E37의 조건 AND `graph.steer` (이때 둘 다 거짓) | `grade_hint`, `stage` |
| E46 | emulate → handoff | E17의 조건 AND `kept` 있음 (이때 E17은 거짓) | `restore` |
| E47 | steer → reason | `choice == ask` | `follow_up`, `ask` |
| E48 | steer → handoff | 다시 묻지 않음 AND 가설 | `follow_up`, `choose` |
| E49 | steer → enumerate | 다시 묻지 않음 AND `no_issue` AND `kept` 없음 | `follow_up`, `record_result(no_issue)` |
| E50 | steer → handoff | 다시 묻지 않음 AND `no_issue` AND `kept`가 재현됨 | `follow_up`, `restore` |
| E51 | steer → enumerate | 다시 묻지 않음 AND `no_issue` AND `kept`가 재현 안 됨 | `follow_up`, `record_result(withdrawn)` |
| E33f | reason → handoff | `commit_failed == true` AND `kept` 있음 (이때 E33b는 거짓) | `restore` |

`graph.stages`가 켜지면(7.6) 아래 행이 더해지고, 횟수로 정하던 E13, E14, E16, E17, E24, E25, E26, E27, E31, E44, E46은 거짓이 된다. `증명 있음`은 `current.proof`가 있다는 뜻이다(증명을 판단한 뒤 되돌린 경로).

| ID | from → to | guard | effect |
|---|---|---|---|
| E52 | check → steer | E36의 앞 조건 AND 재현 안 됨 | `note_check`, `refuted(check)`, `stage` |
| E53 | emulate → steer | `no_trigger` AND 재현 안 됨 | `refuted(emulate)`, `stage` |
| E54 | prove → steer | `other_defect`로 증명된 것이 아님 | `stage(proof)` |
| E55 | recorder → steer | 항상 | `stage(notes)` |
| E57 | reason → recorder | E40의 조건 AND `kept` 없음 AND 증명 있음 (이때 E40은 거짓) | `restore_proof` |
| E47 | steer → reason | `choice ∈ {ask, fix_repro}`, 또는 `deeper` AND 가설 단계 | `follow_up`, `ask` |
| E60 | steer → handoff | `go_on` AND 탈락한 가설 AND `kept` 있음 | `follow_up`, `restore` |
| E61 | steer → enumerate | `go_on` AND 탈락한 가설 AND `kept`도 증명도 없음 | `follow_up`, `record_result(rejected)` |
| E62 | steer → recorder | `go_on` AND 증명 있음 AND 새 가설이 탈락했거나 거둬들여짐 | `follow_up`, `restore_proof` |
| E63 | steer → summarize | `choice == summary` | `follow_up`, `ask` |
| E64 | steer → recorder | `go_on` AND 증명 단계 | `follow_up`, `settle` |
| E65 | steer → poc_writer | `choice ∈ {redo, deeper}` AND 증명 단계 | `follow_up`, `redo` |
| E66 | steer → gate2 | `go_on` AND 기록 단계 | `noted` |
| E67 | steer → recorder | `redo` AND 기록 단계 | `redo` |
| E70 | coverage → survey | 보지 못한 위험 호출이나 한도 때문에 열지 못한 곳이 있음 AND 처음 AND `only_sink` 없음 (이때 E35는 거짓) | `set_coverage` |
| E71, E72 | survey → enumerate, END | 추가한 경로가 있음, 없음(기다리는 후보도 없음) | `survey` (`finish(done)`) |
| E80, E81 | gate1, gate2 → enumerate | 아직 답이 없음(`wait`, runner만 쓴다) | `set_aside` |
| E82, E83 | enumerate → gate1, gate2 | 기다리던 후보에 사람이 답함 | `take_up` |
| E84, E85 | coverage, survey → enumerate | 끝낼 수 있지만 답을 기다리는 후보가 있음 (이때 E35, E72는 거짓) | `set_coverage`, `survey` |
| E86 | enumerate → order | 큐를 방금 만들었고 경로가 둘 이상 AND `N_FIRST > 0` AND `only_sink` 없음 (이때 E06, E07은 거짓) | `take_queue` |
| E87 | order → enumerate | 항상 | `order` |
| E33g~j | reason·poc_writer → recorder, summarize → reason, recorder → gate2 | `commit_failed == true` AND 되돌리기 전 결과가 있음 | 그 결과가 남는다 |

**버그와 판정을 맞추기 (2026-12-24, 사용자 승인)**: uftpd에서 PORT 넘침 가설의 PoC가 경로 탈출로 실행을 통제했는데 PORT 넘침이 `confirmed`로 기록됐다.
- poc_writer는 `proves`(`hypothesis` | `other`)를 반드시 적고, `other`면 `other_defect {cwe, defect_site, summary, explanation}`를 적는다. LLM의 신고이므로 거짓이거나 빠뜨리면 코드가 알 수 없다. 관문 2가 PoC 설명을 보여 준다.
- **변경 (2026-12-26, 사용자 요청)**: poc_writer는 handoff의 결함만 트리거한다. `proves`는 `hypothesis`만 받고 `other_defect`가 있으면 commit이 거부한다. 다른 결함을 보게 되면 `note.open_questions`에만 적는다. 스키마의 `other`와 E38·E39는 이전 run을 읽기 위해 남긴다.
- 기록은 둘이다. `<run>-<path>.json`은 증명한 버그, `<run>-<path>-hypothesis.json`은 원래 가설(실험실에서 재현됐으면 `crash_only`, 아니면 `failed`).
- reason은 `task.found_in_this_run`으로 이 run에서 이미 다룬 버그를 받는다. 주소가 다르게 적힌 같은 버그는 코드가 못 걸러낸다.
- reason이 `product {name, version}`을 적으면 코드가 프로그램 파일에 그 글자가 있는지 보고, 있을 때만 dup_checker의 검색어로 허용한다. 사용자가 준 제품 이름이 우선이다.

지시서 대비 바뀐 점과 빠진 행:
- **E12~E14, E36, E37 (사용자 승인 2026-12-24)**: 코드가 판단하지 못한 주장(`unverifiable`)은 더 이상 기각 사유가 아니고 등급만 낮춘다. vh가 직접 재현한 결함은 주장이나 에뮬레이션이 모자라도 관문 1까지 간다. 이전 run은 설정에 `graph.open_claims`가 없어 예전 기준으로 replay된다.
- **E34/E35 (지시서에 없던 노드, 사용자 승인 2026-12-23)**: "함수를 훑어봤나, 위험함수를 찾아봤나"에 코드가 숫자로 답한다(9.8).
- **E03/E29**: 지§7.1 "어떤 실행 파일을 대상으로 할지 모호하면 멈추고 묻는다"를 state 값(`ambiguous`)으로 표현했다. 모호하면 run은 `ask_user`로 끝나고 `vh next`가 후보 목록을 보여 준다. 사람이 `vh run <path> --target <내부경로>`로 새 run을 만든다.
- **E26**: 지시서의 "`attempt == N_PROVE` → recorder"에 `verdict ∈ {failed, crash_only}`를 붙였다. 붙이지 않으면 마지막 시도에서 `confirmed`일 때 E24와 동시에 참이 되어 "정확히 하나" 규칙이 깨진다.
- **E29~E33 (지시서에 없던 행, 사용자 승인 2026-12-21)**: 지시서 전이 표에 행선지가 없던 다섯 상황을 메운다.
- **E30의 종료 보장**: summarize의 in.json은 남은 미요약 함수 중 경로 순서로 앞의 8개를 담는다. commit은 **요청한 함수가 모두 body에 있어야** 통과한다(의미 검증). 따라서 성공한 summarize마다 미요약 수가 엄격히 줄고, 실패가 반복되면 E33으로 빠진다. 무한 반복은 없다.
- **E31**: PE 대상(러너 없음), qemu/gdb 고장처럼 재시도로 바뀌지 않는 경우다. LLM이 인자·포트를 잘못 짚은 경우는 `launch_error`로 분리해 E25/E26로 간다(11.7).
- **E32**: recorder 반영안을 `kb/pending/rejected/`로 옮기고 `patterns/`에는 넣지 않는다. records는 이미 남아 있다(D-09).
- **E33과 배타성**: LLM 노드(summarize, reason, dup_checker, poc_writer, recorder)에서 나가는 **E33 외의 모든 행**은 guard에 `commit_failed == false`가 암묵적으로 붙는다(`edges.py`에서 LLM 노드 출발 행을 만들 때 자동으로 AND). 그러지 않으면 E23·E27("항상")과 E09/E30이 E33과 동시에 참이 된다. 상호 배타 테스트(16.2)가 이 조합을 포함한다.
- **E33**: 경로 하나의 실패로 run 전체를 멈추지 않는다. records에 `verdict: error, stage: <노드>`와 마지막 검증 오류를 남긴다.
- nonce: 엣지 효과로 만들지 않는다. D-13에 따라 prove가 **실행마다** 새로 만든다(11.5).
- 카운터: `attempt.*`는 해당 노드가 **실행될 때** 1 늘린다(check 실행 = `check += 1`). 경로를 꺼낼 때(`pop_path`) 0으로 되돌린다. emulate 피드백으로 reason→check를 다시 돌아도 `check` 카운터는 이어진다(경로당 check 총 횟수 상한).

### 7.3 effects (`effects.py`)
state만 바꾸는 순수 함수(`State -> State`). kb 쓰기가 필요한 효과(`record_result`, `apply_kb_pending`)는 "kb 쓰기 작업"을 반환값으로 내보내고 runner가 state 저장 **후** 실행한다. 실패하면 다음 `vh next`가 재시도한다(멱등 키: `run_id/path_id/effect`).

`record_result`는 `kb/records/...`를 vh가 직접 쓴다. **D-09**: no_issue·rejected 기록은 사실(코드 판정) 기록이므로 gate2를 거치지 않는다. gate2가 막는 것은 `patterns/` 반영(recorder 반영안)뿐이다(지§7.8, 지§8).

### 7.4 `vh next` 알고리즘
```
lock state
loop:
  n = state.node
  if n == END: print end summary; break
  if n is code node: out = run_node(n); write envelope; apply transition; continue
  if n is LLM node:
     if pending missing: build in.json (bundles.py); set pending; status=awaiting_agent
     print agent instruction; break
  if n is gate:
     if gate decision file exists and valid (13.3): apply transition; continue
     set status=awaiting_gate; print gate instruction; break
```
- 코드 노드 실행 중 잠금을 계속 잡는다(prove는 수 분 걸릴 수 있으므로 잠금 상한은 "다른 명령의 대기"에만 적용).
- 코드 노드 예외는 잡아서 봉투 `body.error`로 남기고 `status=failed`로 멈춘다. 조용히 다음 엣지로 가지 않는다.

출력(한 줄 JSON, stdout):
```json
{"run":"r...","action":"call_agent","agent":"reason","in":"runs/.../in.json","out":"runs/.../out.json","then":"vh commit reason"}
{"run":"r...","action":"await_gate","gate":"gate1","review":"runs/.../p0006/gate1/review.md","answer":"type `accept` or `reject` ...","human_cmd":"cd <저장소> && .venv/bin/vh gate approve gate1 --run r... --path p0006", "waiting":[...]}
{"run":"r...","action":"ask_user","question":"...","options":[...]}
{"run":"r...","action":"end","summary":{"paths":42,"no_issue":30,"rejected":9,"confirmed":1,"crash_only":1,"duplicate":1}}
{"run":"r...","action":"error","node":"prove","error":"..."}
```

### 7.5 replay (`vh replay --run ID`)
- 각 노드의 저장된 봉투(`runs/<id>/<path_id>/<node>/a<k>/out.json`)를 history 순서대로 다시 먹이며 **전이 표만** 다시 평가한다. 노드를 재실행하지 않는다.
- 재생한 `(from, to, edge)` 수열이 저장된 history와 같으면 `ok`, 다르면 첫 불일치 지점을 출력한다. 시각 필드는 비교에서 뺀다.

### 7.6 Orchestrator의 판단 (`steer`, `survey`, 사용자 요청 2026-12-27)
사용자: "가설이 불분명하다 같은 판단을 오케스트레이터가 해주어야 존재의의가 생긴다", "코드 규칙에 맞추는 것보단 Orchestrator가 각 단계별 목적에 맞는 결과 값을 받았는지 못받았는지에 따라 단계를 이전시키는 방안은 어때", "각 단계가 실패하지 않았는지 실패한 이유가 무엇인지 파악하는걸 오케스트레이터가 해주는 방식".

전에는 코드가 실패 여부만 보고 정해진 횟수만큼 같은 단계를 되풀이했다. 원인이 그 단계 밖에 있으면 되풀이해도 같은 실패가 나온다(pppd는 설정 파일이 없어 시작하지 못하는 PoC에 38분을 썼다). 그래서 코드는 **무슨 일이 있었는지**를 정하고, Orchestrator는 **왜 그랬는지와 어디로 돌아갈지**를 정한다.

- **언제**: 가설(통과, 탈락, `no_issue`), 증명, 기록이 나올 때마다. 요약은 따로 판단하지 않는다. 요약의 부족함은 가설에 써 봐야 드러나므로 가설과 함께 본다. 코드 분석은 같은 입력에 같은 결과를 내므로 다시 하지 않고, 실행이 끝날 때 한 번(`survey`) 보지 못한 위험 호출 가운데 볼 곳을 추가한다.
- **판단의 내용**: `finding`(`fulfilled` 목적을 이룸 | `wrong` 결과가 틀림 | `incomplete` 모자람 | `not_tested` 시험이 성립하지 않음), `cause`, 근거 ID. `not_tested`를 따로 둔 이유: 대상이 시작되지 않은 시험은 결함이 있다는 증거도 없다는 증거도 아니다. 원인은 `results[].cause`와 `kb/records`에 근거 글과 함께 남고, 관문, 보고서, recorder가 본다. 코드가 탈락시킨 가설과 실패한 증명에는 `fulfilled`를 쓸 수 없다.
- **보는 것** (`vh/nodes/steer.py`): 기록뿐이다. 주장별 대조와 실제 값, 재현 스크립트와 **각 실행이 출력한 글**, 에뮬레이션이 멈춘 곳, 증명의 실행별 사실, 메모의 의문에 ID를 붙여 `evidence`로 준다. 출력까지 주는 이유: 2026-12-27 재시험에서 코드는 "대상이 시작되지 않았다"고 했지만 출력에는 대상이 죽은 기록이 있었고, 판단하는 쪽은 그 출력을 받지 못해 원인을 짚을 수 없었다. `ghidra_log.jsonl`이 있으면 reason이 열지 않은 함수를 `not_opened`로 준다.
- **고를 수 있는 것**: 그때 가능한 이동만 `task.moves`에 결과와 함께 적어 준다.

| 단계 | `go_on` | 되돌리기 |
|---|---|---|
| 가설 | 통과했으면 관문 1 쪽으로, 탈락했으면 `rejected` | `fix_repro` 재현 스크립트만, `ask` 가설부터, `summary` 지목한 함수의 요약부터 |
| `no_issue` | 확정 | `ask`, `summary` |
| 증명 | 가장 많은 것을 보인 증명으로 확정 | `redo` PoC만, `ask` 가설부터(대조, 관문 1을 다시 지난다) |
| 기록 | 관문 2 | `redo` 기록만 |

- **코드에 남는 것**: 형식, 바이너리 대조, 재현과 증명의 판정, 두 관문, 도구 접근, 한도. 탈락했고 재현되지 않은 가설을 증명으로 보내는 전이, 통과한 가설을 버리는 전이, 판정을 바꾸는 전이는 없다. 답이 끝내 형식에 맞지 않으면 `go_on`으로 본다.
- **`fix_repro`**: reason이 `{"repro": ...}`만 내면 코드가 앞 결과의 가설과 주장을 그대로 붙인다. 대조와 에뮬레이션은 다시 돈다.
- **한도**: 되돌리기는 경로마다 모두 합쳐 `N_RETURN`번, 그 안에서 `N_ASK`(가설과 요약), `N_FIX`, `N_PROVE`(가설 하나의 PoC 시도), `N_NOTE`. 추가 경로는 경로마다 `N_FOLLOW_UP`개, run 전체에서 순위 큐의 `EXTRA_SHARE`까지, `survey`에서 `N_SURVEY`개이고, 추가된 경로는 다시 경로를 추가하지 못하며 `survey`는 run마다 한 번이다. 그래서 run은 반드시 끝난다.
- **잃지 않기**: 다시 묻기 전 가설은 `kept`에, 판단한 증명은 `proof`에 둔다. 새 결과가 탈락, 형식 오류, 철회, 중복, 관문 거절로 끝나거나 덜 보여 주면 이전 것이 남는다. 어느 출력이 결과의 근거인지는 `current.basis`와 `results[].basis`가 가리키고, handoff, 관문, 기록, 보고서, `vh eval`은 마지막 출력이 아니라 그것을 쓴다. 증명이 없고 재현도 안 된 가설을 reason이 거둬들이면 `withdrawn`으로 끝나 보고서의 "확인할 경로"에 남는다.
- **추가된 경로**: `path.focus {from_path, site, what}`가 붙는다. 그 호출로 끝나는 경로가 큐에 있으면 앞으로 옮기고 한도에 넣지 않는다(어차피 볼 경로다).
- **추가 경로와 순위 큐**: 추가 경로를 모두 앞에 놓으면 후보 30개가 120개로 늘 수 있고 순위 큐가 밀린다. 그래서 둘이 한 개씩 번갈아 나온다. run 전체의 추가 경로는 순위 큐의 `EXTRA_SHARE`(4분의 1, 최소 `N_FOLLOW_UP`개)까지다. 25%는 측정값이 아니라 비용을 묶는 값이다. 넘친 곳은 state의 `unopened`에 남아 `survey`에서 Orchestrator가 다시 보고 고르며, 그래도 남은 것은 보고서에 적힌다.
- **`survey`의 경로**: `survey`가 지목한 곳은 한도 없이 경로를 다시 찾고, 없으면 그 함수만 `source: unknown`으로 넣는다. 원인이 다른 결함이 같은 호출에서 터질 수 있으므로, 추가된 경로는 자기를 부른 경로와 위치와 종류가 같아도 `same_defect`로 끝내지 않는다.
- **모델**: 창 전체를 Opus 5.6으로 띄운다. 판단만 따로 떼면 판단하는 쪽이 메인이 아니라 또 하나의 서브에이전트가 된다. 판단이 틀려도 앞선 결과가 남으므로 위험은 비용이다.
- **이전 run**: 설정에 `graph.stages`나 `graph.steer`가 없으면 그때의 규칙으로 이어지고 replay된다.
- **확인한 것과 못 한 것**: 전이와 기록은 모델 답을 손으로 쓴 시험으로 확인했다(`tests/test_steer.py`). 실제 모델은 이전 판(가설 판단만)으로 한 번 돌았다. 단계별 판단의 품질은 아직 실제 모델로 확인하지 못했다.

---

### 7.7 답을 기다리는 후보 (`defer_gates`, 사용자 요청 2026-12-27)
전에는 관문 하나가 run 전체를 멈췄다. 후보마다 두 번 멈추므로 사람이 자리를 비우면 남은 후보가 분석되지 않는다. 관문은 그 후보에 대한 결정이지 다른 후보에 대한 것이 아니므로, 답이 없는 후보만 옆에 두고 다음 경로를 분석한다.

- **옆에 두기**: 관문에 도착하면 `review.md`를 쓰고, 답이 없으면 `current`와 관문 정보를 state의 `waiting`으로 옮긴다. `vh next`의 `notice`가 이것을 한 번 알린다.
- **답하기**: 언제든 된다. `accept p0003`, `reject p0004 이유`, `accept p0003 p0005`, 또는 한 줄에 하나씩. 후보가 하나뿐이면 경로 없이 `accept`만 써도 된다. 여럿인데 경로가 없거나 하나라도 틀리면 아무것도 기록하지 않는다. 터미널에서는 `vh gate ... --path`.
- **이어 가기**: 보던 경로가 끝나면 새 경로보다 먼저 답받은 후보를 잇는다. 관문 2가 관문 1보다 먼저다(곧 끝난다). 경로 중간에 끼어들지 않는 이유: 상태의 `current`는 하나이고, 하던 단계를 버리게 된다.
- **멈추기와 끝내기**: 큐가 비면 coverage와 `survey`까지 마친 뒤 `await_gate`로 멈추고 후보를 모두 보여 준다. 설명은 후보마다 한 번만 전문으로 나오고, 새 창에서는 다시 나온다. `waiting`이 비지 않으면 END로 가는 전이가 없다. 상태는 파일에 있으므로 창을 닫아도 이어진다.
- **건너뛰지 않기**: `wait`는 승인도 거절도 아니며, 관문을 지나는 전이(E21, E22, E28, E32)는 여전히 사람의 `decision.json`이 있어야 한다. 답은 보여 준 review의 sha256에 묶인다. 다르면 답을 버리고 review를 다시 써서 다시 묻는다.
- **중복**: 기다리는 후보의 결함도 `found_in_this_run`에 들어가므로 다른 경로가 다시 내지 않는다.
- **이전 run**: 설정에 `graph.defer_gates`가 없으면 관문마다 멈춘다.

### 7.8 가장 위협적인 것부터 (`attacker`, `deeper`, `order`, 사용자 요청 2026-12-27)
사용자: "가장 크리티컬한 취약점을 빠르게 찾아서 제보하는 것이 보다 가치있지 않을까? 다른 가설들은 후순위로 미뤄도 되잖아", "결국 공격자가 얻어낼 수 있는 결과까지를 보일 수 있어야 PoC로써 의미가 있지", "한도를 두고 볼 것이 아니라, 그냥 위험해 보인다 - 뭘 할 수 있지? - 여기까지 문제가 되네? 이 루트가 맞다고 생각해".

전에는 대기 목록이 도착한 순서였고 보고서는 판정 순서였다. 판정은 무엇이 재현됐는지를 말할 뿐 공격자가 무엇을 얻는지는 말하지 않는다. 그래서 크래시가 나지 않는 결함(권한, 링크, 유출)은 결과가 커도 아래로 내려갔다.

- **`attacker`**: Orchestrator는 가설과 증명을 판단할 때마다 공격자가 얻는 결과(`gains`, `what`), 조건(`needs`, `conditions`), 근거의 확실함(`firm`), 실제로 본 것(`reached`), 더 가지 못하는 이유(`stop`)를 적는다. 한 번 붙이고 끝나는 이름표가 아니라 단계마다 새로 쓴다. 가설과 증명의 판(`kept`, `proof`)과 함께 움직이고 `results[].attacker`에 남는다.
- **순서** (`vh/graph/gain.py`): `gains`(`code` > `rights` > `change` > `read` > `unclear` > `stop` > `none`), 다음 `needs`, 다음 `firm`. 재현 여부는 결과와 조건이 같은 후보 사이에서만 순서를 가른다. 아직 적히지 않은 후보는 `unclear`로 보아 중단뿐인 결함보다 위에 둔다. 대기 목록, 관문 설명, 답받은 후보를 잇는 순서(관문 2 먼저는 그대로), 보고서가 이 순서를 쓴다. 보고서에서는 반대 증거가 있는 결과(증명 실패, 탈락, 철회, 거절, 중복)가 그 뒤에 온다. 순서는 아무것도 숨기지 않는다.
- **바로 보여 주기**: `code`나 `rights`이고 결함에 근거가 있는 후보, `change`나 `read`이고 결과까지 확인된 후보는 `notice`에 전문을 싣는다. 나머지는 한 줄로 알린다.
- **`deeper`**: 효과가 보이면 그 효과로 무엇을 할 수 있는지 같은 경로에서 이어 묻는다. 증명 뒤에는 PoC 단계로, vh가 재현한 가설은 가설 단계로 간다. 한 번의 시도 안에서 어디까지 가 볼지는 poc-writer가, 다음 시도를 할지는 Orchestrator만 정한다. 더 해 볼 것이 있고(`stop.by = not_yet`) 한도도 남았으면 증명 단계를 `go_on`으로 끝낼 수 없다.
- **비용 한도**: `deeper`도 `N_RETURN`, `N_PROVE`, `N_ASK` 안에서 센다. 한도 때문에 끝나면 `attacker.cost_stop`이 남고, 관문과 보고서가 "여기까지가 피해의 끝이라는 뜻이 아니다"라고 적는다.
- **`order`**: 큐를 만든 직후 한 번, Orchestrator가 프로그램의 import와 문자열, 전체 큐를 보고 먼저 볼 경로를 `N_FIRST`개까지 고른다. 코드는 그것을 앞으로 옮길 뿐이고 나머지는 원래 순서로 남는다. 상한은 추측이 틀렸을 때 순위 큐가 밀리는 정도를 묶는다.
- **코드가 확인하는 것**: vh가 효과를 본 적이 없으면 `firm = shown`을 거절하고, 결과가 확인되지 않았으면 `stop.by = end`를 거절한다. `gains`가 옳은지는 코드가 알 수 없으므로 보고서에 오케스트레이터의 판단이라고 적는다. 판정은 바뀌지 않는다.
- **이전 run**: 설정에 `N_FIRST`가 없으면 `order`가 없다. `attacker`가 없는 결과도 읽고 replay한다.
- **확인하지 못한 것**: 실제 모델이 고른 순서와 `attacker`의 품질, `deeper`가 더 큰 결과에 이르는 비율.

---

## 8. Ghidra 서비스

### 8.1 프로세스 모델
- `vh ghidra start`가 백그라운드 프로세스(`python -m vh.ghidra.service`) 하나를 띄운다. 그 안에서:
  1. `pyghidra.start()`로 JVM 1회 기동
  2. 활성 run의 Ghidra 프로젝트를 연다
  3. **두 입구를 같은 프로세스에서 연다** (지§3.2)
     - 코드 노드용 RPC: Unix 소켓 `work/ghidra/service.sock` (권한 0600)
     - LLM용 MCP: streamable HTTP `127.0.0.1:<mcp_port>/mcp` (기본 18765)
- **D-07 (MCP 전송 방식)**: Claude Code의 stdio MCP는 서버를 **새 프로세스로 띄우므로** "같은 프로세스" 요구를 만족할 수 없다. 그래서 상주 프로세스가 HTTP로 MCP를 연다. `.mcp.json`:
  ```json
  {"mcpServers":{"ghidra":{"type":"http","url":"http://127.0.0.1:18765/mcp"}}}
  ```
  바인딩은 127.0.0.1 고정, 시작 시 생성한 토큰을 헤더(`Authorization: Bearer`)로 요구하고, `.mcp.json`은 환경 변수(`${COLDTRACE_MCP_TOKEN}`)로 참조한다. → M1 스파이크에서 Claude Code가 http MCP의 헤더 환경 변수 치환을 지원하는지 확인. 지원하지 않으면 토큰 없이 loopback 바인딩만 둔다(같은 사용자 로컬 프로세스만 위협 모델에 남음 — 보고 후 결정).
- `vh next`는 LLM 노드 지시를 내기 전에 서비스 상태를 확인하고, 꺼져 있으면 띄운다.
- 서비스는 pid 파일 `work/ghidra/service.pid`, 로그 `work/ghidra/service.log`.

### 8.2 프로젝트와 읽기 전용
- **D-06**: 프로젝트 위치 `work/<바이너리명>/ghidra/` (11.7의 대상 폴더). 폴더의 `target_set.json`에 정렬된 프로그램 sha256 목록을 두고, 같으면 분석 결과를 재사용한다(ingest 생략, history에 `ingest:cache_hit`). 다르면 `work/<바이너리명>@<sha8>/`로 새 폴더.
- 쓰기 모드는 **ingest에만** 있다: 임포트 → 자동 분석 → 저장 → 닫기.
- 이후 모든 조회는 `DomainFile.getReadOnlyDomainObject(...)`로 연 읽기 전용 Program으로 한다.
- 다층 방어:
  1. MCP에 쓰기 도구를 등록하지 않는다(지§6.2).
  2. 모든 op는 `program.startTransaction()` 후 `endTransaction(tx, False)`로 **항상 롤백**한다.
  3. op가 끝날 때 `program.isChanged()`가 참이면 그 op 결과를 버리고 `{ok:false, error:"mutation_detected"}`, 서비스 로그에 기록. **검사는 롤백 전에 한다**(롤백 후에는 `isChanged()`가 다시 거짓이 된다 — M1에서 이 순서 실수로 방어가 동작하지 않은 것을 테스트가 잡았다).
  4. 서비스 코드에 `save`/`DomainFile.save` 호출이 ingest 모듈 밖에 없음을 테스트(grep)로 고정.
- M1 스파이크 확인 항목: (a) 같은 프로젝트를 두 번째 프로세스에서 열 때의 동작(잠금 오류 형태), (b) 읽기 전용 객체에서 변경 시도 시 동작, (c) 디컴파일러가 프로그램을 바꾸는지(`isChanged`).

### 8.3 코드 노드용 RPC
- 프레이밍: 한 줄 JSON 요청 / 한 줄 JSON 응답. `{"op":"decompile","args":{...},"id":1}` → `{"id":1,"ok":true,"result":{...}}`.
- 서비스 안에서 Ghidra 호출은 **단일 작업 스레드**로 직렬화한다(디컴파일러 인스턴스 공유, 결정성).
- 클라이언트(`rpc.py`)는 동기 함수 `call(op, **args)`만 제공. 코드 노드는 Ghidra를 직접 import하지 않는다 → 노드 단위 테스트는 RPC를 가짜로 바꿔 Ghidra 없이 돈다.

### 8.4 고정 연산 (ops.py)
모든 op: JSON in/out, 예외 대신 `{ok:false, error, detail}`. 결과 목록은 주소 순 정렬(결정성).

| op | 입력 | 출력 핵심 필드 | 구현 메모 |
|---|---|---|---|
| `functions` | `program?` | `[{id, name, size, fn_hash, is_thunk, is_external}]` | |
| `callgraph` | — | `[{caller, callee, site, kind: direct|indirect|cross_binary}]` | 크로스 바이너리: 외부 참조(`ExternalLocation`)의 라이브러리 이름+심볼을 같은 프로젝트 안 라이브러리의 export와 맞춰 `cross_binary` 엣지로 잇는다. 못 맞추면 `callee="<sym>@<lib|?>"` |
| `imports` / `strings` | — | `[{name, library, refs:[site]}]` / `[{addr, value, refs:[...]}]` | 문자열은 길이 ≥ 4, 최대 개수 상한 |
| `decompile` | `fn` | `{c, truncated, lines}` | 줄 번호 포함, `decompile_max_chars` 상한, 타임아웃 |
| `xrefs` | `addr, direction: to|from, kind?` | `[{from, to, type}]` | |
| `func_info` | `fn` | `{signature, params:[{name,storage}], frame_size, locals:[{name, offset, size}]}` | |
| `callsite_args` | `site` | `[{index, value?, origin: const|param|global|call_ret|stack_local|unknown, detail}]` | 디컴파일러 HighFunction의 CALL P-code 입력 varnode를 따라 1단계 출처 분류 |
| `frame_layout` | `fn` | `{buffers:[{name, offset, size}], ret_addr_offset, saved_regs:[...]}` | 아키텍처별 리턴 주소 위치 규칙은 표로(x86: 스택, ARM/MIPS: 저장된 lr/ra 슬롯) |
| `slice_back` | `site, arg_index` 또는 `addr, varnode` | `{nodes:[...], reaches:[{kind, at}], complete: bool, depth_used}` | HighFunction SSA 역방향, 파라미터를 만나면 호출자들의 해당 인자로 넘어감(깊이 `slice_depth`), 메모리 LOAD는 같은 함수 안 STORE까지만. 상한에 걸리면 `complete:false` |
| `emulate` | `fn, init, stubs, limits` | 9.6 | M3 |
| `search_symbols` / `search_strings` | `query, limit` | 목록 | MCP 전용 |
| `disassemble` | `addr, count, before` | `{fn, name, code, next}` | MCP 전용(`lookups.py`). 함수 안에서만 읽고, 남으면 `next`가 이어 읽을 주소 |
| `calls` | `fn, direction: callers|callees` | `[{site, fn, name, kind}]` | MCP 전용. `callgraph`에 함수 포인터 추정(`pointers`)을 `guessed`로 더한다. 추정은 호출을 본 것이 아니다 |
| `field_uses` | `offset, access, fn?` | `[{at, fn, name, access, code}]` | MCP 전용. `레지스터 + offset` 메모리를 쓰는 명령 전부(스택 포인터 제외). 처음 물을 때 한 번 훑어 색인한다. 레지스터가 어떤 구조체를 가리키는지는 모르므로 오프셋이 같은 다른 구조체도 섞인다 |

### 8.5 MCP 서버
- **D-10 (잠정, M1 스파이크로 확정)**: pyghidra-mcp는 자체적으로 PyGhidra·프로젝트를 띄우는 구조여서 "같은 프로세스에 커스텀 도구 추가" 조건을 만족하기 어렵다고 예상한다. 스파이크에서 (a) pyghidra-mcp를 라이브러리로 import해 우리 프로세스의 FastMCP에 그 검색 함수만 붙일 수 있는지, (b) 라이선스와 의존성 충돌을 확인한다. 불가능하면 `search_symbols`/`search_strings`도 ops.py에 직접 구현한다(각 수십 줄 수준).
- 도구 = ops 함수의 얇은 래퍼. 같은 구현을 공유한다(지§6.1). 도구 이름은 `mcp__ghidra__<op>`로 노출된다.
- 출력은 LLM 문맥을 위해 길이 상한(`mcp_max_chars`)을 둔다. `decompile`은 줄 끝에서, 목록(`xrefs`, `calls`, `field_uses`)은 항목 끝에서 나누고 이어 읽을 위치(`next_offset`)를 준다(2026-12-27: 전에는 완성된 JSON의 뒤를 잘라 `next_offset`까지 사라졌다. 서버 프로그램 하나와 그 라이브러리의 함수 1,121개 중 21개가 이렇게 잘렸다).
- **조회 기록**: 에이전트가 물은 것마다 시도 폴더의 `ghidra_log.jsonl`에 한 줄(도구, 인자, 성공 여부, 답이 완전했는지, 걸린 시간). 어떤 전이, 검증기, 판정도 읽지 않는다. `run_script`의 코드는 전처럼 `kb/scripts_log`에 있고 여기에는 그 경로가 남는다.

### 8.6 run_script (지§6.3)
- MCP 도구 `run_script(code: str, purpose: str)`. reason만 frontmatter에 갖고, 훅이 한 번 더 막는다.
- 실행: 서비스의 작업 스레드에서 `exec(code, {"program": ro_program, "flat": FlatProgramAPI(ro_program), "out": 출력함수})`.
  - 트랜잭션 롤백 + `isChanged` 검사 + `save`/`setName`류 호출 시 예외를 내는 감시 프록시(완전한 차단이 아니라 탐지용).
  - 시간 상한: `sys.settrace` 기반 줄 단위 마감 검사(`run_script_timeout_s`) + Ghidra `TaskMonitor.cancel()`. 마감 후 `2 × 상한` 안에 돌아오지 않으면 서비스가 스스로 "오염" 표시하고 종료, `vh`가 재기동한다.
  - 출력 상한 `run_script_max_out`.
- **격리 (M2 구현)**: 코드는 대상 바이너리를 읽은 LLM이 쓰므로 적대적으로 취급한다. 실행 전 AST 검사(허용 목록 import만, `_` 속성·`getClass`/`forName`/`exec`·`set*`/`create*`/`save` 등 금지), 제한된 builtins, 실행 중 audit hook(파일 쓰기·소켓·프로세스·그 밖의 import 차단), 롤백 트랜잭션과 롤백 전 변경 검사. **남는 위험**: 같은 JVM 안이라 완전한 격리는 아니다(JPype 객체를 통한 우회가 이론상 가능). 이 탈출구가 실제로 필요한지는 `vh tools suggest`와 로그로 재고, 불필요하면 끈다.
- **격리 보강 (2026-12-23)**: 허용 모듈을 거쳐(`json.codecs.open`, `re.enum.sys`) 임의 파일과 환경 변수를 읽을 수 있던 구멍을 막았다. 파이썬 모듈은 공개 함수만 담은 사본으로 주고, 문자열 안에서 속성을 따라가는 `str.format`/`string.Formatter`를 금지하며, audit hook이 파이썬 자체 라이브러리 밖의 파일 읽기와 폴더 목록도 막는다.
- 기록: `kb/scripts_log/<yyyymmdd>/<sha8(code)>-<seq>.json` (`run_id, path_id, purpose, code, ok, output, elapsed`). 이건 vh(서비스)가 쓰므로 "kb는 vh만 쓴다"와 맞는다.
- `vh tools suggest`: 로그의 코드를 AST 정규화(식별자·상수 치환) → 같은 모양끼리 묶어 `횟수 ≥ 3`인 묶음을 빈도순으로 보고. 자동 승격 없음.
- check는 run_script 결과를 입력으로 받지 않는다. 주장 스키마에 run_script 결과를 가리키는 필드가 없다.

---

## 9. 코드 노드

### 9.1 classify
- 입력: `vh run`의 경로(파일 또는 디렉토리 또는 펌웨어 이미지).
- 판별: 매직 바이트(`\x7fELF`, `MZ`+PE 헤더, `dex\n`, `PK`+`AndroidManifest.xml`, PE의 CLR 헤더 = .NET). 아키텍처·엔디안은 ELF `e_machine/EI_DATA`, PE `Machine`.
- 펌웨어: ELF/PE가 아니고 binwalk 시그니처가 있으면 `binwalk -e`로 `runs/<id>/extract/`에 추출. 추출된 ELF 중
  - 대상 후보 = 실행 파일(`ET_EXEC`/PIE이면서 `PT_INTERP` 있음)
  - 라이브러리 = 후보의 `DT_NEEDED`를 추출 루트의 lib 경로에서 해석한 것(재귀)
  - 후보가 1개가 아니면 `ambiguous: true`, 후보 목록을 body에 → E29.
- `vh run --target <내부 경로>`가 주어지면 그걸로 모호함을 해소한다.
- 출력 body: `{format, arch, endian, bits, os, programs:[...], ambiguous, candidates?, unsupported_reason?}`.

### 9.2 ingest
- 프로젝트 캐시 확인(D-06) → 없으면 프로그램들을 한 프로젝트로 임포트, 자동 분석 1회, 저장.
- 결과를 `runs/<id>/program.json`에 저장: `{programs, functions, callgraph, imports, strings}` (ops 결과 그대로).
- **빠진 함수 복구 (`vh/ghidra/recover.py`, 2026-12-23)**: strip된 바이너리에서 포인터로만 불리는 함수는 자동 분석이 함수로 만들지 않는 경우가 많다(nginx 코드의 45%). `.eh_frame_hdr` 표, 데이터 속 코드 포인터, 코드가 취한 주소를 시작점으로 함수를 만들고 다시 분석한다. 기존 함수는 나누지 않는다. 프로젝트의 `recovered.json`에 버전을 적어, 예전에 분석한 프로젝트에도 한 번 적용한다.
- `pointers` (`program.json`): 함수 포인터 호출의 **추정** 연결 `{caller, callee, site, via: code|table, hops}`. 데이터 메모리를 직접 훑어 표를 찾는다. `callgraph`와 섞지 않으므로 check의 `path_reachable`은 확실한 호출만 인정한다.
- 분석 시간 상한 `ingest_timeout_s`. 넘으면 `status=failed`.

- **점프 테이블 다시 따라가기 (2026-12-26, `recover.VERSION = 2`)**: 복구로 나중에 만든 함수는 Ghidra의 switch 분석이 지나간 뒤에 생겨 첫 점프 테이블에서 끝난다. 목적지를 모르는 계산된 점프가 있는 함수에 그 분석을 다시 돌린다. 옛 버전으로 분석한 프로젝트도 다음 실행 때 한 번 고친다.
- `loose_code`: 어느 함수에도 속하지 않는 32바이트 이상의 실행 코드(x86만). 그 안의 호출은 어떤 노드도 보지 못한다.

### 9.3 mark
`mark_rules.yaml` 형식:
```yaml
sources:
  - { name: recv,     kind: network, buf_arg: 1, len_arg: 2, ret: length }
  - { name: getenv,   kind: env,     ret: buffer }
  - { name: nvram_get, kind: nvram,  ret: buffer, aliases: [nvram_safe_get, acosNvramConfig_get] }
sinks:
  - { name: memcpy,  cwe: [CWE-121, CWE-122], risk: 0.8, dst_arg: 0, len_arg: 2 }
  - { name: strcpy,  cwe: [CWE-121, CWE-122], risk: 0.9, dst_arg: 0, src_arg: 1 }
  - { name: system,  cwe: [CWE-78], risk: 1.0, cmd_arg: 0 }
  - { name: sprintf, cwe: [CWE-121, CWE-134], risk: 0.8, dst_arg: 0, fmt_arg: 1 }
checks:   # 경로 위 '중간 검사' 탐지용
  - { name: strlen }
  - { name: strnlen }
exposure: { network: 1.0, nvram: 0.7, file: 0.6, env: 0.4, argv: 0.4, stdin: 0.4 }
```
- 임포트 기반: 임포트 이름(별칭 포함)과 일치하는 외부 함수를 부르는 호출 지점.
- **실행 인자 (2026-12-26)**: `main`의 인자는 호출이 없는 source다. site는 `main`의 주소이고 `argv@<main>`으로 적는다. `main`은 이름, `__libc_start_main`의 첫 인자, 시작 코드가 주소를 쓰는 함수 순으로 찾는다. 마지막 방법에는 옛 C 라이브러리의 init·fini 함수가 섞일 수 있다.
- **파일 sink (CWE-22, 2026-12-26)**: `open`, `fopen`, `unlink`, `rename` 등. `path_arg`가 파일 이름 인자의 위치다. 이름이 상수면 `safe`로 보낸다. 래퍼는 파일 이름을 매개변수로 받을 때만 인정하고, 그 래퍼를 상수 이름으로 부르는 호출도 `safe`다. `dlopen`(CWE-114)도 라이브러리 이름에 같은 방식을 쓴다.
- `once: true`(`getc`, `scanf` 등): 한 함수가 여러 번 부르는 입력이라 함수마다 첫 호출만 경로의 출발점으로 쓴다.
- 래퍼 탐지(stripped 대비): 크기 ≤ `wrapper_max_bytes`이고 내부에서 source/sink를 정확히 하나 호출하며 자기 파라미터를 그 인자로 그대로 넘기는 함수를 같은 규칙의 래퍼로 표시(`via: wrapper`). 래퍼의 래퍼는 깊이 2까지.
- **안전한 sink 제외 (`vh/nodes/safe_sinks.py`, 2026-12-23, `mark.drop_safe`)**: 읽기 전용 메모리의 상수 인자만으로 표시된 약점이 불가능함이 증명되는 호출은 `sinks` 대신 이유와 함께 `safe`에 적는다. 대상: `%n` 없는 상수 포맷의 printf 계열, 크기가 객체 크기 이하인 `__snprintf_chk`, 고정 크기 변환만 있는 scanf 계열, 절대 경로로 시작하는 상수 명령, 상수 파일 이름. 복사 함수는 제외하지 않는다: 디컴파일러의 스택 변수 크기가 실제 버퍼보다 클 수 있다(f6에서 64 → 76).
- **버퍼보다 큰 읽기 (`vh/nodes/read_bounds.py`, 2026-12-23)**: `recv(fd, buf, n)`은 복사 함수 없이도 넘친다. source 규칙의 `buf_arg`·`len_arg`(목록이면 곱)로 판정한다.
  - 버퍼와 길이 매개변수를 둘 다 그대로 넘기는 함수는 크기와 다른 호출 수에 상관없이 source 래퍼다(깊이 2, 인자 순서가 바뀌어도 추적).
  - 스택 버퍼로 읽고 길이가 상수가 아니면 그 호출을 `read_overflow` 규칙(CWE-121)의 sink로도 표시한다. 상수 길이는 호출자 프레임까지 넘을 때만 표시한다: 디컴파일러가 버퍼를 작은 변수들로 쪼개므로 변수 크기와는 비교할 수 없다.
  - 놓치는 것: 프레임 안에서 끝나는 상수 길이 초과, 힙·전역 버퍼. sink의 rule은 source와 같은 이름이고, 같은 호출이 source이면서 sink일 수 있다.
- **입력이 바꿀 수 없는 sink (`vh/nodes/flow.py`, 2026-12-26)**: 결함을 좌우하는 인자(복사 길이, `strcpy`의 원본, 포맷과 값, 파일 이름, 명령)를 `slice_back`으로 거슬러 올라가 sink마다 `flow`를 적는다. **순위에만 쓰고, 이것으로 후보를 빼지 않는다.**
  - `fixed`: 모든 끝이 상수이고, 복사라면 목적지가 스택·전역 버퍼의 시작이다. 길이만 상수여서는 부족하다. 목적지 포인터가 버퍼 끝까지 움직였으면 상수 길이로도 넘친다. `strcat`은 이미 있는 내용 뒤에 쓰므로 제외한다. `execl` 계열은 뒤쪽 인자까지 모두 본다(`sh -c <명령>`). `execv` 계열은 목록의 주소가 상수여도 그 안의 문자열을 알 수 없어 제외하고, 값을 정한 뒤 다른 호출이 포인터로 바꿨을 수 있으면(`INDIRECT`) 상수로 보지 않는다.
  - `inside`: `memmove(p, p + n, strlen(p))`처럼 문자열 안에서 앞으로 당기는 복사다(op `moves_left`).
  - `unknown`: 나머지.
  - 입력에 닿아 보이는 호출을 올리거나 길이 검사가 있는 호출을 내리지는 않는다. 처음에는 그렇게 했으나(PR 11), 검사가 있어도 틀린 결함(pppd CVE-2020-8597, rsync CVE-2024-12084, formail CVE-2017-16844)이 뒤로 밀렸다.
- 출력: `{sources:[{fn, site, rule, kind}], sinks:[{fn, site, rule, flow}], checks:[{fn, site, rule}], safe:[{…sink, why}]}`.

- **정적 링크 (2027-01-02)**: C 라이브러리가 안에 들어 있는 프로그램(`__libc_start_main`이 내부 함수)에서는 내부 함수의 이름도 대조한다. 외부 호출만 보면 sink가 0개이기 때문이다. 그 밖의 프로그램은 그대로다. 이름이 지워졌으면 효과가 없다.
- **`strlen` 감점은 유지한다 (2027-01-02 측정)**: 근거가 약해 보여 빼 봤으나, 공개 CVE 15개 중 200 안에 드는 것이 10개에서 9개로 줄었다(dnsmasq 118위 → 305위, rsync 9위 → 49위).

### 9.3.1 관점 (`vh/nodes/views.py`, 2026-12-26)
위의 표시는 "입력이 위험한 호출까지 이어지는가"라는 한 관점이다. 이름으로 찾을 호출이 없는 결함은 여기서 나오지 않는다. 다른 관점은 다음 셋으로 이루어지고, 입력에서 그곳까지의 경로와 이후 단계는 함께 쓴다.
1. **찾는 법** (`FIND`): sink와 같은 모양에 `view`와 `spots`(의심 지점 목록)를 더한 항목을 `marks.sinks`에 넣는다.
2. **자리** (`enumerate.views`): 관점마다 `max_paths`와 별도로 받는다. 관점끼리 서로 밀어내지 않는다. 0이면 찾지도 않는다.
3. **질문** (`QUESTION`): reason의 `task.question`으로 간다. 후보만 늘리고 "이 호출이 위험한가"를 그대로 물으면 관점이 바뀌지 않기 때문이다.

**메모리와 상관없는 세 관점 (사용자 지시 2026-12-27)**: 라이브러리 함수의 이름으로 찾는다(`CALLS`, `CHECKS`, `USES`). 함수마다 한 항목이다.
- `names`(30): 이름이 프로그램이 생각한 것과 다른 파일을 가리킬 수 있는 곳. 파일 이름을 받는 호출이 둘 이상이고 그중 하나는 사용인 함수. 확인과 사용이 함께 있으면 위험도 0.7, 사용만 있으면 0.5.
- `rights`(30): 사용자, 권한, 비밀번호, 인증서를 바꾸거나 확인하는 함수.
- `queries`(10): 질의문이나 코드를 해석기에 넘기는 함수.
- 자리는 상한이고 실제로는 적게 나온다. 프로그램 12개에서 셋을 합쳐 0~44개, 중앙값 21개였다. 기존 경로는 모두 그대로다.
- 놓치는 것: 이름이 없는 자체 구현(직접 만든 비밀번호 비교, 자체 프로토콜의 권한 확인), 같은 입력을 두 곳이 다르게 읽는 결함. 뒤의 것은 모양으로 찾을 수 없어 reason의 지시문이 모든 경로에서 묻는다.

**메모리 쓰기 (`write`, CWE-787)**: 크기를 넘겨 쓸 수 있는 곳. 함수마다 한 항목이고, 가장 의심되는 지점이 `sink`가 된다.
- **반복문 쓰기 (`vh/ghidra/loop_writes.py`, op `loop_writes`)**: 반복문 안의 STORE 가운데 주소가 직전 값에서 움직이는 것. 움직임은 상수여도, 계산한 길이여도 된다. 매번 메모리에서 새로 읽는 주소(연결 리스트)는 뺀다.
- `limit`은 코드가 그 위치를 무엇과 비교하는지다. `none`: 비교가 없어 데이터가 끝나야 멈춤. `value`: 실행 중 계산한 값. `const`: 시작과 끝이 모두 상수이며 후보에서 뺀다. `while (n--)`는 0과 비교하지만 시작값이 상수가 아니므로 `value`다.
- **스택 밖으로 읽기**: 길이가 상수가 아닌 `read` 계열이 힙, 전역, 필드에 쓰는 것. 스택 버퍼는 이미 sink다(`read_bounds.py`).
- 위험도: 입력 바이트를 비교 없이 쓰면 0.9, 나머지는 0.5~0.6. **비교가 있다고 빼지 않는다.** 비교가 틀린 결함이 많다.
- 놓치는 것: 위치를 메모리에 두고 한 번에 하나씩 쓰는 코드(반복이 함수 밖에 있음), 상수 비교가 틀린 반복문, 입력까지 경로가 없는 함수.
- **실측 (LLM 없이, 후보에 드는지만)**: 규칙을 정할 때 보지 않은 프로그램의 공개 결함으로 쟀다. 기존 200개에는 아래 함수의 해당 쓰기가 하나도 없었다.

| 프로그램 | 결함 | 자리 60 안의 순위 / 전체 |
|---|---|---|
| cpio 2.13 | CVE-2021-38185 | 5 / 27 |
| sudo 1.8.31 (`sudoers.so`) | CVE-2021-3156 | 15 / 49 |
| dnsmasq 2.76 | CVE-2020-25682 | 15 / 60 |
| busybox 1.27.2 | CVE-2018-1000517 | 17 / 133 |
| exim 4.89 | CVE-2018-6789 | 27 / 118 |
| exim 4.91 | CVE-2019-15846 | 47 / 118 |
| mutt 1.9.4 | CVE-2018-14352, CVE-2018-14359 | 81, 99 / 133: 자리 밖 |
| nginx 1.18.0 | CVE-2021-23017 | 표시되지만 입력까지 경로가 없음 (실행 중 정해지는 함수 포인터) |

  nginx의 결과를 본 뒤 "계산한 길이만큼 움직이는 쓰기"를 더했으므로, 그 수정에 대해 처음 보는 예는 cpio뿐이다. 나머지는 수정 전에도 같은 다섯이 60 안이었다. dhclient CVE-2018-5732도 60 안(53위)이지만 같은 함수의 `strcpy`가 이미 후보라 새로 열린 것으로 세지 않는다.

**공개된 취약점과 같은 데이터 흐름 (`shapes`, `vh/ghidra/behaviours.py`, 2027-01-02)**: 이름 목록은 "위험한 함수가 있는가"만 묻는다. 여기서는 "예전에 취약점이 된 코드와 데이터를 같은 방식으로 다루는가"를 묻는다. 이름은 하는 일(복사, 할당, 전송, 해제, 출력)만 정하고, 후보가 되는지는 결정값이 어디서 왔는지로 정한다.

| 모양 | 조건 | 근거가 된 공개 취약점 |
|---|---|---|
| `other_length` | 복사 길이와 목적지의 크기가 서로 다른 수에서 나옴 | CVE-2020-8597, CVE-2023-38545 |
| `size_math` | 할당 크기가 계산한 값들의 곱이나 합 | CVE-2002-0639 |
| `send_length` | 보내는 길이가 상수도, 그 문자열의 길이도 아님 | CVE-2014-0160 |
| `free_kept` | 전역이나 구조체에 남는 포인터를 해제하고 그 자리를 비우지 않음 | 이중 해제의 일반적인 모양 |
| `built_format` | 실행 중에 만든 글이 출력 함수의 형식 문자열이 됨. 형식을 넘겨주기만 하는 함수는 세 단계까지 따라감 | CVE-2016-7406 |

- **거르지 않고 더하기만 한다.** 자리는 `max_paths`와 별도이고(30), 이미 경로가 있는 호출은 다시 넣지 않는다. 그래서 기존 큐는 그대로다.
- 비교가 있다고 빼지 않는다. 위의 pppd와 curl은 둘 다 틀린 비교가 있었다. `checked`는 모델에게 알리는 참고일 뿐이다.
- **닮았는지는 코드가 고르고, 실제로 결함인지는 reason이 판단한다.** 모양은 계산할 수 있고, "입력이 이 수를 더 크게 만들 수 있는가"는 호출자와 의미를 읽어야 하기 때문이다. 싼 모델로 함수를 미리 거르는 방식은 모델로 재지 못해 넣지 않았다.
- **실측 (LLM 없이, 후보에 드는지만)**: 모양을 정할 때 본 15개 가운데 curl CVE-2023-38545(21번째)와 dropbear CVE-2016-7406(1번째)이 새로 들어왔다. 본 것이라 증거로는 약하다. 모양을 고정한 뒤 처음 연 6개는 아래와 같다.

| 프로그램 | 결함 | 전 | `shapes` 자리 |
|---|---|---|---|
| miniupnpd 2.1 | CVE-2019-12107 (정보 유출) | 없음 | 4번째 / 16 |
| patch 2.7.6 | CVE-2018-6952 (이중 해제) | 없음 | 10번째 / 15 |
| bluez 5.46 | CVE-2017-1000250 (정보 유출) | 이미 있음 | |
| ntp 4.2.6p5 | CVE-2014-9295 (`ctl_putdata`) | 이미 있음 | |
| minissdpd 1.2 | CVE-2016-3178 | 이미 있음 | |
| wpa_supplicant 2.1 | CVE-2015-1863 | `write`에 이미 있음 | |

- 그 뒤에 직접 만든 예제로 오류 둘을 고쳤다(전역 포인터의 해제, 인자가 `...`인 출력 함수). 고치기 전에도 위의 둘은 들어 있었다.
- 놓치는 것: 이름이 지워진 자체 할당·해제 함수, 자체 형식 해석기, 해제와 재사용이 서로 다른 함수에 있는 것의 구별. 명령 주입은 기존 sink가 맡는다.

### 9.4 enumerate
- **D-11 (경로 모양)**: 지시서의 "source를 포함하는 함수 → sink 호출 함수"를 두 모양으로 열거한다.
  - `down`: source 호출 함수 S에서 호출 엣지를 따라 sink 호출 함수 K까지 (S = K 포함).
  - `updown`: 공통 호출자 A가 S를 (깊이 ≤ `up_depth`, 기본 2) 거쳐 부르고, 다시 K를 부르는 경우. `nodes = [S, …, A, …, K]`, 별도 필드 `pivot = A`. (흔한 형태: 핸들러가 `read_packet()` 래퍼를 부른 뒤 `parse()`를 부름.) A 자신이 sink를 가져도 된다(`nodes = [S, …, A]`, 2026-12-26 수정). A가 S를 부르는 호출이 이미 래퍼 source이면 같은 경로가 되므로 만들지 않는다.
  - 총 길이 ≤ `max_depth`(기본 8), 단순 경로만(사이클 금지), 경로 수 상한 `max_paths`(기본 200).
- **추정 경로 (2026-12-23)**: 직접 호출로 닿지 않는 sink마다 `pointers`를 더한 그래프에서 가장 좋은 경로 하나만 추가한다. 추정한 호출은 경로의 `guessed`에 적고, 하나마다 점수에 `guess_factor`(0.6)를 곱한다. reason 지침과 gate1/gate2의 review.md에 추정임을 알린다.
- **실행 인자 경로 (2026-12-26)**: `main`에서는 거의 모든 함수에 닿으므로, `argv`는 다른 경로가 하나도 없는 sink에만 가장 좋은 경로 하나를 준다(직접 호출이 먼저, 없으면 추정 연결).
- **sink마다 한 항목 (2026-12-26)**: 같은 sink로 가는 경로는 순위가 가장 높은 것 하나로 묶는다. 나머지 입력은 `other_inputs`에 적는다(입력 함수와 종류가 다른 것부터 최대 8개). `inputs`는 적지 않은 것까지 포함한 입력 호출 수다. `max_paths`는 묶은 뒤의 항목 수에 적용한다. reason은 `no_issue`를 내기 전에 `other_inputs`도 확인한다.
- `only_sink`(기본 빈 값, 평가용): 이 호출 주소에서 끝나는 경로만 남긴다. 답을 아는 결함 하나를 `max_paths = 1`로 싸게 측정할 때 쓴다. 그런 경로가 없으면 오류로 멈춘다. 에이전트에게는 알리지 않고, coverage는 나머지를 `cut`으로 센다.
- **순위 (결정적)**:
  ```
  score = 0.35*risk(sink) + 0.25*exposure(source) + 0.25*(1 - (len-1)/(max_depth-1)) + 0.15*(0 if 경로에 checks 호출 있음 else 1) - (0.15 if flow(sink)가 fixed 또는 inside else 0)
  ```
  `fixed`·`inside`만 내리므로, 그 밖의 호출은 이 항이 없을 때보다 뒤로 갈 수 없다. 가중치 `flow`가 없는 예전 실행은 순서가 그대로다(0이면 mark가 계산도 하지 않는다).
  소수 4자리 반올림. 동점 정렬 키: `(-score, len, source 주소, sink 주소, nodes 튜플)`. 가중치는 설정 키.
- 중복 제거: 같은 `(source site, sink site)`에 대해 가장 짧은 경로 하나만 남기고 나머지는 `alternates`로 기록(큐에는 넣지 않음).
- 출력: `path_queue`(전체), state에는 큐를 그대로 넣는다.
- 결정성 테스트: 같은 `program.json` 입력 → 바이트 단위로 같은 큐(골든 파일).

### 9.5 check와 주장 타입 (`check_types.py`)
```python
CLAIM_TYPES: dict[str, ClaimType] = {...}   # name -> (args JSON Schema, verify 함수)
```
- reason body 스키마의 `claims[].type` enum과 `args` 스키마는 **이 dict에서 생성**한다. 검증기가 없는 타입은 스키마 단계에서 거부된다(지§7.3).
- 초기 타입 (D-12, 지시서 예시 4개 + 3개):

| type | args | 검증 (고정 op만 사용) |
|---|---|---|
| `callsite_exists` | `caller, callee, site` | `xrefs(site, from)`에 `callee`로 가는 호출이 있고 `site`가 `caller` 본문 안 |
| `buffer_size` | `fn, buffer, size` | `frame_layout(fn)`에서 `buffer` 크기 == `size`. 이름이 없으면 `offset`으로도 찾음 |
| `arg_from_source` | `site, arg_index, source` | `slice_back` 결과가 source 호출의 (a) 반환값 또는 (b) source가 채우는 스택 버퍼에 닿음. 슬라이스가 스택 버퍼에서 멈추면 같은 함수에서 그 버퍼 주소를 받는 다른 호출(snprintf, strcpy, 출력 인자 함수)의 다른 인자를 이어서 거슬러 오른다(깊이 3). `complete:false`이고 못 찾으면 `unverifiable`. 슬라이스가 더 따라갈 수 없는 곳(전역 변수, 호출자를 모르는 매개변수, 읽지 못한 정의)에서 끝나고 못 찾은 때도 `mismatch`가 아니라 `unverifiable`이다(반증이 아니다). source 호출은 호출되는 함수 이름 **또는 `mark`가 그 주소에 붙인 규칙 이름**으로 찾는다(`__read_chk`와 래퍼 호출도 경로에서는 `read@<site>`이므로) |
| `no_bound_check` | `site, arg_index` | 고정 op `bound_checks`(M2 추가, MCP 미노출): 인자의 **값** 슬라이스(LOAD의 포인터는 따라가지 않음)와 겹치는 조건 분기 중 `site`를 지배하는 것이 **없음**. 값이 매개변수에서 오면 호출자 쪽도 본다. 있으면 `mismatch`(actual = 그 분기들) |
| `ret_distance` | `fn, buffer, distance` | `frame_layout`의 `ret_addr_offset - buffer.offset == distance` |
| `fmt_nonconst` | `site, fmt_index` | `callsite_args(site)[fmt_index].origin != const` |
| `path_reachable` | `from, to` | `callgraph`에서 `from → to` 경로 존재(깊이 상한) |

- `arg_from_source`의 source가 `argv@<main>`이면 슬라이스가 `main`의 두 번째 매개변수에 닿는지 본다.
- 결과: `verified | mismatch(actual) | unverifiable(why)`. `mismatch`만 기각 사유다. `unverifiable`은 등급을 낮춘다(2026-12-24, 7.2). 맞는 주장 타입이 없으면 주장 없이 `repro`만 낼 수 있다.
- 피드백(`current.feedback`)은 `{from:"check", items:[{claim_id, result, actual, why}]}` 형태로, 다음 reason의 in.json에 들어간다.
- 값이 거쳐 온 변수를 다른 호출이 포인터로 바꿨을 수 있으면(슬라이스에 `INDIRECT`) `arg_from_source`는 `unverifiable`이다(2026-12-27). 슬라이스는 그 호출 전의 값, 흔히 처음 넣은 상수만 보므로 "입력이 닿지 않는다"의 근거가 못 된다.
- 골든 테스트: 픽스처마다 (주장 → 기대 판정) 표를 `tests/golden/check_*.json`에 두고 고정. "일부러 틀린 주장"(크기·주소·인자 번호 어긋남)도 여기 들어간다(M2 완료 기준).

### 9.6 emulate
- 엔진: **`EmulatorHelper`** (M3 결정, `spikes/m3_emu.py`). 12.2에서 레지스터·메모리 읽기/쓰기, 단계 실행(f1 기준 32단계 0.03초), 쓰기 추적이 모두 된다. 외부 호출은 PC가 thunk/외부 함수 주소에 오면 Python 스텁을 실행하고 호출 규약대로 돌려준다. `PcodeEmulator`는 필요 없었다.
- 초기 상태 규칙(M3): 여러 바이트 `value`는 `endian`이 없으면 **big-endian**(네트워크 순서). 진입 함수의 매개변수 레지스터는 디컴파일러의 저장 위치(`RDI:8`, `r0:4`, `Stack[0x4]:4`)로 정한다. 입력·힙·스택은 프로그램 최대 주소 위 16MiB 경계에 둔다.
- 한계(M3): 진입 함수와 결함 함수가 **다른 바이너리**면 `not_emulatable`(f4). 등급을 낮춰 진행한다(E15).
- 초기 상태: D-08 `input_format`에서 vh가 만든다.
  - 입력 버퍼를 힙 영역(고정 기준 주소 `0x10000000`)에 `fields` 규칙으로 채움, `emu_args`대로 레지스터/스택 인자 설정.
  - 스택 포인터는 고정 영역, 리턴 주소는 **보초값**(`0xdead0000` 계열, 아키텍처 정렬)으로 설정.
- 스텁 (`stubs.py`): 외부 호출은 이름으로 가로채 처리.
  - 의미 스텁: `memcpy/memmove/strcpy/strncpy/strcat/sprintf/strlen`(`_chk` 변형은 밀린 인자 위치대로, 포맷은 폭·정밀도 포함) — 실제로 메모리를 써서 넘침이 재현되게.
  - 관찰 스텁: `system/popen/exec*` — 인자 문자열을 기록.
  - 할당·탐색·변환: `malloc/calloc/realloc/strdup/strndup`, `memchr/strchr/strstr`, `strtol` 계열, `sscanf`(정수·`%s`·`%c`·`%[...]`), `strlcpy/strlcat`. `recv`는 `MSG_PEEK`이면 입력을 소비하지 않는다.
  - 돌아오지 않는 함수(`NORETURN`: `exit`, `abort`, `__stack_chk_fail` 등, 상태가 0이 아닌 `error`): 그 자리에서 멈춘다(`stop.reason = exit`, `by`). 그 전에 스텁 없는 호출이 하나라도 있었으면 `not_emulatable`이다: 지어낸 반환값 0 때문에 끝났을 수 있어 가설을 기각할 근거가 못 된다.
  - 그 밖: 반환 0, 호출 기록. 스텁 아닌 외부 호출이 `max_unstubbed`를 넘으면 `not_emulatable`.
- 판정 (코드):
  - `local_trigger` (M3 구현): (a) 스텁의 쓰기 범위가 결함 함수의 저장된 리턴 주소 슬롯을 덮음, (b) PC가 입력 바이트로 된 값이 됨, (c) `system/popen/exec*` 인자에 입력의 4바이트 이상 연속 구간이 그대로 있음(CWE-78), (d) printf 계열 포맷 포인터가 입력 버퍼 안을 가리킴(CWE-134), (f) 결함 지점의 `_chk` 호출이 대상 크기보다 많이 쓰려 함(`fortify_abort`: 실제 프로그램은 여기서 abort하므로 에뮬레이션도 멈춘다. 다른 지점이면 `stop.reason = exit`), (g) 리턴 주소까지 가지 않아도 쓰기가 **경계가 확실한** 대상을 벗어남(2026-12-24): 스택 카나리(`canary_overwrite`, 코드가 직접 쓴 경우 `stack_chk_fail`), 저장된 레지스터(`saved_reg_overwrite`), `malloc` 블록 끝(`heap_overflow`). 디컴파일러가 추정한 지역 버퍼 크기는 쓰지 않는다. AArch64·MIPS는 저장된 레지스터와 카나리를 보지 않고, 코드가 한 바이트씩 힙을 넘기는 것도 보지 못한다. (e) 에뮬레이션이 끝났을 때 슬롯 값이 진입 때와 달라졌고 입력 바이트가 있음. 슬롯은 결함 함수가 실행 중일 때만 감시한다(정상 복귀하면 그 스택은 재사용된다). (b)는 주소의 앞쪽 0바이트를 근거로 치지 않는다. 가설 지정 주소 쓰기(mem_write)는 에뮬레이션에서 보지 않는다: `marker.addr`는 뒤의 poc_writer가 정하므로 prove의 감시점이 확인한다(M5).
  - `no_trigger`: 함수가 보초 리턴 주소로 정상 복귀했거나 스텝 상한 내 종료. 증거로 마지막 분기 주소들과 그 조건값을 남김 → reason 피드백.
  - `not_emulatable`: 초기화 불가(필요 필드 누락), 결함 지점의 호출이 프로그램·에뮬레이션 메모리가 아닌 주소에 씀(초기 상태가 정하지 않은 포인터, 예: 버퍼가 호출자 프레임에 있음. 트리거도 기각 근거도 아니다), 트리거 없이 끝났지만 결함 지점에 닿기 전에 스텁 없는 호출이 있었음(지어낸 0 때문일 수 있다), 힙 블록을 넘겼지만 블록 크기가 지어낸 값에서 왔을 수 있음, 스텁 불가 외부 호출 과다, 지원 안 되는 명령.
  - 빈 전역 변수(2026-12-24): 프로그램이 실행 중에 채우는 전역이 여기서는 비어 있다. 트리거 없이 끝났고 그런 전역을 읽었으면 값을 채운 상태로 최대 3번 다시 돌린다. 결함 지점이 더 많이 하면(트리거, 더 자주 도달, 더 많이 씀) `not_emulatable`이다. 채운 값은 지어낸 것이라 의심의 근거만 되고 `local_trigger`의 근거는 되지 못한다. 결과가 같으면 `no_trigger`를 유지한다.
- 에뮬레이터가 볼 수 있는 것은 메모리를 넘는 쓰기, 포맷, 명령뿐이다. 그 밖의 종류(`WRITE_CWE`에 없는 CWE: 링크, 권한, 경쟁, 유출, 읽기, 해제 후 사용 등)의 `no_trigger`는 `not_emulatable`로 바꾼다(2026-12-26 파일 결함만, 2026-12-27 전체): 볼 수 없는 것은 기각 근거가 못 된다.
- 상한: `emu_max_steps`, `emu_timeout_s`.

### 9.7 handoff
`runs/<id>/<path_id>/handoff/handoff.json`:
```json
{ "target": {...}, "path": {...}, "hypothesis": {...},
  "claims_verified": [...], "emulation": {...}, "grade_hint": null,
  "runner": { "arch": "...", "mode": "native|qemu-user", "channel": "tcp",
              "launch": {...}, "marker_rules": "11.5 요약 텍스트" } }
```
`runner`에는 아키텍처·mode·스냅샷 안 대상 경로만 넣는다. 인자·포트는 poc_writer가 정한다(11.7).
- (M4) 내용은 별도 파일이 아니라 handoff 봉투 `body`(`handoff/a<k>/out.json`)에 둔다. `runner`에 `target_path`, `fixed_launch`, `marker_rules`(11.5 요약), `marker_addrs`(가설·검증된 주장에 나온 주소 목록, Q-07의 허용 집합)를 넣는다.
- (M5) `claims_verified`의 각 항목에 reason이 쓴 `args`를 합친다. check 결과에는 값(오프셋, 크기, 주소)이 없어서 poc_writer가 무엇이 검증됐는지 알 수 없었다.
- (M4) 단일 ELF의 샌드박스 안 경로는 `/target/<파일명>`이고 lib도 옆에 둔다($ORIGIN rpath 유지). 펌웨어는 `/target/<rootfs 기준 상대 경로>`.

---

### 9.8 coverage
- 큐가 빌 때 한 번 돈다. "문제없음"과 "안 봤음"을 구별하는 것이 목적이며, 판정이나 경로 선택은 바꾸지 않는다.
- 셈: 함수(전체/요약 있음/분석한 경로에 있음, thunk 제외), sink(전체/분석함), 경로(찾음/큐에 넣음/분석함), 간접 호출 수. `error`로 끝난 경로는 분석한 것으로 치지 않는다.
- 분석하지 않은 sink마다 이유 하나: `error`(에이전트가 포기), `cut`(`max_paths`에 밀림), `limits`(닿지만 `max_depth` 초과), `far_input`(입력과 공통 호출자가 있지만 입력에서 `up_depth`보다 멀리 거슬러 올라가야 함), `uncalled`(추정 연결로도 부르는 곳이 없음: 죽은 코드이거나 실행 중에 정해지는 포인터), `no_input`(부르는 곳은 있지만 표시된 입력과 이어지지 않음).
- 함수에 속하지 않은 코드(`functions.bytes_outside`, 목록은 `loose_code`)가 있으면 `complete`는 거짓이다(2026-12-26).
- 전체 목록은 `runs/<id>/coverage.json`, 집계는 state의 `coverage`와 `vh next`/`vh status`의 요약에 나온다. **mark가 표시한 것만 센다**: 어느 관점도 모르는 위험은 `complete: true`여도 남아 있을 수 있다. 다른 관점(9.3.1)은 `views`에 따로 세고(전체/큐에 넣음/분석함), 못 본 곳이 있으면 `complete`는 거짓이다.
- **실측 (2026-12-23, LLM 없이 코드 단계만, 큐에 든 경로를 모두 분석한다고 가정)**: wget은 sink 223개 중 102개(`cut` 73, `uncalled` 39, `limits` 9), nginx는 223개 중 40개(`uncalled` 169, `no_input` 14)만 경로에 든다. nginx의 손실은 대부분 함수 포인터 호출이다.
- **함수 복구와 추정 연결 뒤**: nginx는 함수 889개를 복구해 sink가 386개로 늘었고 354개에 경로가 있다(그중 154개는 `max_paths`에 밀림). wget은 84개를 복구, sink 282개 중 276개에 경로(76개는 밀림). 추정은 과대 근사라 실제로는 불리지 않는 연결이 섞인다.

## 10. LLM 노드

### 10.1 에이전트 정의 (`.claude/agents/*.md`)
```markdown
---
name: reason
description: ColdTrace reason node. Called only by the orchestrator when `vh next` says so.
tools: Read, Write, mcp__ghidra__decompile, mcp__ghidra__xrefs, mcp__ghidra__func_info, mcp__ghidra__callsite_args, mcp__ghidra__frame_layout, mcp__ghidra__slice_back, mcp__ghidra__search_symbols, mcp__ghidra__search_strings, mcp__ghidra__disassemble, mcp__ghidra__calls, mcp__ghidra__field_uses, mcp__ghidra__run_script, mcp__lab__sh, mcp__lab__request
model: claude-opus-5-6   # 10.4 표. 모델 이름은 frontmatter에만 있고 vh 코드에는 없다
effort: high               # reason만. frontmatter 지원 여부는 M2 프로브 (10.4)
---
(본문: 역할 3~5줄, 입력 파일 읽는 법, out.json 예시 하나, 하지 말 것. 짧게.)
```
- 화이트리스트는 지§6.4 그대로. **턴 상한**은 frontmatter `maxTurns`로 지정한다(지원 여부를 M2에서 확인. 미지원이면 본문에 적고 훅이 도구 호출 수를 세어 상한에서 차단).
- 본문 원칙: 코드(스키마·훅·검증)가 막는 규칙은 본문에 반복하지 않는다(이전 프로젝트 인사이트 5). 출력 형식은 예시 하나로 보인다.

### 10.2 입력 묶음 (`bundles.py` → `in.json`)
| 에이전트 | in.json 내용 |
|---|---|
| summarize | 대상 함수 ID ≤ 8개(경로 순서), 각 `fn_hash`, 같은 바이너리의 기존 요약(경로 이웃 함수만), out 경로, `inputs` 목록 |
| reason | 경로(`nodes, source, sink, shape, pivot`), 경로 위 함수 요약, `feedback`(있으면), 관련 기록 ≤ 5(12.3), 허용 주장 타입 목록과 각 args 예시, 이전 시도 out(있으면) |
| dup_checker | handoff 요지, 벤더·제품·버전·프로그램 이름, `search`(13.4의 모드와 허용 이름). `published`(osv.dev의 공개 취약점, 13.4). 함수·sink 이름과 문자열 단서는 `open`일 때만. `feedback`은 주지 않는다. **로컬 경로·사용자명은 vh가 빼고 넣는다** |
| poc_writer | `finding`(handoff의 가설·주장·재현 스크립트), 재시도면 `previous`(이전 body), 러너 정보, 채널 규약(11.3), 표식 규칙과 nonce 사용법(11.5), `launch` 규칙(11.7), 대상 바이너리의 문자열·임포트 요지(인자·포트 단서), 이전 prove 요약(재시도 시), `found_in_this_run`(이미 다룬 버그를 다시 증명하지 않게). 채널 규약에는 commit이 거절하는 형식과 prove의 제한 시간(`prove.run_timeout_s`)도 들어간다 |
| normal_use | 환경(`scene`에서 `story`와 `conditions`를 뺀 것), 채널 규약, 대상 문자열 단서, `want`. **결함에 관한 것은 주지 않는다**: 가설, PoC, 메모, `feedback`, 환경의 이야기(11.12) |
| recorder | 해당 경로의 모든 봉투 경로 목록, vh가 복사한 최종 등급, 코드가 정한 `ended`(끝난 이유)와 `kb_key` |

에이전트 호출 프롬프트는 "`<in.json 경로>`를 읽고 `<out.json 경로>`에 쓴 뒤 경로 한 줄만 답하라" 한 줄이다(Orchestrator 문맥 절약).

### 10.3 summarize 캐시
- 요약 필요 여부 = `kb/fn_summaries/<fn_hash>.json` 존재 여부. commit 시 vh가 이 경로로 저장.
- M2 완료 기준 "같은 함수를 두 번 요약하지 않음"은 (a) 두 경로가 함수를 공유하는 픽스처에서 두 번째 summarize 입력에 그 함수가 없음, (b) 두 번째 run에서 summarize 노드가 생략됨(E07)으로 테스트한다.

### 10.4 모델 배정과 라우팅 (D-17, 사용자 지시 2026-12-21)

원칙: **깊은 추론이 필요한 노드만 Claude(Orchestrator는 Opus 5.6, reason은 Sonnet 5.6, effort high. dup_checker는 검색 때문에 Claude)**, 나머지는 **OpenCode Go의 DeepSeek v4.1 flash**.

| 주체 | 모델 (`model:`) | effort | 이유 |
|---|---|---|---|
| reason | `claude-sonnet-5-6` (사용자 지시 2026-12-27: Orchestrator를 Opus로 높이고 가설을 낮춘다. 그 전에는 `claude-opus-5-6`) | high | 호출 그래프를 따라 가설을 세우고 검증 가능한 주장으로 쪼개는, 판단이 결과를 좌우하는 노드. 빈틈은 Orchestrator가 되묻는다(7.6) |
| summarize | `deepseek-v4.1-flash` | — | 디컴파일 결과를 사실 위주로 옮겨 적기. 취약 판단 금지 |
| poc_writer | `deepseek-v4.1-flash` | — | 판정은 prove(코드)가 하고 실패하면 증거 요약으로 재시도한다. 이전 프로젝트에서 Claude의 PoC 요청 거절 때문에 같은 배정을 썼다(ADR 0019) |
| normal_use | `claude-sonnet-5-6` | — | 대상의 정상 기능을 폭넓게 알아야 한다. 빠뜨리면 잘못된 `confirmed`가 남으므로 PoC를 쓴 모델과 다른 모델을 쓴다 |
| review | `claude-sonnet-5-6` | medium | PoC를 쓴 모델과 다른 계열이어야 한다(11.14). `.claude/agents/review.md`의 `model` 줄로 바꾼다 |
| dup_checker | `claude-haiku-5-5` (사용자 지시 2026-12-23, 아래 3번) | — | 검색과 대조. **WebSearch 동작 위험은 아래 참고** |
| recorder | `deepseek-v4.1-flash` | — | 서술 정리. 판정은 vh가 복사 |
| Orchestrator(메인 세션) | `claude-opus-5-6` (사용자 지시 2026-12-27, 그 전에는 `deepseek-v4.1-flash`) | — | `vh next` → 에이전트 호출 → `vh commit` 반복과 `decide`의 판단(7.6). `COLDTRACE_ORCHESTRATOR_MODEL`로 바꾼다 |

**라우팅 구조** (이전 프로젝트 `~/projects/snitch`의 ADR 0019와 `infra/model_router.py`를 가져온다):
- Claude Code는 서브에이전트마다 엔드포인트를 다르게 줄 수 없다(frontmatter에 base URL 칸이 없음). 그래서 세션 전체의 `ANTHROPIC_BASE_URL`을 로컬 라우터(`http://127.0.0.1:8787`)로 두고, 라우터가 **요청의 `model` 이름**으로 업스트림을 고른다.
  - `claude-*` 또는 model 없음 → Anthropic (Claude Code 로그인 그대로 전달)
  - 그 외(`deepseek-v4.1-flash`) → OpenCode Go Anthropic Messages 엔드포인트, 키는 `~/.config/snitch/opencode.key`(존재 확인됨). Claude Code의 인증 헤더는 OpenCode로 넘기지 않는다.
- 파일: `infra/model_router.py`(234줄, 표준 라이브러리만) 복사. **`vh/` 밖에 둔다** → 2장의 "vh는 외부 네트워크를 쓰지 않는다" 정적 검사 범위를 그대로 유지. 라우터는 LLM 트래픽만 나르고 ColdTrace 데이터를 직접 보내지 않는다.
- 기동: `SessionStart` 훅이 `infra/model_router.py --ensure`(포트의 `/_coldtrace_router` 확인 → 없으면 백그라운드 기동).
- 설정: `.claude/settings.local.json`에 `env.ANTHROPIC_BASE_URL`, `model`. `ANTHROPIC_DEFAULT_*_MODEL` 별칭 매핑은 쓰지 않는다(별칭 `sonnet`은 Claude를 뜻하게).
- 훅 추가 (13.2): Orchestrator가 Agent 호출에 `model`을 넘기면 차단(호출 시 `model`이 frontmatter보다 우선하므로 배정을 우회할 수 있다).

**M2/M6 프로브로 확인할 것** (결과를 보고하고, 안 되면 묻는다):
1. 서브에이전트 frontmatter의 `effort: high`가 실제 요청에 반영되는지(라우터 로그의 요청 본문으로 확인). 반영되지 않으면 대안을 보고.
2. Claude Code 현재 버전에서도 Claude가 아닌 모델 이름이 그대로 요청에 실리는지(ADR 0019는 2026-12-14에 확인).
3. **dup_checker의 WebSearch (M6 결정)**: DeepSeek 요청에서는 실제 검색이 되지 않았고(13.4), Claude에서는 URL이 돌아왔다. 사용자 결정으로 dup_checker를 Claude로 올렸다(처음 Opus 5.6, 이후 단순 검색이라 Haiku 5.5).

**reason 모델 비교 (2026-12-23)**: 작은 x86_64 프로그램 8종(취약 5, 안전 3), 같은 요약, 이전 기록 없음, 옛 지침. Sonnet 5.5 24/24 정답, 형식 거절 35회 중 3회, run당 약 61초. DeepSeek v4.1 flash 18/19(사용자 지시로 중단), 거절 33회 중 13회, run당 약 269초. Opus 5.6(보강한 지침, 1회씩이라 직접 비교는 아님) 8/8, 거절·재시도 0회, run당 약 56초. DeepSeek의 오답 1건은 결함을 찾고도 형식 오류 3회로 `error`. 사용자 결정: reason은 Opus 5.6.

**dup_checker Haiku 5.5 확인 (2026-12-23)**: 3건 모두 실제 검색(`live`)으로 `distinct`, 건당 44~68초. 2건은 `relevance` 300자 초과로 한 번씩 거절 → 지침에 제한을 적음.

**M6 실측 (2026-12-23, 실제 세션)**: f3를 두 번 돌려 두 번째 run에서 summarize 생략(E07)과 관련 기록 주입(같은 함수, `no_issue`, 점수 7)을 확인. f1은 두 번째부터 E07, dup_checker `distinct`(같은 함수 이름·결함 유형의 공개 데모를 찾아 제품·길이 필드 차이로 구별). f4 `not_found`(질의 4건 모두 실제 검색). f2는 reason이 envelope 칸을 `envelope` 아래에 넣거나 텍스트 값을 hex로 쓰지 않아 두 경로 모두 `error` → 지침 예시·오류 문구·오류 누적으로 고쳤고, 재실행(`r20261223041306-0c40a1`)은 재시도 없이 gate1까지 도달.

**D-19 Orchestrator 세션 분리 (M2)**: 라우터 주소와 Orchestrator 모델은 `.claude/orchestrator.settings.json`에만 두고 `bin/coldtrace`(→ `claude --settings … --model claude-opus-5-6`)로 띄운 세션에만 적용한다. 같은 저장소에서 여는 개발 세션은 영향을 받지 않는다. 실행 스크립트는 라우터를 확인(`--ensure`, 포트 8788)하고 `COLDTRACE_MCP_TOKEN`을 내보낸다. MCP 토큰은 서비스를 다시 띄워도 바뀌지 않는다.

**M2 실측 (2026-12-21, Claude Code 2.1.353)**:
- Claude가 아닌 모델 이름(`deepseek-v4.1-flash`)이 요청에 그대로 실려 OpenCode로 간다(`unrecognized_model` 경고만).
- 서브에이전트 frontmatter `effort`가 요청의 `output_config.effort`로 반영된다(임시 에이전트에 `low`를 주고 확인한 뒤 삭제).
- Claude Code는 내부 보조 호출을 `claude-sonnet-5`(thinking 끔)로 따로 보낸다. 이것도 구독 사용량을 쓴다.
- 알 수 없는 모델에 대해 Claude Code는 컨텍스트 창을 1M으로 가정한다(실제 창과 다르면 압축 시점이 어긋날 수 있음 — 후속 확인).
- 파일 쓰기 허용 규칙은 `Write(...)`가 아니라 `Edit(...)`로 적어야 한다.

**남는 위험** (ADR 0019에서 그대로 이어짐): 구독 로그인을 로컬 프록시로 중계하는 것이 구독 약관에 맞는지는 확인하지 않았다. 라우터가 죽으면 세션 전체가 멈춘다.

---

## 11. prove

### 11.1 러너 선택
- `mode`: 대상 arch == 호스트 arch(x86_64)면 `native`, 아니면 `qemu-user` (Q-09 해결). PE는 러너 없음 → `not_runnable` → E31.
- **D-02 (샌드박스 기술)**: bubblewrap. 근거: 비특권으로 동작 실측(1장), 데몬 불필요, 마운트 분리로 조건 4를 구조적으로 강제 가능, 이전 프로젝트에서 같은 머신에서 써 봄. Docker는 사용 가능하지만 "같은 netns·다른 파일 시스템" 구성이 bwrap 중첩으로 충분하므로 쓰지 않는다.

### 11.2 인터페이스 (`base.py`)
```python
class Runner(Protocol):
    def prepare(self, target: TargetSpec) -> str: ...            # snapshot_id
    def run(self, snapshot_id: str, poc: PocSpec, nonce: Nonce) -> Evidence: ...
```
- `snapshot_id = sha256(대상 파일들 + 러너 버전)`. 스냅샷은 `work/<바이너리명>/rootfs/`의 **읽기 전용** 디렉토리(펌웨어면 추출 rootfs, 단일 ELF면 바이너리 + 필요한 lib). 실행마다 그 위에 새 tmpfs 쓰기 층(`--tmpfs` + 필요한 경로 `--bind` 복사본)을 얹고 실행 후 버린다 → "매 실행 새 스냅샷"(조건 1).
- `Evidence`: `{run_kind: trigger|benign, exit: {code?, signal?}, crash: {pc, regs, fault_addr, maps}?, marker: {type, found, value, where}, stdout_tail, stderr_tail, duration, snapshot_id, nonce_id}`.

### 11.3 실행 구성 (한 번의 run)
```
host vh
 └ bwrap(outer): --unshare-all(net=lo만) --die-with-parent --ro-bind snapshot /target --tmpfs /tmp
                 --bind <marker_dir> /snitch_marker  (cmd_exec일 때만, 여기서만 보임)
    └ driver.py
       ├ gdb(-multiarch) --batch -x <명령파일>  →  대상 (native 직접 / qemu-user -g PORT)
       │     SIGSEGV/SIGBUS/SIGILL/SIGABRT에서 멈추면 레지스터·fault 주소·maps·지정 메모리 덤프
       └ bwrap(inner, PoC): --unshare-user --unshare-pid --unshare-ipc (net 공유)
                 --ro-bind /usr /usr ... --tmpfs /tmp --bind <poc_out> /out
                 python3 trigger.py      # /snitch_marker 없음 (1장 실험으로 확인)
```
채널 규약(PoC 코드가 지켜야 하는 것, poc_writer in.json에 명시):
| channel | PoC가 하는 일 | driver가 하는 일 |
|---|---|---|
| tcp | `SNITCH_HOST:SNITCH_PORT`로 접속해 보냄 | 대상 기동 → 포트 열림 대기 → PoC 실행 |
| file | `/out/input.bin` 작성 | PoC 먼저 실행 → 파일을 대상 인자 위치로 전달 |
| argv / env | `/out/argv.json` / `/out/env.json` 작성 | PoC 먼저 → 대상 실행 시 반영 |
| stdin | `/out/stdin.bin` 작성 | PoC 먼저 → 대상 stdin으로 |
- (M4) 채널 세부: file은 `launch.argv` 안의 `@@`를 입력 파일 경로로 바꾸고 `@@`가 없으면 맨 뒤에 붙인다. argv는 `argv.json`의 문자열 목록을 `launch.argv` 뒤에 붙인다. env는 `env.json`을 대상 환경에 합치되 **`LD_*`·`QEMU_*`·`GDB*`·`SNITCH_*`는 모두 거부**(PoC가 공유 라이브러리를 /out에 두고 끼워 넣는 길을 막음). PoC 출력 파일은 링크를 따라가지 않고 읽는다(`O_NOFOLLOW`).
- (M4) PoC 환경 변수: `SNITCH_NONCE`, `SNITCH_PC`(pc_control 유도값, 16진; 편의용이며 판정은 호스트가 nonce로 다시 계산), `SNITCH_HOST=127.0.0.1`, `SNITCH_PORT`, `SNITCH_CHANNEL`, `SNITCH_ARCH`.
- 환경 변수 `SNITCH_NONCE`(16진 8자)는 **실행마다** 새로 준다(D-13: 지시서의 "시도마다"보다 강한 형태. 같은 시도 안 2회 trigger도 서로 다른 nonce). PoC는 nonce를 하드코딩하지 말고 환경 변수에서 읽어 표식 값을 계산해야 한다.
- ASLR: 대상 실행에 `setarch -R`(native) 또는 qemu-user 고정 주소. 재현성 목적.
- 시간 상한: 대상 기동 `prove_boot_timeout_s`, 실행 `prove_run_timeout_s`.

### 11.4 driver.py
샌드박스 안에서 도는 작은 표준 라이브러리 전용 스크립트. 하는 일: 대상·gdb 기동, 준비 대기, PoC 실행, 정지/종료 수집, `result.json`을 `/tmp/result`(호스트 bind)로 출력. **판정은 하지 않는다**. 판정은 호스트의 vh가 `result.json`과 표식 디렉토리를 읽어서 한다(조건 4).

### 11.5 표식과 nonce (`marker.py`)
| marker_type | 표식 값 유도 | 호스트 확인 |
|---|---|---|
| `pc_control` | `derive_pc(nonce, arch)`: 아키텍처별 "매핑되지 않을 기준 주소" + `(nonce & 정렬 마스크)`. 예) x86_64 `0x0000133700000000 | (n & 0xfffffff0)`, 32비트 `0x5a000000 | (n & 0x00fffffc)` | 크래시 PC == 유도값. x86_64에서 비정규 주소로 `ret`할 때 PC가 안 바뀌는 경우를 위해 "fault 명령이 ret이고 `[sp]` == 유도값"도 인정. 유도값이 크래시 시점 maps에 매핑돼 있으면 무효 |
| `mem_write` | (M4 한계: 위치 고정 프로그램 `ET_EXEC`만. PIE·공유 라이브러리 주소는 `not_runnable`) 주소 = poc_writer의 `marker.addr`(6.3에서 handoff 주소로 제한), 값 = nonce 4바이트(대상 엔디안) | gdb가 정지 시점(크래시 또는 지정 중단점)에 그 주소를 읽어 대조 |
| `cmd_exec` | 파일 `/snitch_marker/<nonce>` | 대상이 띄운 명령의 인자에 nonce가 있고(11.6), 실행 후 호스트의 marker_dir에 정확히 그 이름의 파일 존재. 다른 이름(이전 nonce 등)은 무효 |
| `goal` | 시나리오의 GOAL(11.10). 실행마다 새로 만들고 PoC에는 알려 주지 않는다 | PoC가 `/out/goal`에 쓴 것(tcp가 아니면 대상의 출력)에 GOAL이 있음. benign은 끝까지 실행되고(exit 0) SECRET도 GOAL도 얻지 못해야 한다 |
| `mem_read` | 대상의 주소 하나. 이 표식에서만 ASLR을 켜므로 실행마다 바뀐다 | PoC가 `/out/address`에 쓴 주소가 대상의 읽을 수 있는 메모리에 있고, 다른 trigger 실행에서는 그 영역이 그 자리에 없었음. 4 GB 미만의 주소와 4 GB 넘게 매핑한 대상은 추측할 수 있으므로 인정하지 않는다. tcp와 x86_64만. 등급은 `confirmed`이고 사람에게는 **메모리 노출**로 보인다: 다른 사용자의 데이터가 유출된다는 증명은 아니다 |
| `rights` | 이 실행의 nonce | nonce를 말하며 vh의 소켓(`/snitch_door/door`)에 접속한 프로그램의 유효 사용자나 그룹이 공격자의 것과 다름. 번호는 커널이 준다(`SO_PEERCRED`). 대상 프로그램 자신과 환경이 만든 프로그램은 세지 않는다. `local` 환경에서만 (11.13) |
| `change` | 이 실행의 nonce | 실행이 끝났을 때 시나리오의 `guarded` 안에 nonce가 내용이나 파일 이름으로 있음 |
| `crash` | 없음. 서비스가 죽는 것이 전부인 결함용 | `confirmed`가 될 수 없다. 두 trigger가 죽고 benign이 살면 `crash_only`에 `effect_shown`을 붙이고 재시도하지 않는다. 메모리를 덮거나 명령을 실행하는 CWE에는 쓸 수 없다(commit이 거부) |

- nonce는 `secrets.token_hex(4)`, 발급 기록을 `runs/<id>/<path_id>/prove/a<k>/nonces.json`에 남김. 확인은 **그 실행에 발급한 nonce**와만 대조 → 이전 nonce 재사용은 자동 무효(M4 테스트).

### 11.6 판정 알고리즘 (코드, 결정적)
```
trig = [run(trigger, fresh nonce) for _ in range(2)]
ben  = run(benign, fresh nonce)
if any(launch_error(r) for r in trig+[ben]):        -> launch_error   # 11.7, 재시도 대상
if any(env_error(r) for r in trig+[ben]):           -> not_runnable
c1 = all(marker_ok(r) for r in trig)                 # 2회 모두
c2 = not marker_found(ben)                           # benign에 표식 없음 (benign의 '어떤' nonce 표식도 없어야)
c3 = c1 and marker_type의 통제 조건 성립 (11.5)
c4 = 표식이 대상 프로세스 쪽에서만 관찰 가능한 위치에서 확인됨 (구성상 참, 구성 검사로 판정: inner에 marker bind 없음)
if c1 and c2 and c3 and c4 and 표식이 pc_control이나 mem_write: -> danger_possible (중간 단계)
if c1 and c2 and c3 and c4 and 표식이 goal, mem_read, rights, change:  정상 사용과 비교 (11.12)
if c1 and c2 and c3 and c4:                         -> confirmed
elif c4 and all(danger(r) for r in trig) and not danger(ben): -> danger_possible
elif any(r.crash for r in trig):                     -> crash_only
else:                                                -> failed
```
- **`danger_possible` (2026-12-24, 사용자 지시)**: 표식은 없지만 단순 크래시를 넘어 위험한 행동이 가능하다는 것을 두 trigger 모두(benign은 아님)에서 확인한 등급. 여기서 멈추고 recorder로 간다. `marker.danger`가 보는 것: 스택 보호장치가 덮어쓰기를 발견(`stack_overwritten`), 할당기가 힙 손상을 발견(`heap_corrupted`), 매핑되지 않은 주소로 실행 이동(`jump_to_bad_address`), 매핑되지 않은 주소에 쓰기(`write_to_bad_address`), 메모리 쓰기나 명령 계열(`WRITE_CWE`)이 아닌 결함에서 launch가 열어 주지 않은 표식 폴더에 대상이 파일을 씀(`file_written_outside`), 시나리오의 SECRET이 나왔지만 GOAL까지는 못 감(`secret_leaked`). NULL 근처(0x10000 미만) 접근, assert, 무한 재귀, 읽기 크래시, 쓰기 전에 막힌 것(`buffer overflow detected`)은 `crash_only`다.
- **중간 단계와 결과 (2026-12-27, 사용자 지시 "결국 공격자가 얻어낼 수 있는 결과까지를 보일 수 있어야 PoC로써 의미가 있지")**: `pc_control`과 `mem_write`는 대상을 통제한다는 것까지만 보이고, 공격자가 그것으로 무엇을 얻는지는 보이지 않는다. 그래서 `confirmed`가 아니라 `danger_possible`(`execution_controlled`, `memory_written`)이다. `graph.results_only`가 없는 예전 run은 예전 기준으로 끝나고, 이미 나온 판정은 바뀌지 않는다.
- **한도를 두지 않는다 (2026-12-27, 사용자 지시 "그냥 위험해 보인다 - 뭘 할 수 있지? - 여기까지 문제가 되네?")**: PoC의 끝은 가설이 적은 피해에 묶이지 않는다. 한 시도 안에서 더 갈지는 poc_writer가 정하고, 멈추게 하는 것은 비용 한도(`lab.poc_calls`)뿐이다. 제출물의 `reach`에 보인 것과, 생각한 더 큰 결과마다 막은 것을 적는다(commit이 요구). prove는 여기에 쓴 호출 수와 한도에서 멈췄는지를 코드로 더해(`reach.budget`) 관문 2에 보인다. `reach`는 기록일 뿐 판정은 읽지 않는다.
- **cmd_exec은 명령 실행이어야 한다 (2026-12-24)**: 대상이 띄운 프로그램의 명령줄에 nonce가 있어야 c3가 참이다(native는 gdb의 exec 감시, qemu-user는 strace 기록). 대상이 스스로 쓴 파일은 인정하지 않는다. uftpd에서 정상 업로드로 만든 표식이 `confirmed`가 된 일이 있었다.
- `cmd_exec`의 기록에는 명령마다 유효 사용자 번호(`ran_as_uid`)가 남는다.
- benign이 크래시하면 판정은 바꾸지 않고 증거에 `benign_crashed: true` 경고를 남긴다.
- `env_error`: 샌드박스·qemu·gdb·교차 sysroot 없음/오류처럼 재시도로 바뀌지 않는 것. 대상 자체의 크래시는 env_error가 아니다.
- (M4 결정) **포트 대기 시간 초과와 준비 전 종료는 `launch_error`**로 판정한다. 이 절의 초안은 포트 대기 초과를 env_error로 적었지만 11.7("포트가 안 열린다 → PoC 쪽 오류")과 어긋나서 11.7을 따랐다. 피드백에 사유(`port_not_open` / `exited_before_ready`), 종료 코드, stderr 마지막 20줄, 실제로 열린 포트 목록을 넣는다.
- (M4) 첫 실행에서 launch_error나 env_error가 나면 남은 실행은 하지 않는다(판정이 이미 정해짐).
- (M4) c3 구현: pc_control은 유도값이 크래시 시점 maps에 없고, cmd_exec은 실행 전 표식 디렉토리가 비어 있었고, mem_write는 대상의 쓰기를 감시점으로 잡았으며, 세 실행의 nonce가 모두 다를 것. c4 구현: driver가 PoC와 같은 내부 샌드박스로 `/snitch_marker` 존재를 확인한 결과(false)와 내부 bwrap 인자에 표식 경로가 없다는 구성 검사.
- (M4) prove도 방어적으로 `argv[0]`이 handoff의 `target_path`인지, launch env가 금지 목록에 걸리지 않는지 다시 보고, 어기면 실행 없이 `launch_error`.
- 증거 묶음 `runs/<id>/<path_id>/prove/a<k>/evidence/`: `run-*.json`, `gdb-*.log`, `regs-*.txt`, `marker-*.json`, `poc/trigger.py`, `poc/benign.py`, `snapshot_id`, `summary.json`(poc_writer 피드백용 요약: verdict, 각 run의 신호·PC·표식 여부·stderr 마지막 20줄).

### 11.7 대상 기동 설정 `launch` (D-18, 사용자 지시 2026-12-21)
- **작업 디렉토리**: 대상별 폴더 `work/<바이너리명>/`. 그 아래 `rootfs/`(읽기 전용 기준본: 단일 ELF면 바이너리와 필요한 lib, 펌웨어면 추출 rootfs)와 `ghidra/`(D-06). 샌드박스 안에서 이 rootfs를 `/target`으로 묶고, 실행 때마다 쓰기 층을 새로 얹는다(조건 1). 대상의 cwd는 `/target/<바이너리가 있는 디렉토리>`.
- **인자·포트는 poc_writer가 정한다.** 2026-12-26부터 환경(11.10)의 일부이며, body의 `launch`는 이전 run을 읽을 때만 쓴다. trigger와 benign은 **같은 launch**로 실행한다(음성 대조가 성립하려면 입력만 달라야 하므로).
  ```json
  "launch": { "argv": ["/target/usr/sbin/httpd", "-p", "8080", "-f"],
              "env": { "HOME": "/tmp" }, "port": 8080, "ready": "port|delay", "why": "문자열 '-p <port>' 사용법과 bind() 인자에서" }
  ```
- **commit 검증 (코드)**: LLM이 정한 값이 판정을 오염시키지 못하게 막는다.
  - `argv[0]`은 handoff의 대상 바이너리 경로여야 한다(셸·인터프리터·다른 실행 파일 금지).
  - `env`에 `LD_PRELOAD`, `LD_AUDIT`, `QEMU_*`, `GDB*`, `/target` 밖을 가리키는 `LD_LIBRARY_PATH` 금지. **이유: 대상 프로세스에 코드를 끼워 넣어 표식을 대신 만들 수 있으면 조건 4가 깨진다.**
  - `port`는 1~65535 정수. 샌드박스 netns 안 loopback이므로 밖으로 나가지 않는다.
  - `argv`·`env` 값에 nonce를 넣는 것은 허용한다(argv·env 채널). 단 표식 확인은 11.5대로 대상 행위로만 한다.
- **기동 실패의 처리**: LLM이 인자·포트를 잘못 짚으면 대상이 곧바로 종료하거나 포트가 안 열린다. 이것은 "실행 환경 문제"가 아니라 **PoC 쪽 오류**이므로 `not_runnable`과 구분해 `launch_error`로 판정하고, `failed`처럼 재시도(E25/E26)에 태운다. 증거 요약에 대상의 종료 코드·stderr 마지막 줄·실제로 열린 포트 목록을 넣어 다음 시도의 피드백으로 준다.
- 사람이 고정하고 싶으면 `vh run --launch <file>`로 줄 수 있고, 그때는 poc_writer의 `launch`를 무시한다(픽스처 회귀 테스트용).

### 11.8 실험실과 재현 (사용자 지시 2026-12-24)
에뮬레이션과 증명이 모자란 부분을 코드 규칙으로 메우지 않고, **LLM에게 자유로운 실행 환경을 주고 활용법은 LLM이 정한다.** 남기는 제한은 세 가지뿐이다: 판정을 속일 수 있는 것, 정보가 새는 것, 컴퓨터를 해치는 것.
- **도구 (reason, poc_writer)**: MCP 서버 `lab`(stdio, `vh/lab/server.py`)의 `sh`와 `request`. `vh`가 그 에이전트를 기다리는 동안에만 동작한다. ELF만 지원한다. 같은 경로의 두 에이전트는 `/lab`을 함께 쓴다.
- **`sh(command, timeout_s, fresh)`**: bubblewrap 안의 기계 한 대에서 bash 명령을 실행한다. 기계는 명령 사이에도 켜져 있어(`vh/lab/agent.py`) 서버, tmux, gdb 세션이 이어진다. `fresh`면 새로 시작하고 `/lab`만 남는다. 네임스페이스를 모두 분리하고(loopback뿐) 호스트는 `/usr`만 읽기 전용으로 보인다. 안에서는 root이고 1024 아래 포트, chroot, 기본 `/etc`(사용자, 호스트 이름)를 쓸 수 있다. `CAP_SYS_ADMIN`은 없다(읽기 전용 연결을 풀 수 있다). 표식 디렉토리, `runs/`, `kb/`는 없다. 제한: 명령 하나 600초, 파일 하나 4GiB, 프로세스당 데이터 8GiB. 디스크 전체 사용량은 제한하지 않는다.
- **`try_poc()`** (poc_writer만, 2026-12-26, `vh/lab/trial.py`): 써 둔 out 파일을 commit과 같은 검사, prove와 같은 샌드박스와 `judge`로 실행해 결과를 돌려준다. 첫 공격 실행에서 표식도 위험한 손상도 없으면 거기서 멈춘다. 판정으로 쓰이지 않는다: 제출한 PoC는 prove가 새 nonce로 다시 실행한다. 관문 1 승인 뒤에만 부를 수 있다. 기록은 시도 폴더의 `try<n>/`.
- **도구 사용은 에이전트의 판단** (사용자 지시 2026-12-27): 환경(`set_scene`)은 증명이 그 안에서 돌기 때문에 제출물로 요구한다. `try_poc`, `sh`, `request`는 쓸모와 비용(실패한 증명은 시도 하나, 호출 상한, 시간)만 지시문에 적고 사용을 요구하거나 순서, 방법, 용도를 정하지 않는다. 제한하는 것은 닿을 수 있는 도구뿐이고, 호출 상한은 비용을 막는 예산으로만 알린다.
- **poc_writer의 호출 상한**: 시도마다 `sh`, `set_scene`, `try_poc`를 합쳐 `lab.poc_calls`(30)번. 결과에 남은 횟수(`calls_left`)가 나온다. 형식 오류로 실행되지 않은 `try_poc`는 세지 않는다. reason에는 상한이 없다.
- **`request(what, why)`**: `infra/lab_fetch.py`를 따로 띄운다. 배포판 패키지(`이름` 또는 `이름:amd64`, 없는 의존 패키지 포함), `pypi:<이름>`(wheel만, 설치 코드가 실행되지 않는다), https 주소(Debian·Ubuntu 공식 저장소, 소스는 github.com·ftp.gnu.org·www.kernel.org). 설치하지 않고 `/pkgs`에 풀기만 한다. 훅이 13.4의 외부 전송 규칙을 적용한다. 무엇을 찾는지는 해당 서버에 드러난다. `lab.fetch = false`면 끈다.
- **기본 도구 `/tools`** (2026-12-24): valgrind(크래시가 없어도 힙 오류를 보고)와 gef. 컴퓨터마다 한 번 `infra/lab_fetch.py tools work/_lab_tools`로 받는다. 있을 때만 `sh` 설명에 나온다. Docker에서 도는 poc_writer의 실험실에는 없다: valgrind는 함께 받은 libc 기호와 맞는 libc에서만 돌고, 이미지의 libc는 날짜가 고정되어 다르다. 쓸지는 LLM이 정하고, 판정은 읽지 않는다.
- **재현 (`reason`의 `body.repro`)**: `{script, faked, setup?, guarded?}`. check 노드가 스크립트를 **새 기계**(빈 `/lab`)에서 `RUN=trigger` 두 번, `RUN=benign` 한 번 실행한다(`vh/lab/repro.py`). LLM의 말이 아니라 바깥에서 도는 strace의 기록으로 판정한다. strace는 짧은 프로세스 번호를 빈칸으로 다섯 자리까지 채우므로 그 빈칸을 모두 건너뛰고 읽는다(2026-12-27까지는 하나만 건너뛰어, 번호가 작은 컴퓨터에서는 대상이 시작되지 않았다고 잘못 보았다). 스크립트는 이 기록에 손댈 수 없다. 인정하는 것은 네 가지다: (a) 대상이나 그 자식이 자기 때문에 신호로 죽음(다른 프로세스가 보낸 신호는 제외), (b) 대상 아래에서 `touch`가 매번 바뀌는 `$MARK` 이름으로 실행됨, (c)와 (d)는 아래. 트리거 두 번에 모두 있고 benign에는 없어야 `reproduced`다. 멈춤(무한 반복)은 아직 인정하지 않는다.
- **아무것도 망가뜨리지 않는 결함의 재현 (사용자 지시 2026-12-27)**: 링크, 권한, 경쟁, 해석 차이, 유출은 대상이 정상으로 끝나므로 (a), (b)로는 보일 수 없었다. PoC 단계의 시나리오(11.10)와 같은 생각을 쓴다: 장면을 먼저 정하고, 비밀값은 vh가 만들고, 결과는 코드가 비교한다.
  - `setup`(선택): 실행마다 먼저 도는 스크립트. 어느 실행인지(`RUN`) 알려 주지 않으므로 세 번의 장면이 같다. `/lab`에 남긴 것만 이어진다.
  - (c) `guarded`(선택): 입력이 바꿀 권리가 없는 `/lab` 아래 경로. vh가 `script` 앞뒤로 종류, 권한, 내용, 링크를 비교한다(링크는 따라가지 않는다). 달라졌고, 대상이 무언가를 바꾸는 호출에 성공했고, 대상이 아닌 프로세스가 그 이름을 직접 건드리지 않았으면 `changed`다.
  - (d) `$SECRET`: vh가 실행마다 만들어 `setup`에만 알려 준다. 대상이 쓰거나 보낸 데이터에 들어 있으면 `leaked`이고, 어디로 나갔는지 남긴다. `sendfile`처럼 데이터가 기록에 안 보이는 호출은 비밀이 든 파일에서 옮겼는지로 본다.
  - 추가로 추적하는 호출은 이 칸들을 쓸 때만 켠다. 쓰지 않는 재현은 이전과 같다.
  - 한계: 그 장면이 실제 권한 경계를 나타내는지, 나간 곳을 공격자가 읽을 수 있는지는 코드가 모르며 관문에서 사람이 본다. 실험실에는 사용자가 하나뿐이라 다른 사용자의 소유권이 필요한 결함은 보일 수 없다. 압축이나 암호화를 거쳐 나간 비밀은 찾지 못한다.
- **재현과 등급**: 재현되면 주장이 틀렸거나(E36) 에뮬레이션에서 트리거가 없어도(E37) handoff로 간다. 이때 `grade_hint`는 `lowered`다. 가짜로 끼운 것은 LLM이 `faked`에 적고, 대상에 `LD_PRELOAD`가 있었으면 vh가 스스로 적는다. LLM이 적지 않은 다른 조작까지 찾아내지는 못한다. 스크립트와 목록은 handoff에 담겨 관문 1에 보인다. **`confirmed`는 여전히 prove만 정한다**: 거기에는 LLM이 끼운 것이 들어가지 않는다.
- **열린 의심 (사용자 지시 2026-12-27)**: "위험해 보인다, 뭘 할 수 있지, 어디까지 가나"의 순서로 본다. 위험해 보이는 것은 종류나 끝을 몰라도 버리지 않는다. 가설로 낼 때는 `cwe`에 가장 가까운 것을 적고 모르는 부분을 `expected_symptom`과 `explanation`에 적는다(`cwe`로 갈리는 기각은 메모리 쓰기, 포맷, 명령 계열의 에뮬레이션 `no_trigger`뿐이다). 한 경로는 가설을 하나만 내므로, 결론을 못 낸 나머지는 판정과 상관없이 `note.open_questions`에 하나씩 적고 보고서의 "열린 의심"에 모두 나온다. `no_issue`는 위험해 보인 것마다 무엇이 막는지 댈 수 있을 때의 답이다.
- 실험실에서 그냥 본 것은 어떤 전이, 검증기, 판정도 읽지 않는다. 기록: 시도 폴더의 `lab_log.jsonl`.
- **prove에 붙는 라이브러리** (`vh/lab/attach.py`): 대상의 DT_NEEDED를 따라가며, 시스템에 없고 배포판 공식 패키지(`pkgs/debs`)에 있으며 아키텍처가 같은 것만 코드가 고른다. handoff의 `runner.attached_libs`에 이름·경로·sha256을 적어 관문 1에서 보이고, prove가 해시를 다시 확인해 `/target/.attached`에 넣고 `LD_LIBRARY_PATH`에 더한다. 그 뒤 poc_writer가 받은 것도 같은 기준으로 고르고 prove 요약에 이름을 남긴다. LLM이 만들었거나 다른 곳에서 받은 파일은 들어가지 못하므로 조건 4가 유지된다. 펌웨어는 자기 라이브러리를 쓰므로 해당 없다. prove의 샌드박스에도 같은 기본 `/etc`가 읽기 전용으로 있다.
- 받은 것은 `work/<바이너리명>/lab-<sha8>/pkgs`에 두어 같은 대상의 다음 경로와 run에서도 쓴다.

### 11.9 PoC 단계의 컨테이너 (사용자 제안 2026-12-26)
poc_writer의 실험실, `try_poc`, prove는 `infra/docker/Dockerfile`로 만든 이미지 하나에서 돈다(`vh/sandbox/docker.py`). 도구와 libc가 컴퓨터마다 달라 PoC 결과가 달라지는 일을 없앤다. reason의 실험실과 재현(11.8)은 bubblewrap 그대로다: 재현은 상자 밖의 strace로 판정한다.
- **고정**: 기본 이미지의 digest와 snapshot.ubuntu.com의 날짜. 이미지 이름은 Dockerfile의 해시라서 파일이 바뀌면 다른 이미지다. 없으면 vh가 만든다. prove 요약의 `sandbox`에 이미지 이름과 ID를 남긴다.
- **Docker는 vh만 부른다.** 데몬을 다룰 수 있으면 컴퓨터의 root와 같으므로 에이전트에게 Docker 도구를 주지 않고, 컨테이너에 소켓을 넣지 않는다.
- **실행 한 번에 컨테이너 둘**: 대상(driver, gdb, 표식 폴더)과 PoC(코드와 `/out`만). 네트워크 네임스페이스(loopback)만 공유한다. driver가 `poc.wanted`를 쓰면 호스트가 PoC 컨테이너를 돌리고 `poc.done`으로 알린다. 조건 4의 근거(`config_check`)와 PoC 출력은 호스트가 직접 본 것을 쓴다. 판정(`judge`)은 같다.
- **제한**: 외부 네트워크 없음, capability 없음, `no-new-privileges`, 일반 사용자. `/target`은 컨테이너마다 새 사본이다. `seccomp.json`은 Docker 기본 프로필(moby/profiles, Apache-2.0)에 `personality(ADDR_NO_RANDOMIZE)`만 더했다. 없으면 gdb가 주소 무작위화를 끄지 못한다.
- **`request`**: PoC 단계에서는 이미지 안에서 받는다(이 컨테이너만 네트워크가 있고 대상은 없다). 이미지에 이미 있는지, 어느 라이브러리를 prove에 붙일지도 이미지를 기준으로 정한다.
- **Docker가 없거나 죽으면** 판정하지 않고 run이 멈춘다. 고친 뒤 이어서 할 수 있다. `prove.backend = "bwrap"`이면 예전 방식이고, 이 설정이 없던 때 만든 run도 예전 방식으로 끝난다.

### 11.10 시나리오 환경 (사용자 지시 2026-12-26)
PoC 단계의 산출물은 **환경과 PoC의 쌍**이다. PoC는 공격자의 관점에서 결함의 효과를 끝 지점까지 보인다. 이전에는 표식이 실행 통제뿐이라 읽기 결함은 값을 빼내도 `failed`나 `crash_only`였고, 바뀔 수 없는 판정을 두고 세 번 모두 시도했다.
- **`set_scene(scene)`** (poc_writer만, `vh/lab/trial.py`, 형식은 `vh/schemas/scene.v1.json`, 검사는 `vh/nodes/scene.py`): 이야기(`story`), 정상 사용으로 비밀값을 얻을 수 없는 이유(`protected`), 실제와 다른 설정(`conditions`), `launch`, 대상이 필요로 하는 파일(`files`), 대상이 접속하는 상대 서버(`peers`), 공격 전에 정상적으로 쓰는 사람(`victim`), `lock`을 정한다.
- **PoC보다 먼저 고정한다**: vh가 PoC 없이 대상을 한 번 띄워 정상으로 돌고 `victim`을 견뎌야 `scene.json`으로 남긴다. 그 시도의 첫 `try_poc` 뒤에는 바꿀 수 없다. 다음 시도는 앞의 환경을 이어받거나 새로 정할 수 있고, 몇 번 정했는지 관문 2에 나온다.
- **대상은 진짜다**: 시스템 폴더, ELF 파일, `ld.so.preload`는 넣을 수 없고, driver가 실행 때마다 대상 프로그램들의 sha256을 분석한 것과 비교한다. 다르면 `env_error`다.
- **SECRET과 GOAL은 vh가 만든다**: 실행마다 새 난수다. `{{SECRET}}`, `{{GOAL}}`(파일, launch)이나 `SNITCH_SECRET`, `SNITCH_GOAL`(victim)로만 들어간다. peers에는 줄 수 없고 victim은 포트를 열 수 없다. PoC가 대상 대신 그쪽에 물어볼 수 있기 때문이다.
- **빼낸 값을 써야 한다**: GOAL은 대상 자신의 인증 뒤에 두거나, 대상에 그런 것이 없으면 `lock`(`vh/sandbox/lock.py`)이 가진다. lock은 매번 다른 문제를 내고 SECRET으로 만든 HMAC에만 GOAL을 준다.
- **실행**: 상대 서버, lock, victim은 저마다 컨테이너 하나이고 대상과 loopback만 공유한다. 순서는 peers와 lock, 대상, victim, PoC다. launch만 있는 환경은 bubblewrap에서도 돈다.
- **코드가 모르는 것**: 정상 기능으로도 SECRET이나 GOAL을 얻을 수 있는 환경인지는 benign과 normal_use(11.12)가 시도한 만큼만 걸러진다. 그래서 `protected`를 적게 하고 관문 2에서 사람이 본다. `conditions`에 빠진 것이 있어도 코드는 모르므로, 넣은 파일과 서버의 목록은 vh가 따로 보여 준다.
- **한계**: tcp가 아니면 PoC가 대상보다 먼저 끝나므로 빼낸 값을 이어서 쓰는 것은 보일 수 없고, 대상의 출력에 나온 값만 본다. `dockerfile`이 없으면 모두 일반 사용자로 돈다. 환경이 정해지면 실험실(`sh`)도 같은 환경이며, SECRET과 GOAL 자리에는 가짜 값이 있다.

### 11.11 에이전트가 정의하는 환경 이미지 (사용자 지시 2026-12-27)
고정된 이미지 하나로는 다른 배포판, 추가 라이브러리, root, 설치된 계정이 있어야 뜨는 대상을 증명할 수 없다. 그래서 poc_writer가 가설에 맞는 시스템을 **Dockerfile**로 적고 vh가 만든다. 있어도 되고 없어도 되며, 없으면 11.9의 이미지를 쓴다.
- **어디에 적나**: scene의 `dockerfile`(대상이 도는 시스템)과 `peers[].dockerfile` + `command`(대상 옆의 실제 서비스, 예: 데이터베이스). compose 파일은 받지 않는다. 서비스 여러 개와 시작 순서는 `peers`로 이미 표현되고, 네트워크, 권한, 볼륨은 에이전트가 정할 것이 아니기 때문이다.
- **vh가 단계마다 직접 만든다**(`vh/sandbox/dockerfile.py`, `envimage.py`): `docker build`는 RUN에 네트워크 전체를 준다. 그래서 RUN마다 vh의 옵션으로 컨테이너를 띄우고 `docker commit`으로 남긴다. 호스트 폴더는 붙지 않고 특권 모드도 없다. FROM은 Docker 공식 이미지, 명령은 RUN, COPY(heredoc), ENV, WORKDIR, USER만 받고 나머지는 대신할 방법과 함께 거절한다. 한 이미지에 900초, 6 GB까지다.
- **빌드 중 네트워크**: 바깥으로 나가는 길은 vh의 프록시(`gateway.py`) 하나이고 배포판의 패키지 저장소에만 닿는다. `lab.fetch`가 꺼져 있으면 그 길도 없다. 실행 중에는 네트워크가 없다.
- **실패를 돌려준다**: 어느 단계가 어떤 출력으로 실패했는지 `build_error`로 준다. 끝난 단계는 `coldtrace-env:<키>`로 남아 고친 뒤 그다음부터 이어진다. 이어지는 것은 같은 run 안에서만이다.
- **분석이 끝나면 처음 상태로** (사용자 지시 2026-12-27, `vh/sandbox/leftovers.py`): run이 끝날 때와 새 run을 시작할 때, 이 작업 폴더의 끝난 run이 만든 이미지와 그 기록(`work/_env/<run>`)을 지운다. 이어서 할 수 있는 run의 이미지는 둔다. vh가 강제로 종료되어 남은 컨테이너와 네트워크는 이름표의 작업 폴더가 같고 만든 프로세스가 이미 없을 때만 지운다. 받아 둔 기반 이미지와 11.9의 이미지, 도구 볼륨은 모든 run이 함께 쓰므로 남는다. Dockerfile 전문은 `scene.json`에 증거로 남는다. 정리에 실패해도 run은 멈추지 않고 다음에 다시 지운다.
- **대상은 그대로다**: 대상은 빌드가 끝난 뒤 코드가 넣고 해시를 확인한다. gdb가 기록한 로드 파일 가운데 빌드가 스스로 만들거나 바꾼 것이 있으면 `launch_error`(`own_library_in_the_target`)다. 배포판의 패키지가 넣은 것은 된다. 그래서 패키지 설치는 패키지 관리자만 부르는 RUN으로, 다른 변경보다 먼저 해야 한다. 빌드나 시나리오가 만든 스크립트를 통한 명령은 `cmd_exec`의 증거로 세지 않는다.
- **도구**: gdb와 python3는 11.9의 이미지에서 볼륨으로 붙이고 자기 로더로 띄운다. 환경에 무엇이 깔려 있든 같은 도구로 증거를 모은다.
- **사용자**: Dockerfile의 USER, 없으면 nobody. root는 서비스를 띄우고 사용자를 바꾸는 데 필요한 권한만 갖는다. PoC, victim, lock은 늘 일반 사용자다.
- **고정**: `scene.json`에 이미지 ID를 남기고 그 ID로만 실행한다. SECRET과 GOAL은 실행 때 들어가고 이미지에는 없다. 관문 2에 Dockerfile 전문, 기반 이미지, 사용자를 보여 준다.
- **한계**: x86_64 대상만 된다. 커널은 컴퓨터의 것이므로 커널 모듈이나 특정 장치(예: `/dev/ppp`)가 필요한 대상은 뜨지 않는다. 필요한 라이브러리가 그 배포판에 없으면 다른 기반 이미지를 골라야 한다.

### 11.12 정상 사용과의 비교 (사용자 승인 2026-12-27)
`goal`은 "정상 사용으로는 얻을 수 없다"를 전제로 하는데, 그 전제를 확인하던 benign은 PoC를 쓴 에이전트가 같이 썼다. 그래서 benign이 쉬운 방법을 빠뜨리면 결함이 고쳐진 프로그램에서도 정상 명령만으로 `confirmed`가 나올 수 있었다. 이제 결함을 모르는 에이전트가 따로 시도한다.
- **normal_use 노드**: PoC의 표식이 `goal`, `mem_read`, `rights`, `change`일 때, PoC가 제출된 뒤 prove 전에 한 번 돈다. 환경의 이름과 설정은 모두 알고 값만 모른다. 이름은 비밀이 아니기 때문이다. 환경을 시험할 때 피해자가 보낸 바이트를 Python 리터럴(`victim_sent`)로 받으므로 보이지 않는 바이트가 든 이름도 그대로 쓸 수 있다. 실행 중에 정해지는 이름은 스크립트가 `/poc/victim.json`에서 읽는다. 여기에는 피해자가 실제로 보낸 바이트가 있고 SECRET과 GOAL만 가려져 있다(`watch.py`, `shown.py`). 환경(`scene.identity`)과 `want`가 같으면 재시도에서 다시 부르지 않고 앞의 스크립트를 쓴다.
- **격리**: 결함에 관한 것은 입력에 없고, 실험실의 `/lab`도 reason, poc_writer와 다른 폴더다. 호출은 `lab.normal_calls`(15)번.
- **판정은 코드가 한다**: trigger와 benign만으로 `confirmed`나 `secret_leaked`일 때 그 스크립트를 prove에서 한 번 실행한다.

| `normal_use.result` | 뜻 | 판정 |
|---|---|---|
| `held` | 대상과 실제로 주고받았고 얻지 못함 | 그대로 |
| `reached` | 얻음 | `goal`, `mem_read`와 `secret_leaked`를 인정하지 않는다. 힙 손상 같은 다른 손상은 그대로 센다 |
| `unchecked` | 스크립트가 없거나 실패했거나, 대상과 주고받은 것이 없거나, 대상이 죽음 | `confirmed` 대신 `danger_possible`(`not_compared`) |

- **비교가 실제로 있었는지는 코드가 본다** (`talk.py`): 스크립트를 vh의 코드로 감싸 실행하고, 대상 포트로 연 연결마다 커널이 센 보낸 바이트와 받은 바이트를 읽는다. 한 연결에서 양쪽 다 있어야 비교로 센다. lock이나 상대 서버와 주고받은 것은 세지 않는다. tcp가 아니면 스크립트가 입력을 남기고 대상이 그 입력으로 실행되어야 한다. 무엇을 시도할지는 정하지 않는다. Python의 `socket`이 아닌 프로그램으로 주고받은 것은 보이지 않으므로 `unchecked`가 되고, 에이전트는 `try_poc`에서 이를 본다.
- **`try_poc`**: poc_writer가 시험할 때는 비교 전이므로 등급을 깎지 않고, 비교가 뒤에 온다고 알려 준다. 같은 환경의 비교가 있으면 그것까지 실행한다.
- **사용자를 구분하지 않는 대상**: 누구나 어떤 값이든 읽어도 되는 프로그램에는 `goal`에 쓸 비밀값이 없다. 이름을 숨겨 비밀값처럼 만들지 말고, 답에 있어서는 안 되는 메모리를 읽었음을 `mem_read`로 보인다.
- **관문 2에 코드가 적는 것** (`explain.py`): 피해자가 보낸 바이트, 넣은 파일의 내용, 정상 사용으로 시도한 방법과 결과, poc_writer가 버린 방법. 보이지 않는 글자는 `<00>`처럼 적고 개수를 센다. 에이전트의 설명만으로는 이름을 숨긴 것이 드러나지 않았기 때문이다.
- **예전 run**: 고정된 설정에 `graph.normal_use`가 없으면 노드도 판정도 예전 그대로다.
- **한계**: `held`는 시도한 방법으로 얻지 못했다는 뜻이지 방법이 없다는 뜻이 아니다. 그래서 시도 목록을 사람에게 보인다. 피해자의 바이트는 Python의 `socket`으로 보낸 것만 기록한다. `pc_control`, `mem_write`, `cmd_exec`은 정상 사용으로 나올 수 없는 결과를 직접 보므로 비교하지 않는다.

---

### 11.13 대상과 같은 시스템의 공격자 (사용자 지시 2026-12-27)
권한 상승은 일반 계정의 공격자와 권한이 더 높은 대상이 한 시스템에 있어야 보일 수 있다. 이전에는 PoC가 늘 다른 컨테이너에 있었고, tcp가 아니면 대상보다 먼저 끝났으며, `no-new-privileges`가 setuid를 막았고, 명령의 사용자를 기록하지 않았다.
- **scene의 `local`**: `user`(공격자의 계정), `start`, `install`(대상의 소유자와 모드), `stdin`, `stdout`, `times`. 계정과 시스템은 `dockerfile`이 만든다. `start`는 `attacker`(공격자가 setuid 대상을 직접 실행), `service`(이미 도는 대상), `meanwhile`(공격자가 준비하고 `/out/ready`를 만들면 대상이 자기 권한으로 돌고, 끝나면 `/out/done`. 경쟁 상태와 링크용)이다.
- **실행** (`vh/sandbox/local.py`): 채널은 `local`이고 표식은 `rights`, `goal`, `change`다. PoC는 대상의 컨테이너에서 그 계정으로 돈다. gdb를 붙이지 않는다. 추적하면 setuid가 듣지 않고 경쟁 상태의 시간이 달라지기 때문이다.
- **대상을 뺀 실행**: 공격을 한 번 더, 대상을 실행할 수 없게 한 상태로 돌린다. 그래도 표식이 나오면 환경이 권한을 내준 것이므로 인정하지 않는다.
- **정상 사용과의 비교** (11.12): 그 계정으로 도는 스크립트가 대상을 실행하거나, 소켓에 접속하거나, 시스템의 파일을 연 것이 있어야 비교로 센다(`talk.py`).
- **컨테이너에서 풀어 준 것은 `no-new-privileges` 하나이고 `local` 환경에서만이다.** 없으면 setuid 프로그램이 권한을 얻지 못해 시험 자체가 성립하지 않는다. 호스트와 나누는 것은 그대로다: 얻을 수 있는 권한의 상한(capability bounding set)은 `USER root` 환경의 root와 같고 `SYS_ADMIN`, `NET_ADMIN`, `SYS_MODULE`, `MKNOD`가 없다. seccomp가 mount와 새 네임스페이스를 막는다. 네트워크, Docker 소켓, 호스트 폴더가 없고, 쓸 수 있는 호스트 폴더는 결과를 받는 하나(0700)뿐이며 호스트는 거기서 링크를 따라가지 않는다. 공격자의 사용자 번호는 vh를 돌리는 사람의 것과 달라야 한다. 실험실은 `/lab`의 사본을 쓴다.
- **남는 위험**: 다른 컨테이너와 마찬가지로 커널을 호스트와 함께 쓴다. 커널 자체의 결함을 쓰는 코드는 컨테이너로 막을 수 없으므로 커널 익스플로잇은 이 환경의 대상이 아니다.
- **한계**: x86_64와 Docker만. 대상이 죽으면 신호만 남는다. 소유자와 모드가 실제 설치와 같은지는 코드가 모르므로 관문 2에서 사람이 본다.

### 11.14 확정된 증명의 검토 (사용자 요청 2027-01-01)

가설과 PoC를 같은 계열의 모델이 쓰면 같은 편향을 함께 가진다. 코드 판정은 "PoC가 가져왔다고 한 것을 실제로 가져왔는가"만 보므로, 환경에 조건을 더해 얻은 결과도 `confirmed`가 된다.

- **review 노드**: `confirmed`가 나온 증명마다(공격자가 얻는 것이 `stop`이나 `none`으로 판단된 주장은 제외), 가설도 PoC도 쓰지 않은 모델이 주장, 코드 위치, 환경, PoC 코드, 실행 기록을 읽는다. 가설 단계의 설명과 메모, PoC 작성자의 설명(`reach:` 경고 포함)은 주지 않고, 실행 기록의 빈 칸과 정상 사용 비교의 출력 원문도 뺀다. 도구는 Ghidra 조회뿐이며 쓸지는 스스로 정한다.
- **답**: `{holds: yes | conditional | no, why, relies_on[]}`.
- **효과**: 판정과 전이를 바꾸지 않는다. Orchestrator의 근거(`review`, `relies_on:n`), 관문 2, 리포트에 붙고, 공격자가 얻는 결과가 같은 것끼리는 의심받은 쪽이 뒤로 간다. Orchestrator는 이를 보고 조건을 뺀 PoC를 다시 시킬 수 있다(`redo`).
- **PoC 작성자의 입력**: vh가 재현한 가설이면 `explanation`, `expected_symptom`, reason의 `note.reasoning`을 빼고 준다. 재현 스크립트가 기동 방법과 입력을 담고 있기 때문이다. 재현하지 못한 가설이면 그대로 준다.

## 12. 외부 기억 (kb/)

### 12.1 저장 형식
지§8 레이아웃 그대로. `records` 한 건:
```json
{ "run_id":"...", "path_id":"...", "vendor":"...", "platform":"...", "product":"...", "version":"...",
  "cwe":"CWE-121", "sink":"memcpy", "fn_hashes":["..."], "verdict":"rejected",
  "stage":"check", "why":"c4 mismatch: bound check at srv!0x4012c8", "at":"..." }
```
vendor/platform이 없으면 `_unknown/_unknown/`.

- (M6) `why`는 노드 산출물에서 **코드가** 조립한다(`vh/kb/records.py`): no_issue 근거, 불일치한 주장과 실제 값, 에뮬레이션 정지 사유, prove 요약, commit 오류. recorder가 쓴 `record`(환경·원인·재현 절차)는 **gate2 승인일 때만** 기록에 넣는다.

### 12.2 쓰기 주체
- 모든 kb 쓰기는 `vh/kb/store.py`를 거친다. LLM은 kb에 쓰지 못한다(훅, 13장).
- recorder 반영안은 `runs/.../recorder/a1/out.json`에 쓰고(LLM이 쓸 수 있는 유일한 위치), commit 시 vh가 `kb/pending/<run_id>-<path_id>.json`으로 옮긴다. gate2 승인 시 vh가 `patterns/<vendor>/<platform>.json`에 병합(같은 `(cwe, sink, outcome)` 키는 횟수와 사례 목록만 늘림).
- 반영안의 `vendor, platform, cwe, sink, outcome`은 코드가 정한다(`records.recorder_task`의 `kb_key`). recorder는 그대로 옮기고 commit이 대조한다. `outcome`: `confirmed`·`danger_possible` → `success`, `duplicate` → `known`(이미 공개된 결함, 실패가 아님), 나머지 → `failure`.

### 12.3 관련 기록 선택 (`select.py`)
점수 = `3·[fn_hash 겹침] + 2·[같은 sink] + 2·[같은 CWE(가설 전이면 sink 규칙의 CWE)] + 1·[같은 vendor] + 1·[같은 platform]`, 0점 제외, 동점은 최신순, 상위 5건. 한 건당 240자로 잘라 넣는다.
- (M6) `error` 기록과 자기 자신은 뺀다. 모르는 값(null)끼리는 같다고 보지 않는다. 같은 run의 앞선 경로 기록은 포함한다. 결과는 reason `in.json`의 `task.related_records`에 넣고, 과거 판정은 이 경로의 근거가 아니라고 지침에 적는다.

---

## 13. 훅과 강제 장치

### 13.1 구조 (D-15)
- `.claude/settings.json`의 `PreToolUse`(matcher `*`)와 `PostToolUse`(WebSearch/WebFetch) 훅이 `python3 .claude/hooks/guard.py`를 부른다. 판정 로직은 `vh/hooks_policy.py`에 두고 `guard.py`는 입력 JSON을 넘기는 얇은 진입점이다 → 정책을 pytest로 직접 테스트.
- 호출 주체 구분: 훅 입력의 `agent_type`/`agent_id`(서브에이전트 안에서만 존재)로 메인/서브에이전트를 가른다. **M5 첫 작업으로 Claude Code 실제 훅 입력에 이 필드가 오는지 프로브**한다. 없으면 대안(서브에이전트 transcript 경로로 구분)을 보고하고 묻는다.
- 실패 시 기본값은 **차단**(fail-closed). 훅이 state를 읽지 못하면 막는다.

- (M5 프로브 결과, Claude Code 2.1.353) `agent_type`과 `agent_id`는 서브에이전트 안의 호출에만 오고 메인 세션의 호출에는 없다. 서브에이전트는 결과를 돌려줄 때 내부 도구 `SubagentHandback`을 부르므로 허용한다.
- (M5) 훅은 `.claude/settings.json`이 아니라 `.claude/orchestrator.settings.json`에 둔다(D-19: 개발 세션은 제외). **개발 세션에서는 훅이 관문을 막지 않는다.** 그쪽 방어는 `vh gate`의 TTY 요구와 확인 문자열이다.
- (M5) Claude Code는 훅의 종료 코드 2만 차단으로 본다. `guard.py`는 모든 예외를 2로 끝내고, 훅 명령에도 `|| exit 2`를 붙여 Python 실행 실패까지 차단으로 만든다.

### 13.2 규칙 → 구현
| # (지§9) | 구현 |
|---|---|
| 1 관문 명령 | Bash 명령을 셸 토큰으로 파싱해 `vh gate`가 어디든(파이프·`;`·`$( )`·`sh -c` 안 포함) 나타나면 차단. 별개로 `vh gate approve|reject`는 **TTY가 아니면 거부**하고, 확인 문자열(`<run_id>/<path_id>`)을 직접 입력받는다 (D-14). |
| 2 Write 범위 | 서브에이전트의 Write/Edit/NotebookEdit 대상 = `state.pending.out`과 **정확히 같은 경로**만 허용. 나머지(kb/, vh/, .claude/, state.json 포함) 전부 차단 |
| 3 Orchestrator 제한 | 메인 세션: Bash는 `vh `로 시작하는 단일 명령만(관문 제외), `mcp__ghidra__*` 차단, Read는 `runs/**`의 json/md와 `AGENTS.md`만, Write는 기다리는 `decide`의 `out`만, bwrap/qemu/gdb 등 실행 차단 |
| 4 지시 외 호출 | Agent(Task) 도구 호출의 `subagent_type`이 `state.pending.agent`와 같고 `status == awaiting_agent`일 때만 허용 |
| 5 poc_writer Bash | 서브에이전트의 Bash는 전부 차단(지§6.4). reason과 poc_writer가 명령을 실행할 곳은 실험실의 `mcp__lab__sh`뿐이다(11.8) |
| (M5) 1·3 구현 방식 | 금지어 찾기가 아니라 **허용 목록**: 메인의 Bash는 `vh <gate 아닌 하위 명령> <평범한 인자>` 한 줄과 정확히 맞을 때만 통과(따옴표·치환·리다이렉션·구분자 문자가 있으면 전부 거부). 목록에 없는 도구도 거부 |
| 추가: 읽기 범위 (M5) | 서브에이전트의 Read = 자기 `in.json`, `out.json`, `envelope.inputs`의 파일만(지§6.4 표의 Read 괄호). recorder도 같다(2026-12-23 사용자 지시로 좁힘: run 폴더 전체를 열면 `nonces.json`과 다른 경로의 결과까지 보인다) |
| 추가: 세션과 무관한 제한 (2026-12-23) | 에이전트 정의의 frontmatter `hooks`에도 같은 `guard.py`를 둔다. 개발 세션이나 `--agent`로 불러도 도구와 경로 제한이 적용되고, `vh`가 그 에이전트를 기다리는 중이 아니면 거부된다. 폴더를 신뢰한 경우에만 동작한다 |
| 추가: 무관한 내용 차단 (2026-12-23) | 목적은 Context Rot 방지와 "실수를 애초에 못 하게 한다"이다. 접근 제한은 훅으로만 한다(운영체제 격리는 하지 않음). 서브에이전트는 `omitClaudeMd: true`로 Orchestrator용 `AGENTS.md`를 받지 않고, 정식 세션은 git 상태(`includeGitInstructions: false`), 사용자 개인 설정의 훅·플러그인(`--setting-sources project,local`), `.mcp.json` 밖의 MCP 서버(`--strict-mcp-config`)를 불러오지 않는다. 화면 설정(테마, 편집 모드 등)만 허용 목록으로 넘겨받고(`infra/session_settings.py`), 상태 줄은 사용자의 것 아래에 run 진행 한 줄을 더한다(`.claude/statusline.py`, 모델 문맥에는 들어가지 않는다) |
| 추가: 호출 프롬프트 (M5) | Agent 호출의 프롬프트는 `vh next`의 `prompt`와 정확히 같아야 한다. Orchestrator가 해석이나 힌트를 끼워 넣지 못하게 하고, 정보는 파일로만 흐른다 |
| 추가: 모델 우회 | Orchestrator의 Agent 호출에 `model` 인자가 있으면 차단 (10.4) |
| 추가: 도구 화이트리스트 | 서브에이전트가 지§6.4 표 밖의 도구를 부르면 차단(frontmatter `tools:`의 이중 방어) |

### 13.3 관문
- `vh next`가 관문에서 `runs/<id>/<path_id>/<gate>/review.md`(사람이 볼 요약)와 그 sha256을 기록한다.
- **설명 (2026-12-24, 사용자 지시)**: review.md의 앞부분은 무엇을 찾았는지 한국어로 설명하는 글이고(`vh/graph/explain.py`), `vh next`의 `explain`에도 같은 글이 들어간다. Orchestrator는 이것을 고치지 않고 보여 준다. 코드가 저장된 결과로 만들며, 버그 설명(`hypothesis.explanation`)과 교훈 설명(recorder의 `explanation`)만 LLM이 쓴 글을 인용으로 넣는다. 맞지 않는 주장, 꾸민 부분, 버그가 아니라 정상 기능으로 만들었을 수 있는 표식은 "주의해서 볼 점"에 코드가 적는다.
- `vh gate approve gate1 --run R [--path P] [--note]`: TTY 확인 → `decision.json {decision, note, review_sha256, at, user=getpass.getuser()}` 작성.
- `vh next`는 `decision.json`의 `review_sha256`이 현재 review.md와 같을 때만 전이한다(본 것과 승인한 것이 같아야 함 — 이전 프로젝트 인사이트 9).
- **세션 안에서 결정 (사용자 요청 2026-12-23)**: ColdTrace 세션의 입력창에 `accept` 또는 `reject`(`승인`, `거절`도 됨, 뒤에 이유를 붙일 수 있음)만 입력하면 `UserPromptSubmit` 훅이 활성 run의 대기 중인 관문에 `decision.json`을 쓴다(`vh/graph/gates.py`). 입력 전체가 그 형식일 때만 결정으로 본다. 대기 중인 관문이 없거나 이미 결정했으면 거부하고 이유를 보여 준다. 사람만 연다는 원칙은 그대로다: 이 이벤트는 백그라운드 에이전트의 완료 보고나 다른 세션의 메시지에도 발생하고 출처 칸이 없지만, 그런 글은 틀에 싸여 온다(에이전트가 `accept`라고만 답한 경우를 실측: `<task-notification>…`). 그래서 앞뒤에 아무것도 없는 입력만 인정한다. 다른 세션의 메시지는 실측하지 않았다. 메인 세션의 도구 허용 목록에는 프롬프트를 예약하거나 보내는 도구가 없다.
- 다른 방법: 별도 터미널의 `vh gate`. Claude Code의 `!` 접두는 TTY가 없을 수 있으므로 쓰지 않는 것으로 안내.

### 13.4 dup_checker 검색 실행 증거
`PostToolUse` 훅이 dup_checker의 WebSearch/WebFetch 호출(질의·URL·결과 개수)을 `runs/<id>/<path_id>/dup_checker/a<k>/tool_log.jsonl`에 남긴다(훅 = vh 코드이므로 LLM 쓰기가 아님). commit 시:
- **도구를 쓸지, 얼마나 쓸지는 에이전트가 정한다 (사용자 지시 2026-12-27)**. 코드는 답에 필요한 근거만 본다: 실제 결과를 돌려준 검색 없이 `not_found`라고 할 수 없고, 검색하지 않았으면 `unverifiable`이다(전에는 검색 2번을 요구했다).
- `not_found`: `queries` ≥ 1이고 그 질의가 모두 tool_log에 있으며 각 결과 개수 기록이 있음.
- `duplicate/distinct`: `evidence[].url`이 tool_log의 결과 또는 WebFetch URL에 있음.
- 검색 질의에 사용자 이름·홈 경로·run 경로가 있으면 PreToolUse에서 차단. (M6) run ID, 파일 해시, 이메일 주소(메일링 리스트 보관소 때문에 URL 경로는 예외), WebFetch의 loopback·사설 주소·http(s) 아닌 URL도 막는다.
- **검색 모드 `dup.search` (2026-12-23)**: 미공개 취약점의 내용이 검색어로 새지 않게 한다. 코드가 `in.json`의 `task.search`에 적고 PreToolUse 훅이 허용 목록으로 강제한다(모드를 읽지 못하면 거부).
  - `names`(기본): 검색어의 모든 단어가 제품 이름(벤더·플랫폼·제품·버전·프로그램 이름), CVE/CWE/GHSA 번호·연도, 일반적인 버그 용어(`dup_rules.WORDS`) 중 하나여야 한다. 함수 이름, 문자열, 프로토콜 필드, 오프셋은 막힌다. WebFetch는 앞선 검색이 돌려준 URL이나 CVE 번호 페이지만 된다.
  - `off`: 검색하지 않는다. `unverifiable`로 gate1에 간다.
  - `open`: 단어 제한 없음(공개된 소프트웨어·결함 전용).
  - 남는 노출: `names`에서도 "이 제품의 이런 종류 버그를 찾는다"는 사실과 바이너리 파일 이름은 나간다. 이것도 안 되면 `off`를 쓴다. 이 설정은 웹 검색만 다룬다: 모델 제공자에게 가는 프롬프트는 그대로다.
- **osv.dev 조회 (`dup.osv`, 기본 켜짐, 2026-12-24)**: dup_checker의 입력을 만들 때 코드가 `infra/osv_lookup.py`로 제품의 공개 취약점을 묻고 `task.published`에 넣는다. 나가는 것은 제품 이름, 버전, 프로그램 문자열에 있는 같은 이름의 공개 저장소 주소뿐이다. `dup.search = "off"`면 묻지 않는다. 돌아온 URL은 tool_log에 적혀 열거나 근거로 쓸 수 있다. 조회가 실패해도 진행하고, `not_found`에는 여전히 검색 2회가 필요하다.
- `evidence[].same_defect`: 바로 이 결함을 다룬 페이지인가. `duplicate`는 하나 이상, 나머지는 하나도 없어야 한다. 기록의 `known:`에는 `true`인 URL만 적는다.
- (M6 프로브) DeepSeek에서 WebSearch는 오류가 아니라 **학습 지식으로 쓴 글을 성공 응답으로** 돌려준다(결과 목록 없음). 그래서 tool_log에 `live`(실제 결과 목록이 있었는가, WebFetch는 HTTP 200)를 남기고, `live`가 아닌 검색은 `not_found`와 근거로 인정하지 않는다. `status`와 무관하게 `queries`에는 실제로 실행한 질의만 적을 수 있다.

---

## 14. Orchestrator와 CLI

### 14.1 AGENTS.md (요지, 20줄 이하 목표)
- (2026-12-23) 다른 LLM 도구도 읽는 표준 이름 `AGENTS.md`를 쓴다. Claude Code는 `CLAUDE.md`가 없을 때 이 파일을 읽으므로, 이 폴더나 상위 폴더에 `CLAUDE.md`나 `CLAUDE.local.md`를 만들지 않는다.
- 너는 Orchestrator다. 반복: `vh next` → `call_agent`면 그 에이전트를 `in/out` 경로로 호출 → `vh commit <agent>` → 다시 `vh next`. `await_gate`면 멈추고 `explain`의 글을 그대로 보여 준다. `end`면 멈추고 `explain`을 그대로, `ask_user`·`error`면 출력 JSON을 그대로 보여 준다.
- (M5, 2026-12-23 수정) 순서: `bin/coldtrace <바이너리>` 하나로 `vh run`, 세션 기동, 루프 시작까지 한다. 인자 없이 켜면 현재 run을 이어가고, 끝난 run뿐이면 빈 창으로 열려 사용자가 바이너리 경로를 말할 때까지 기다린다(`vh run`은 세션 안에서 돈다. Ghidra 서비스는 같은 포트·토큰으로 다시 뜨고 상태가 없어 MCP 연결이 유지된다). Claude Code는 시작할 때 한 번만 MCP에 연결하므로, 실행 스크립트가 `vh next`(코드 노드만 실행)와 `vh ghidra start`로 서비스를 먼저 띄운다. 이 순서가 아니면 reason이 Ghidra 없이 요약만 보고 가설을 쓴다(M5 실측).
- `decide`에서만 기록을 읽고 판단한다(7.6). 바이너리는 읽지 않고, 결과를 요약하거나 해석하지 않는다.
- (불변 원칙 한 줄 요약 9개)

### 14.2 명령
지§10 그대로 + 다음 옵션:
- `vh run <path> [--vendor --platform --product --version] [--target <내부경로>] [--launch <launch.json>] [--force-switch]`
- 모든 명령은 stdout에 한 줄 JSON, 종료 코드 0(정상)/1(거부·실패)/2(사용법 오류).
- `vh status`: `{node, status, pending, queue_len, results_by_verdict, last_transitions:[5]}`.

### 14.3 사용자 명령 (2026-12-26, 사용자 요청: 기능은 유지하고 쓰기 쉽게)
- `bin/coldtrace setup | list | report [번호|run_id] | help`는 `infra/front.py`가 처리한다. 표준 라이브러리만 쓴다(`setup`은 패키지가 없을 때 돈다). 분석에 관한 판단은 하지 않는다: run은 `vh`가 만들고 진행하며, 관문은 13.3 그대로다.
- `runs/ACTIVE`는 `vh run`과, 인자 없는 `bin/coldtrace`에서 사람이 다른 run을 골랐을 때만 바뀐다. 묻는 것은 터미널일 때뿐이고, 아니면 전처럼 `vh`의 거부가 그대로 나온다.
- 첫 인자가 파일이 아니고 경로나 한 단어로 보이면 거부한다. 전에는 Claude에게 줄 말로 넘어가 이전 run이 조용히 이어졌다. 공백이 든 문장, `-`로 시작하는 옵션, 관문 답은 전처럼 넘긴다.
- `vh next`의 `end`에는 `explain`(`vh/graph/report.py`)이 붙는다. 관문의 `explain`처럼 코드가 저장된 결과로 만들고, Orchestrator는 고치지 않고 보여 준다.
- `setup`은 Ghidra가 기본 위치에 있으면 `uv sync`, 아니면 `uv.lock`의 같은 버전을 설치하되 Ghidra 폴더에서 가져오는 패키지만 주어진 위치에서 가져온다.
- 라우터는 요청마다 키를 읽는다. 전에는 시작할 때 한 번만 읽어, 나중에 저장한 키가 쓰이지 않았다.

---

## 15. 설정 (`coldtrace.toml`)

```toml
[ghidra]
install_dir = "/opt/tools/ghidra_12.2_PUBLIC"
mcp_port = 18765
ingest_timeout_s = 1800
decompile_max_chars = 20000
decompile_timeout_s = 60
mcp_max_chars = 12000
slice_depth = 4

[run_script]
timeout_s = 30
max_out = 8000

[graph]
N_CHECK = 2
N_EMU = 2
N_PROVE = 3
normal_use = true
results_only = true       # 실행 통제와 메모리 쓰기만으로는 confirmed가 아니다 (11.6)
steer = true
stages = true
N_RETURN = 4
N_ASK = 2
N_FIX = 2
N_NOTE = 1
N_FOLLOW_UP = 3
N_SURVEY = 3
commit_retries = 2

[enumerate]
max_depth = 8
up_depth = 2
max_paths = 200
views = { write = 60, names = 30, rights = 30, queries = 10, shapes = 30 }
only_sink = ""
weights = { risk = 0.35, exposure = 0.25, length = 0.25, nocheck = 0.15, flow = 0.15 }

[mark]
wrapper_max_bytes = 256

[emulate]
max_steps = 200000
timeout_s = 60
max_unstubbed = 8

[dup]
search = "names"

[lab]
max_timeout_s = 600
max_out = 20000
fetch = true
repro_timeout_s = 180
poc_calls = 30
normal_calls = 15

[prove]
backend = "docker"
boot_timeout_s = 20
run_timeout_s = 30
```
설정 파일의 sha256을 state에 기록한다(같은 입력 = 같은 경로의 "입력"에 설정이 포함되므로).

---

## 16. 테스트와 평가

### 16.1 픽스처 (`tests/fixtures/`)
소스·Makefile·빌드된 바이너리를 **모두 커밋**한다(D-16: 컴파일러가 바뀌어도 골든이 흔들리지 않게). 빌드 플래그 고정: `-O0 -fno-stack-protector -no-pie -z execstack 없음 -g0`, strip 판과 비strip 판 둘 다.

| ID | 내용 | 기대 |
|---|---|---|
| `f1_stack` | x86_64 TCP 서버. `recv` → `handle()` → `parse_tlv()`에서 패킷의 길이 필드로 64바이트 스택 버퍼에 `memcpy` (CWE-121) | 큐 상위, hypothesis + 전부 verified, `local_trigger`, `confirmed(pc_control)` |
| `f2_cmdinj` | x86_64. `getenv("QUERY_STRING")` → 파라미터 추출 → `snprintf` → `system` (CWE-78) | `local_trigger`, `confirmed(cmd_exec)` |
| `f3_safe` | f1과 같은 구조에 `if (len > sizeof buf) return -1` | `no_issue` 또는 check 기각, emulate까지 가면 `no_trigger` |
| `f4_multibin` | 실행 파일 `srv4`가 `recv` 후 `libparse.so`의 `parse_name()` 호출, 그 안에서 `strcpy` 오버플로 | 경계를 넘는 경로(`srv4!… → libparse.so!…`)가 큐에 있음 |
| `f6_table` | x86_64, strip. 입력을 함수 표로만 부르는 처리 함수 둘(하나는 CWE-121, 하나는 안전) | 함수 복구 후 두 경로 모두 추정 연결로 큐에 있음 |
| `f9_state` | x86_64. 실행 중에 채워지는 전역에 결과가 달린 함수, 카나리·힙만 넘는 함수, 전역과 무관하게 안전한 함수 | emulate가 `not_emulatable` / `local_trigger` / `no_trigger`로 구분 |
| `f5_arm_stack` | f1을 `arm-linux-gnueabihf-gcc`로 | qemu-user 러너 확인(M4 확장) |

- 사람이 쓴 PoC(M4): `tests/fixtures/poc/` — `f1_good.py`, `f1_crash_only.py`, `f1_benign_marks.py`(benign에서도 표식), `f1_stale_nonce.py`(이전 nonce 하드코딩), `f2_poc_writes_marker.py`(PoC 프로세스가 직접 `/snitch_marker`에 쓰려 함 → 실패해야 함).
- MIPS 픽스처는 **보류**(Q-10: 크로스 컴파일러 설치를 에이전트 완성 뒤로 미룸). qemu-user 경로는 `f5_arm_stack`으로 먼저 확인한다.

### 16.2 테스트 계층
| 계층 | 대상 | Ghidra 필요 |
|---|---|---|
| unit | ids, jsonio, state 잠금, 스키마, edges guard, effects, mark 규칙, enumerate 순위(가짜 program.json), check 검증기(가짜 RPC), marker 유도, hooks_policy | 아니오 |
| golden | 전이 시나리오(E01~E33 전 행), enumerate 큐, check 판정표 | 아니오(전이·check) / 예(큐 생성) |
| integration (`-m ghidra`) | ops, ingest, mark/enumerate on fixtures, emulate | 예 |
| sandbox (`-m sandbox`) | prove 5종 | 아니오(bwrap·gdb·qemu 필요) |
| e2e (`-m e2e`, 수동) | Claude Code 세션으로 f1 confirmed | 예 |

- **전이 커버리지 테스트**: 모든 시나리오 테스트가 끝난 뒤 history의 `edge` 집합이 `EDGES`의 id 집합과 같은지 단언(지§12 M0 완료 기준 "모든 행이 테스트로 덮임"을 기계적으로 확인).
- **상호 배타 테스트**: 각 노드에 대해 body 값의 조합(열거 가능한 enum·경계 횟수)을 전수로 넣어 참인 guard가 정확히 하나인지 확인.

### 16.3 `vh eval`
- `eval/cases/<case_id>/case.json` (지§11 형식, 주소는 D-04).
- 단계별 채점: `in_queue(rank)`, `reason_hypothesis`, `check`, `emulate`, `prove` 각각 `pass|fail|skip(앞 단계 실패)`. 리포트는 `eval/reports/<at>.json`과 표 형태 텍스트. 실패 열이 "처음 실패한 노드"를 바로 보여 준다.
- (M7 구현) **읽기 전용 채점기**다. vh는 LLM을 부르지 않고 관문은 사람만 열므로, run을 시작하지 않고 이미 있는 run을 바이너리 해시로 찾아 채점한다. 기준은 가장 최근 run, 이전 run은 `earlier`에 요약. 위 세 값 외에 `wait`(아직 안 감), `n/a`(안전 경로가 올바르게 끝남), `info`(expect에 없는 단계의 값)를 쓴다. `first_fail`은 채점 단계가 아닌 노드(summarize, poc_writer 등)가 포기한 경우에도 그 이름을 적는다. `expect`에 `reason`을 추가했고 값은 배열도 된다. 등록 절차는 `docs/eval-cases.md`.
- `check`의 값은 산출물의 `all_verified`가 아니라 run이 실제로 탄 전이로 정한다. E12면 `verified`, E13·E14·E36이면 `mismatch`다. `unverifiable`이 섞여도 틀린 주장이 없고 `verified`가 하나 이상이면 E12이므로 `verified`로 채점한다(7.2, 9.5).
- check가 `mismatch`이거나 emulate가 `no_trigger`여도 vh가 재현한 결함이면 경로가 끝나지 않고 handoff로 간다(E36, E37). 이때 채점도 뒤 단계까지 이어 간다. 안전 사례(`expect`의 마지막 단계가 `no_issue`, `mismatch`, `no_trigger`로만 된 사례)가 이렇게 handoff에 가면 실패이고 `first_fail`은 `handoff`다.
- `known.defect_fns`(선택): 결함이 있는 함수 목록. 가설의 `defect_site`가 이 함수들 밖이면 `reason`의 값은 `other_defect`다. 다른 결함을 찾은 것을 적중으로 세지 않기 위해서다. `known.defect_cwes`(선택)는 그 결함으로 인정하는 CWE 목록이고, 가설의 `cwe`가 목록에 없으면 같은 함수라도 `other_defect`다. 한 함수에 결함이 둘 있을 수 있기 때문이다(pppd 패치 후 판에서 실제로 그랬다). 종류까지 같은 다른 결함은 가려내지 못한다. `expect.reason`이 `other_defect`를 허용하는 사례(패치된 판)는 거기서 `n/a`로 끝난다: 뒤 단계는 그 다른 결함에 대한 것이기 때문이다.
- `cve_*` 사례(2026-12-26): 공개된 CVE의 패치 전/후 판. 바이너리는 저장소에 없고 `eval/cve/fetch.py`가 받는다.
- 픽스처 case 5개는 M7에서 등록. 실제 사례 디렉토리는 **빈 자리(README만)**로 둔다(지§11).

---

## 17. 마일스톤별 산출물과 완료 판정

| M | 산출물 | 완료 판정(자동 테스트) | 사람에게 보고할 것 |
|---|---|---|---|
| M0 | 패키지, cli, config, ids, jsonio, state, schemas(봉투·state·노드 body 골격), edges/effects/runner, 가짜 노드, replay | 전이 커버리지 = 100%(E01~E33, E33a~e 각각), 상호 배타 테스트, replay 일치 | 전이 표 커버리지 출력 |
| M1 | 스파이크 보고서 `docs/spike-m1.md`, service/rpc/ops(emulate 제외)/mcp_server, classify/ingest/mark/enumerate, 픽스처 f1~f4 | f1·f2·f4 정답 경로가 큐 상위 3위 안, 같은 입력 2회 → 같은 큐(골든), f4 크로스 바이너리 경로 존재 | 잠금 동작, pyghidra-mcp 재사용 여부와 근거, MCP 헤더 토큰 가능 여부 |
| M2 | 에이전트 3개(summarize, reason은 실제 / 나머지는 자리), check_types, check, 피드백 루프 | 골든 check 판정표, 틀린 주장 탐지, 요약 캐시 재사용 | 실제 LLM으로 f1·f3 실행 결과 |
| M3 | emulate, stubs | f1 `local_trigger`, f3 `no_trigger`, f2 `local_trigger` | 엔진 선택 근거 |
| M4 | sandbox 전부, prove | 16.1의 사람 PoC 5종 기대 판정 | 샌드박스 구성 검사 결과 |
| M5 | poc_writer, gate, hooks | f1 E2E confirmed(관문 승인만), 훅 우회 테스트(관문 명령 변형 10종, kb 쓰기, 비지시 Agent 호출, 서브에이전트 Bash) 전부 차단 | 훅 입력 필드 프로브 결과 |
| M6 | WebSearch 프로브, dup_checker, recorder, kb 반영, select | 2번째 run에서 summarize 생략 + 관련 기록 주입 확인 | 프로브 결과(동작 안 하면 질문) |
| M7 | evalh, 사례 등록 문서 `docs/eval-cases.md` | 픽스처 전체 리포트 생성 | 리포트 |

각 마일스톤 끝에 `pytest` 전체 결과(통과/실패 수, 건너뛴 마커)를 그대로 보고하고 승인을 기다린다.

---

## 18. 결정 기록

### 18.1 지§14 질문 (2026-12-21 답변)
| Q | 질문 | 결정 |
|---|---|---|
| Q-11 | 개발 환경 | 1장 실측값: Python 3.13(uv), Ghidra 12.2 `/opt/tools/ghidra_12.2_PUBLIC`, JDK 25 |
| Q-08 | 서브에이전트 모델 | (2026-12-23 변경: reason `claude-opus-5-6`, dup_checker `claude-haiku-5-5`) reason만 `claude-sonnet-5-5` effort high, 나머지와 Orchestrator는 OpenCode Go `deepseek-v4.1-flash`, 로컬 라우터 (10.4, D-17) |
| Q-09 | 1차 러너 | x86_64 native, 그 외 qemu-user, 둘 다 gdb 증거 수집 (11.1) |
| Q-12 | 저장소 | `~/projects/coldtrace` 루트, 로컬 git 이력만. 원격 push 보류 |

### 18.2 지시서의 공백 (2026-12-21 답변: 모두 제안대로)
| Q | 공백 | 결정 | 반영 |
|---|---|---|---|
| Q-01 | prove `not_runnable`의 행선지 | `prove → recorder` | E31 |
| Q-02 | gate2 거절의 행선지 | `gate2 → enumerate`, 반영안은 `kb/pending/rejected/` | E32 |
| Q-03 | 미요약 함수 8개 초과 | 안 A: `summarize → summarize` | E30 |
| Q-04 | 스키마 검증 3회 실패 | 경로를 `error`로 기록, `→ enumerate` | E33a~e |
| Q-05 | 대상 실행 파일 모호 | `classify → END(ask_user)`, 사람이 `--target`으로 새 run | E29 |
| Q-06 | 대상 기동 설정 | 작업 디렉토리 `work/<바이너리명>/`, 인자·포트는 poc_writer 판단 + 코드 검증 | 11.7, D-18 |
| Q-07 | `mem_write` 확인 주소 | poc_writer에 `marker.addr` 추가, handoff 주소로 제한 | 6.3, 11.5 |
| Q-10 | MIPS 크로스 컴파일러 | **보류**. 에이전트 완성(M0~M7) 우선 | 16.1 |

### 18.3 이 명세의 구현 결정 (2026-12-21 승인)
D-01 Python 3.13 · D-02 bwrap 샌드박스 · D-03 `coldtrace.toml` · D-04 주소 형식 `<프로그램>!0x…` · D-05 `fn_hash` · D-06 Ghidra 프로젝트 위치·재사용 · D-07 MCP를 HTTP로 · D-08 `input_format` 구조체 · D-09 no_issue/rejected 기록은 gate2 없이 · D-10 pyghidra-mcp 재사용은 M1 스파이크로 확정 · D-11 경로 모양 down/updown · D-12 주장 타입 7개 · D-13 nonce 실행마다 · D-14 관문 TTY 요구 · D-15 훅 단일 진입점 · D-16 픽스처 바이너리 커밋 · D-17 모델 라우팅 · D-18 `launch` · D-19 Orchestrator 세션 분리 · D-20 자유 메모 전달

### 18.4 구현 중 확인해서 보고할 것 (스파이크·프로브)
| 시점 | 항목 | 안 될 때 |
|---|---|---|
| M1 | Ghidra 프로젝트 잠금, 읽기 전용 객체 동작, 디컴파일러 변경 여부 (8.2) | 보고 |
| M1 | pyghidra-mcp를 같은 프로세스에 붙일 수 있는가 (D-10) | 자체 구현 |
| M1 | http MCP 헤더의 환경 변수 치환 (8.1) | loopback만, 보고 후 결정 |
| M2 | frontmatter `effort: high` 반영 (10.1, 10.4) | **확인됨** (`output_config.effort`) |
| M2 | Claude가 아닌 모델 이름이 그대로 요청에 실리는가 (10.4) | **확인됨** |
| M3 | P-code 에뮬레이터 API 선택 (9.6) | **`EmulatorHelper`** |
| M4 | 샌드박스 구성: 중첩 bwrap 안에서 `/snitch_marker` 비가시, bwrap 안 ptrace(gdb), `--tmp-overlay` 쓰기 층, qemu-user gdbstub(유닉스 소켓)·maps·siginfo (11.3) | **확인됨** (테스트 `test_m4_prove.py`가 실행마다 재확인) |
| M5 | 훅 입력에 `agent_type`/`agent_id`가 오는가 (13.1) | **확인됨** (서브에이전트 호출에만 있음) |
| M6 | DeepSeek 요청에서 WebSearch가 URL을 돌려주는가 (10.4) | **안 됨** → dup_checker를 Claude로 (사용자 결정, 현재 Haiku 5.5) |
