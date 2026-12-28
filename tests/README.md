# 회귀 테스트

코드를 고친 뒤에도 **취약한 프로그램은 잡고 안전한 프로그램은 통과시키는지** 확인합니다.

```bash
uv run pytest                                  # 전부. 없는 도구가 필요한 테스트는 이유와 함께 건너뜀
uv run pytest -m "not ghidra and not sandbox and not docker"  # 판정 규칙만. 1초 안에 끝남
uv run pytest -rs                              # 무엇을 왜 건너뛰었는지 보기
```

LLM은 부르지 않습니다. 그래서 `reason`이 결함을 실제로 찾아내는지는 여기서 알 수 없고, 아래 `vh eval`로 봅니다.

| 파일 | 확인하는 것 | 필요한 것 |
|---|---|---|
| `test_judge.py` | 증거를 보고 내리는 최종 판정 | 없음 |
| `test_claims.py` | 주장 대조, 안전하다고 빼는 호출 | 없음 |
| `test_flow.py` | 판정 뒤에 경로가 가는 곳 | 없음 |
| `test_steer.py` | 단계마다 Orchestrator의 판단 뒤에 경로가 가는 곳, 원인 기록, 이전 가설과 증명 보존, 한도 | 없음 |
| `test_gain.py` | 공격자가 얻는 결과 순서, 큰 후보 먼저 알리기, 보인 효과 더 파고들기, 비용 한도 표시, 큐 순서 | 없음 |
| `test_waiting.py` | 답을 기다리는 후보를 두고 계속 분석하기, 모아서 답하기, 추가 경로의 순서와 한도 | 없음 |
| `test_repro.py` | 재현 기록에서 인정하는 것 | 없음 |
| `test_repro_effects.py` | 죽지 않는 결함의 재현: 보호 대상의 변경, 비밀값 유출 | 없음. 일부는 bubblewrap, strace, root가 아닌 사용자 |
| `test_agent_inputs.py` | 공개 취약점 조회, 형식 규칙, 거절된 출력의 재사용 | 없음. valgrind와 gef 확인만 `work/_lab_tools`와 샌드박스 |
| `test_origins.py` | 값의 출처를 따라가는 양에 끝이 있는지 | 없음 |
| `test_cases.py` | 평가 사례의 형식 | 없음 |
| `test_ghidra.py` | 실제 바이너리의 경로, 주장, 에뮬레이션 | Ghidra |
| `test_lookups.py` | `reason`이 Ghidra에 묻는 조회, 이어 읽기, 조회 기록 | 일부는 Ghidra |
| `test_prove.py` | 직접 쓴 PoC의 샌드박스 판정 | bubblewrap 0.11, gdb, root가 아닌 사용자. 같은 사례를 Docker로도 돌리며, 이때는 Docker와 PoC 이미지 |
| `test_scene.py` | 시나리오 환경에 넣을 수 있는 것, 빼낸 값을 써야 인정하는 판정, Dockerfile로 만든 환경 | 규칙 시험은 없음. 컨테이너 시험은 Docker와 PoC 이미지. `network` 표시가 있는 것은 Docker Hub와 Ubuntu 저장소 |
| `test_leftovers.py` | 분석 뒤에 vh가 만든 Docker 이미지, 컨테이너, 네트워크만 지워지는지 | 규칙 시험은 없음. 나머지는 Docker와 PoC 이미지, Docker Hub |

## 예제 프로그램

`fixtures/src`의 소스 하나에서 두 벌을 만듭니다. `_safe`는 검사 코드만 더한 것이라, 두 벌의 판정이 다르면 그 차이는 검사를 알아본 결과입니다.

| 프로그램 | 결함 | 취약한 쪽 | `_safe` |
|---|---|---|---|
| `stack_copy` | 스택 넘침 (CWE-121) | `local_trigger`, `danger_possible` | `no_trigger`, `failed` |
| `cmd_env` | 명령 주입 (CWE-78) | `local_trigger`, `confirmed` | `no_trigger`, `failed` |
| `heap_copy` | 힙 넘침 (CWE-122) | `local_trigger`, `danger_possible` | `no_trigger`, `failed` |
| `null_read` | NULL 읽기 (CWE-476) | `crash_only` | |
| `upload` | 파일을 쓸 뿐 명령은 실행하지 않음 | `confirmed`가 되면 안 됨 | |
| `leak_read` | 버퍼 밖 읽기로 남의 비밀번호 유출 (CWE-125) | `confirmed` | `_fixed`: `failed` |
| `file_get` | 경로 탈출로 비밀키 읽기 (CWE-22). 설정 파일과 상대 서버가 있어야 시작 | `confirmed` | `_fixed`: `failed` |
| `open_store` | 범위 밖 읽기 (CWE-125). 이름을 아는 누구나 값을 읽을 수 있는 저장소 | `goal`은 정상 사용으로도 얻으므로 `failed`, `mem_read`는 `confirmed` | `_fixed`: `failed` |
| `root_get` | `file_get`과 같은 결함. root로만 시작하고 기본 시스템에 없는 라이브러리가 필요 | `confirmed` (Dockerfile로 만든 환경에서) | `_fixed`: `failed` |
| `run_as` | 부른 사람의 PATH로 도우미를 찾는 setuid root 프로그램 (CWE-426) | `rights`와 `goal`로 `confirmed` | `_fixed`: `failed` |
| `tidy` | root가 돌리는 정리 작업이 링크를 따라감 (CWE-59) | `change`로 `confirmed` | `_fixed`: `failed` |

`leak_read`부터는 PoC 단계만 시험하므로 평가 사례가 없고, 고친 쪽 이름이 `_fixed`입니다.

바이너리도 커밋합니다. 다시 빌드하면 주소가 바뀌어 `eval/cases`의 주소와 어긋날 수 있기 때문입니다. 소스를 고치면 `make -C tests/fixtures` 뒤에 사례의 주소도 고치세요. 어긋난 주소는 `test_ghidra.py`가 알려 줍니다.

## 실제 실행 채점 (`vh eval`)

`eval/cases`에는 위의 짝 세 개가 사례 여섯 개로 들어 있습니다. `cve_`로 시작하는 사례는 실제 프로그램의 공개된 CVE이고, 바이너리를 따로 받아야 합니다(`eval/cve/README.md`). 채점기는 분석을 시작하지 않고 이미 있는 run만 읽으므로 먼저 분석을 돌립니다.

```bash
bin/coldtrace tests/fixtures/bin/stack_copy   # 끝까지 진행
uv run vh eval
```

안전한 사례는 `reason`이 `no_issue`를 내거나, 가설을 냈더라도 `emulate`까지에서 걸러지면 통과입니다. 이름과 `_safe`가 바이너리에 보이므로 LLM의 실력을 재는 시험으로는 쓸 수 없고, 고치기 전과 후를 비교하는 데 씁니다.
