"""Runs inside the lab as its first process: takes one command per line from vh, answers with one line. Standard library.

It stays alive between commands, and with it everything they left behind: servers, tmux sessions, files anywhere.
"""
import json
import os
import signal
import subprocess

commands, answers = os.fdopen(os.dup(0), "r"), os.fdopen(os.dup(1), "w")
null = os.open("/dev/null", os.O_RDWR)
os.dup2(null, 0)
os.dup2(null, 1)
for line in commands:
    j = json.loads(line)
    path = "/tmp/.vh-output"
    with open(path, "wb") as f:
        p = subprocess.Popen(["/usr/bin/bash", "-c", j["command"]], stdin=subprocess.DEVNULL, stdout=f, stderr=f,
                             cwd="/lab", env=j["env"], start_new_session=True)
    try:
        code = p.wait(j["timeout_s"])
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
        p.wait()
        code = None
    with open(path, "rb") as f:
        size, cap = f.seek(0, 2), j["max_out"]
        f.seek(0)
        if size <= cap:
            text = f.read().decode("utf-8", "replace")
        else:
            head = f.read(cap // 2).decode("utf-8", "replace")
            f.seek(size - cap // 2)
            tail = f.read(cap // 2).decode("utf-8", "replace")
            text = f"{head}\n... [{size - cap} bytes left out] ...\n{tail}"
    os.unlink(path)
    answers.write(json.dumps({"exit": code, "output": text}) + "\n")
    answers.flush()
