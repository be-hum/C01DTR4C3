"""Runs inside the outer sandbox (SPEC 11.4). Standard library only. Starts the target under gdb, waits for it,
runs the PoC in the inner sandbox, collects what happened into /job/result/result.json. Judges nothing.

Layout inside the outer sandbox: /target (rootfs + throwaway write layer), /snitch_marker (target side only),
/snitch/{driver,gdbscript}.py, /job/job.json, /job/poc (ro), /job/out (PoC output, rw), /job/result (rw).
With job["poc_by"] == "host" (vh/sandbox/docker.py) the PoC, and the peers and the victim of a scenario, run in containers of
their own: the driver asks for each with a file in /job/result and waits; the host adds what it saw of them to the result.
"""
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import traceback

JOB = "/job/job.json"
RESULT = "/job/result"
MARKER_DIR = "/snitch_marker"
GDB_OUT = "/tmp/gdb_result.json"
GDB_EVENTS = "/tmp/gdb_events.jsonl"
GDB_LOADED = "/tmp/gdb_loaded.jsonl"
QEMU_EXECS = "/tmp/qemu_execs.log"
T_OUT, T_ERR = "/tmp/target.out", "/tmp/target.err"
INPUT_PATH, STDIN_PATH = "/tmp/snitch_input.bin", "/tmp/snitch_stdin.bin"
MAX_POC_FILE = 1 << 20
ROOT_LINKS = (("usr/bin", "/bin"), ("usr/lib", "/lib"), ("usr/lib64", "/lib64"), ("usr/sbin", "/sbin"))


def inner_argv(env):
    """The PoC's sandbox: shares the network namespace only. No /target, no /snitch_marker, no /job/result."""
    a = ["bwrap", "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup-try",
         "--die-with-parent", "--new-session", "--ro-bind", "/usr", "/usr"]
    for src, dst in ROOT_LINKS:
        a += ["--symlink", src, dst]
    a += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--ro-bind", "/job/poc", "/poc",
          "--bind", "/job/out", "/out", "--chdir", "/tmp", "--clearenv"]
    for k in sorted(env):
        a += ["--setenv", k, env[k]]
    return a + ["--"]


def tail(path, n=4000):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - n))
            return f.read().decode("utf-8", "replace")
    except OSError:
        return ""


def read_out_file(name):
    """PoC output, read without following links the PoC may have planted."""
    try:
        fd = os.open(os.path.join("/job/out", name), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        return f.read(MAX_POC_FILE + 1)


def listening_ports():
    ports = set()
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(name) as f:
                lines = f.read().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            p = line.split()
            if len(p) > 3 and p[3] == "0A":
                ports.add(int(p[1].rsplit(":", 1)[1], 16))
    return sorted(ports)


def kill_group(proc):
    if proc is None or proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        pass
    try:
        proc.wait(5)
    except subprocess.TimeoutExpired:
        pass


def qemu_commands(path, qemu):
    """Programs started under qemu-user, where gdb does not see them: read from strace's record."""
    out = []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return out
    for line in lines:
        m = re.search(r'execve\("((?:[^"\\]|\\.)*)", \[(.*)\]', line)
        if m and m[1] != qemu and line.endswith(("= 0", "<unfinished ...>")):
            out.append({"exec": m[1], "argv": re.findall(r'"((?:[^"\\]|\\.)*)"', m[2])})
    return out


class Driver:
    def __init__(self, job):
        self.j = job
        self.r: dict = {"errors": [], "timeline": [], "poc_violations": []}
        self.t0 = time.monotonic()
        self.gdb = self.qemu = None
        self.argv = list(job["argv"])
        self.env = dict(job["env"])
        self.stdin = "/dev/null"

    def mark(self, what):
        self.r["timeline"].append([round(time.monotonic() - self.t0, 3), what])

    # -- PoC ------------------------------------------------------------------------------------------------------
    def poc_env(self):
        e = {"PATH": "/usr/bin:/bin", "HOME": "/tmp", "PYTHONDONTWRITEBYTECODE": "1"}
        e.update(self.j["poc_env"])
        return e

    def config_check(self):
        if self.j.get("poc_by") == "host":
            return  # the host looks at the PoC's container itself
        argv = inner_argv(self.poc_env())
        p = subprocess.run(argv + ["/usr/bin/python3", "-I", "-c",
                                   "import os,sys;sys.stdout.write(repr(os.path.exists('/snitch_marker')))"],
                           capture_output=True, text=True, timeout=30)
        if p.returncode != 0:
            raise OSError("inner sandbox failed: " + p.stderr[-500:])
        self.r["config_check"] = {"inner_sees_marker": p.stdout.strip() != "False",
                                  "inner_binds_marker": any(MARKER_DIR in a for a in argv),
                                  "inner_argv": argv}

    def ask_host(self, what):
        open(os.path.join(RESULT, what + ".wanted"), "w").close()
        done = os.path.join(RESULT, what + ".done")
        # starting the container takes time of its own, on top of what the code in it may use
        if not self.wait_for(lambda: os.path.exists(done), self.j["run_timeout_s"] + 60):
            raise OSError("the host did not run: " + what)
        with open(done) as f:
            return json.load(f)

    def run_poc(self):
        self.mark("poc start")
        if self.j.get("poc_by") == "host":
            self.ask_host("poc")
            self.mark("poc end")
            return
        cmd = inner_argv(self.poc_env()) + ["/usr/bin/python3", "-I", "/poc/poc.py"]
        res: dict = {"timeout": False}
        try:
            p = subprocess.run(cmd, capture_output=True, timeout=self.j["run_timeout_s"])
            res.update(exit=p.returncode, stdout_tail=p.stdout[-2000:].decode("utf-8", "replace"),
                       stderr_tail=p.stderr[-2000:].decode("utf-8", "replace"))
        except subprocess.TimeoutExpired as e:
            res.update(timeout=True, exit=None,
                       stderr_tail=(e.stderr or b"")[-2000:].decode("utf-8", "replace"))
        self.r["poc"] = res
        self.mark("poc end")

    def apply_poc_files(self):
        """argv/env/file/stdin channels: fold what the PoC wrote into the target's launch (SPEC 11.3)."""
        raw = read_out_file("env.json")
        if raw is not None:
            env = json.loads(raw)
            if not isinstance(env, dict) or not all(isinstance(v, str) for v in env.values()):
                self.r["poc_violations"].append("env.json must be an object of strings")
            else:
                prefixes = (*self.j["forbidden_env_prefix"], "SNITCH_")
                bad = [k for k in env if k in self.j["forbidden_env"] or k.startswith(prefixes)]
                if bad:
                    self.r["poc_violations"].append("env.json sets forbidden variables: " + ", ".join(sorted(bad)))
                else:
                    self.env.update(env)
        raw = read_out_file("argv.json")
        if raw is not None:
            extra = json.loads(raw)
            if not isinstance(extra, list) or not all(isinstance(a, str) for a in extra):
                self.r["poc_violations"].append("argv.json must be a list of strings")
            else:
                self.argv += extra
        raw = read_out_file("input.bin")
        if raw is not None:
            with open(INPUT_PATH, "wb") as f:
                f.write(raw[:MAX_POC_FILE])
            if any("@@" in a for a in self.argv):
                self.argv = [a.replace("@@", INPUT_PATH) for a in self.argv]
            else:
                self.argv.append(INPUT_PATH)
        raw = read_out_file("stdin.bin")
        if raw is not None:
            with open(STDIN_PATH, "wb") as f:
                f.write(raw[:MAX_POC_FILE])
            self.stdin = STDIN_PATH

    # -- target ---------------------------------------------------------------------------------------------------
    def start_target(self):
        j = self.j
        if not os.path.exists(self.argv[0]):
            self.r["launch_error"] = {"reason": "no_such_file", "argv0": self.argv[0]}
            return False
        gj = {"mode": j["mode"], "argv": self.argv, "env": self.env, "cwd": j["cwd"], "stdin": self.stdin,
              "stdout": T_OUT, "stderr": T_ERR, "sock": "/tmp/gdb.sock", "bits": j["bits"], "endian": j["endian"],
              "watch": j.get("watch"), "out": GDB_OUT, "events": GDB_EVENTS, "loaded": GDB_LOADED, "sysroot": j.get("sysroot", "/"),
              "aslr": j.get("aslr", False)}
        with open("/tmp/gdbjob.json", "w") as f:
            json.dump(gj, f)
        genv = {"PATH": "/usr/bin:/bin", "HOME": "/tmp", "SNITCH_GDB_JOB": "/tmp/gdbjob.json", **j.get("gdb_env", {})}
        if j["mode"] == "qemu-user":
            with open(self.stdin, "rb") as si, open(T_OUT, "wb") as so, open(T_ERR, "wb") as se:
                trace = [j["strace"], "-f", "-qq", "-s", "65536", "-e", "trace=execve", "-e", "signal=none",
                         "-o", QEMU_EXECS] if j.get("strace") else []
                self.qemu = subprocess.Popen(["setarch", "-R", *trace, j["qemu"], "-g", "/tmp/gdb.sock", "-L", j["qemu_L"]]
                                             + self.argv, env=self.env, cwd=j["cwd"], stdin=si, stdout=so,
                                             stderr=se, start_new_session=True)
            qemu = self.qemu
            if not self.wait_for(lambda: os.path.exists("/tmp/gdb.sock") or qemu.poll() is not None, 10):
                raise OSError("qemu gdbstub did not come up")
            if qemu.poll() is not None:
                raise OSError("qemu exited at start: " + tail(T_ERR, 500))
        with open("/tmp/gdb.log", "wb") as log:
            gdb = self.gdb = subprocess.Popen([*(j["gdb"] if isinstance(j["gdb"], list) else [j["gdb"]]), "-nx", "-nh", "-batch", "-q", "-x", "/snitch/gdbscript.py"],
                                              env=genv, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                              start_new_session=True)
        ok = self.wait_for(lambda: os.path.exists(GDB_OUT + ".started") or os.path.exists(GDB_OUT)
                           or gdb.poll() is not None, j["boot_timeout_s"])
        if os.path.exists(GDB_OUT) and not os.path.exists(GDB_OUT + ".started"):
            with open(GDB_OUT) as f:
                err = json.load(f).get("error", "")
            raise OSError("gdb setup failed: " + err)
        if not ok or not os.path.exists(GDB_OUT + ".started"):
            raise OSError("gdb did not start the target: " + tail("/tmp/gdb.log", 800))
        self.mark("target started")
        return True

    def wait_for(self, cond, timeout):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if cond():
                return True
            time.sleep(0.05)
        return cond()

    def target_done(self):
        return os.path.exists(GDB_OUT) or (self.gdb is not None and self.gdb.poll() is not None)

    def wait_ready(self):
        j = self.j
        if j["ready"] == "delay":
            time.sleep(j["ready_delay_s"])
            ok = not self.target_done()
        else:
            ok = self.wait_for(lambda: self.target_done() or j["port"] in listening_ports(), j["boot_timeout_s"])
            ok = ok and not self.target_done()
        self.r["ready"] = {"ok": ok, "open_ports": listening_ports()}
        if not ok:
            reason = "exited_before_ready" if self.target_done() else "port_not_open"
            self.r["launch_error"] = {"reason": reason, "port": j.get("port"), "open_ports": listening_ports()}
        self.mark("ready" if ok else "not ready")
        return ok

    def note_maps(self):
        """Where the target's memory lies, its forked processes included. Only for a PoC that has to name an address in it."""
        if not self.j.get("aslr"):
            return
        own, seen = os.path.realpath(self.argv[0]), {tuple(m) for m in self.r.get("maps", [])}
        for pid in filter(str.isdigit, os.listdir("/proc")):
            try:
                if os.path.realpath("/proc/%s/exe" % pid) != own:
                    continue
                with open("/proc/%s/maps" % pid) as f:
                    for line in f:
                        p = line.split(None, 5)
                        a, b = p[0].split("-")
                        seen.add((int(a, 16), int(b, 16), p[1], p[5].strip() if len(p) > 5 else ""))
            except OSError:
                continue
        self.r["maps"] = sorted(seen)

    def finish_target(self, timeout):
        done = self.wait_for(self.target_done, timeout)
        self.note_maps()
        gdb = self.gdb
        if gdb is not None and gdb.poll() is None and os.path.exists(GDB_OUT):
            self.wait_for(lambda: gdb.poll() is not None, 3)
        self.r["still_running"] = not done
        for p in (self.gdb, self.qemu):
            kill_group(p)
        self.mark("target collected")

    # -- scenario -------------------------------------------------------------------------------------------------
    def check_programs(self):
        """The scenario may change anything around the target, but the target itself is the one that was analysed."""
        for path, want in sorted((self.j.get("programs") or {}).items()):
            with open(path, "rb") as f:
                if hashlib.sha256(f.read()).hexdigest() != want:
                    raise OSError("the target's program is not the analysed one: " + path)

    def start_peers(self):
        if not self.j.get("peers"):
            return True
        self.ask_host("peers")
        missing = []
        for p in self.j["peers"]["ports"]:
            if not self.wait_for(lambda p=p: p in listening_ports(), self.j["boot_timeout_s"]):
                missing.append(p)
        if self.j["peers"]["settle"]:
            time.sleep(1)  # one without a TCP port: nothing to wait for
        if missing:
            self.r["launch_error"] = {"reason": "peer_port_not_open", "ports": missing, "open_ports": listening_ports()}
        self.mark("peers ready")
        return not missing

    def run_victim(self):
        """Normal use by someone else, before the attack. The target has to survive it."""
        if not self.j.get("victim"):
            return True
        got = self.ask_host("victim")
        if not got.get("ok"):
            self.r["launch_error"] = {"reason": "victim_failed", "open_ports": listening_ports()}
        elif self.target_done():
            self.r["launch_error"] = {"reason": "target_ended_during_normal_use", "open_ports": listening_ports()}
        self.mark("victim ready")
        return "launch_error" not in self.r

    def changed(self):
        """The guarded places of the scenario in which this execution's nonce stands now, as content or as a name."""
        nonce, hits = self.j["poc_env"]["SNITCH_NONCE"], []
        for top in self.j.get("guarded") or []:
            found = [(os.path.dirname(top), [], [os.path.basename(top)])] if not os.path.isdir(top) or os.path.islink(top) else os.walk(top)
            for n, (d, dirs, names) in enumerate(found):
                if n > 2000 or len(hits) >= 20:
                    break
                for name in [*dirs, *names]:
                    p, text = os.path.join(d, name), b""
                    try:
                        if not os.path.islink(p) and os.path.isfile(p):
                            with open(p, "rb") as f:
                                text = f.read(16 << 20)
                    except OSError:
                        pass
                    if nonce in name or nonce.encode() in text:
                        hits.append(p)
        return hits

    # -- main -----------------------------------------------------------------------------------------------------
    def run(self):
        j = self.j
        self.config_check()
        self.check_programs()
        self.r["marker_dir_empty_before"] = os.listdir(MARKER_DIR) == []
        if j["channel"] != "tcp":
            self.run_poc()
            self.apply_poc_files()
        self.r["launch"] = {"argv": self.argv, "env_keys": sorted(self.env), "stdin": self.stdin}
        if not self.start_peers() or not self.start_target():
            return
        if j["channel"] == "tcp":
            if not self.wait_ready() or not self.run_victim():
                self.finish_target(0)
                return
            self.note_maps()  # it may not live to the end
            self.run_poc()
            self.finish_target(j["settle_s"])
        else:
            self.finish_target(j["run_timeout_s"])

    def collect(self):
        try:
            with open(GDB_OUT) as f:
                self.r["target"] = json.load(f)
        except (OSError, ValueError):
            self.r["target"] = {"event": "running" if self.r.get("still_running") else "unknown"}
        hits = []
        if os.path.exists(GDB_EVENTS):
            with open(GDB_EVENTS) as f:
                hits = [json.loads(line) for line in f if line.strip()]
        self.r["mem_hits"] = [h for h in hits if "exec" not in h]
        if os.path.exists(GDB_LOADED):  # every program file and library that ran, under its name and its real place
            with open(GDB_LOADED) as f:
                names = {json.loads(line) for line in f if line.strip()}
            self.r["loaded"] = sorted(names | {os.path.realpath(n) for n in names})
        own = os.path.realpath(self.argv[0])  # the target starting itself again is not a command
        self.r["commands"] = [h for h in hits + qemu_commands(QEMU_EXECS, self.j.get("qemu"))
                              if "exec" in h and h["exec"] != own][:200]
        self.r["changed"] = self.changed()
        self.r["marker_files_driver"] = sorted(os.listdir(MARKER_DIR))
        self.r["stdout_tail"] = tail(T_OUT)
        if os.path.exists(T_OUT):  # all of it, for values the target gives away there
            with open(T_OUT, "rb") as f, open(os.path.join(RESULT, "target.out"), "wb") as g:
                g.write(f.read(MAX_POC_FILE))
        self.r["stderr_tail"] = tail(T_ERR)
        self.r["duration"] = round(time.monotonic() - self.t0, 3)
        for name in ("/tmp/gdb.log",):
            if os.path.exists(name):
                shutil.copy(name, os.path.join(RESULT, os.path.basename(name)))


def main(kind=Driver):
    with open(JOB) as f:
        job = json.load(f)
    d = kind(job)
    try:
        d.run()
    except Exception as e:  # noqa: BLE001 - everything unexpected is an environment error, reported, not hidden
        d.r["env_error"] = f"{type(e).__name__}: {e}"
        d.r["traceback"] = traceback.format_exc()[-2000:]
        for p in (d.gdb, d.qemu):
            kill_group(p)
    try:
        d.collect()
    except Exception as e:  # noqa: BLE001
        d.r.setdefault("env_error", f"collect: {e}")
    with open(os.path.join(RESULT, "result.json.tmp"), "w") as f:
        json.dump(d.r, f, sort_keys=True, indent=1)
    os.replace(os.path.join(RESULT, "result.json.tmp"), os.path.join(RESULT, "result.json"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
