"""Runs inside the target's container instead of driver.py when the attacker has an account on the target's system (SPEC 11.13).

It is root there: it gives the target the rights the scenario names, starts it (or lets the attacker start it), and runs the PoC as
the attacker's ordinary user. Nothing is traced, because tracing takes the added rights away from a program and slows down races.
What counts is what the kernel says: who is at the other end of the door, and what stands in files only this program reads.
"""
import grp
import os
import pwd
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

sys.path.insert(0, "/snitch")
import driver  # noqa: E402

ROOM = "/snitch_run"  # root only
DOOR = "/snitch_door/door"
driver.T_OUT, driver.T_ERR = ROOM + "/target.out", ROOM + "/target.err"
driver.GDB_OUT = driver.GDB_EVENTS = driver.GDB_LOADED = driver.QEMU_EXECS = ROOM + "/none"
OUT_FILES = ("secret", "goal", "talk")
FIRST_LOOK_S = 5


def read_plain(path, limit=driver.MAX_POC_FILE):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        try:
            return f.read(limit)
        except OSError:
            return None


class Local(driver.Driver):
    def __init__(self, job):
        super().__init__(job)
        self.l = job["local"]
        self.proc = None
        self.r.update(door=[], loaded=set())
        me = pwd.getpwnam(self.l["user"])
        self.attacker = {"user": me.pw_uid, "group": me.pw_gid, "extra_groups": os.getgrouplist(me.pw_name, me.pw_gid)}
        self.home = me.pw_dir if os.path.isdir(me.pw_dir) else "/tmp"
        self.owner = {"user": self.l["uid"], "group": self.l["gid"], "extra_groups": self.groups(self.l["uid"], self.l["gid"])}

    @staticmethod
    def groups(uid, gid):
        try:
            return os.getgrouplist(pwd.getpwuid(uid).pw_name, gid)
        except KeyError:
            return [gid]

    def target_done(self):
        return self.proc is not None and self.proc.poll() is not None

    # -- setting up -----------------------------------------------------------------------------------------------
    def install(self):
        """The target's owner and mode in a real installation. Without the target nobody can start it."""
        exe, how = self.argv[0], self.l.get("install")
        if self.l["absent"]:
            os.chmod(exe, 0)
        elif how:
            try:
                uid, gid = pwd.getpwnam(how["owner"]).pw_uid, grp.getgrnam(how.get("group", "root")).gr_gid
            except KeyError as e:
                self.r["launch_error"] = {"reason": "no_such_account", "detail": str(e)}
                return
            os.chown(exe, uid, gid)
            os.chmod(exe, int(how["mode"], 8))

    def libraries(self):
        """What the target loads in this environment, as its own loader finds it."""
        try:
            with open(self.argv[0], "rb") as f:
                loader = re.search(rb"/[\w./-]*ld-(?:linux|musl)[\w.-]*", f.read(1 << 16))
            if not loader:
                return
            p = subprocess.run([loader[0].decode(), "--list", self.argv[0]], env=self.env, capture_output=True, timeout=20)
            self.r["loaded"].update(re.findall(r"(/\S+) \(0x", p.stdout.decode("utf-8", "replace")))
        except (OSError, subprocess.TimeoutExpired):
            pass

    def note_loaded(self):
        """Also what it loads later on, as long as it runs."""
        try:
            with open("/proc/%d/maps" % self.proc.pid) as f:
                self.r["loaded"].update(p[5].strip() for p in (x.split(None, 5) for x in f) if len(p) > 5 and p[5].startswith("/"))
        except (OSError, AttributeError):
            pass

    def attacker_sees(self):
        """Can the PoC's account look into what belongs to vh?"""
        look = "import os,sys;sys.exit(any(os.access(p,m) for p,m in (('/job/job.json',4),('/job/result',7),('%s',5))))" % ROOM
        return subprocess.run([*self.l["python"], "-c", look], env={}, **self.attacker).returncode != 0

    # -- the door -------------------------------------------------------------------------------------------------
    def open_door(self):
        """Whoever connects and says this run's nonce is on record with the user and group the kernel gives for it."""
        os.mkdir(os.path.dirname(DOOR), 0o755)
        self.door = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.door.bind(DOOR)
        os.chmod(DOOR, 0o777)
        self.door.listen(50)
        threading.Thread(target=self.watch_door, daemon=True).start()

    def watch_door(self):
        while True:
            c, _ = self.door.accept()
            threading.Thread(target=self.visitor, args=(c,), daemon=True).start()

    def visitor(self, c):
        with c:
            try:
                c.settimeout(5)
                pid, uid, gid = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                try:
                    who = {"exec": os.path.realpath("/proc/%d/exe" % pid)}
                    with open("/proc/%d/cmdline" % pid, "rb") as f:
                        who["argv"] = f.read(4000).rstrip(b"\0").decode("utf-8", "replace").split("\0")
                except OSError:
                    who = {"exec": "", "argv": []}
                said = c.recv(100).decode("ascii", "replace").strip()
                if said == self.j["poc_env"]["SNITCH_NONCE"] and len(self.r["door"]) < 50:
                    self.r["door"].append({**who, "uid": uid, "gid": gid})
                c.sendall(b"uid=%d gid=%d\n" % (uid, gid))
            except OSError:
                pass

    # -- running --------------------------------------------------------------------------------------------------
    def start(self, who, out=None):
        """One start of the target, by the user it belongs to or by the attacker."""
        name = self.l.get("stdin")
        with open(name or "/dev/null", "rb") as si, open(out or driver.T_OUT, "ab") as so, open(driver.T_ERR, "ab") as se:
            self.proc = subprocess.Popen(self.argv, env=self.env, cwd=self.j["cwd"], stdin=si, stdout=so, stderr=se, start_new_session=True, **who)
        self.note_loaded()

    def start_poc(self):
        env = {**self.poc_env(), "HOME": self.home, "USER": self.l["user"], "SNITCH_DOOR": DOOR}
        self.say = [open(ROOM + "/poc." + x, "wb+") for x in ("out", "err")]
        return subprocess.Popen([*self.l["python"], "/poc/poc.py"], env=env, cwd=self.home, stdin=subprocess.DEVNULL,
                                stdout=self.say[0], stderr=self.say[1], start_new_session=True, **self.attacker)

    def end_poc(self, p, end):
        res = {"timeout": False}
        try:
            res["exit"] = p.wait(max(0.1, end - time.monotonic()))
        except subprocess.TimeoutExpired:
            res.update(timeout=True, exit=None)
        driver.kill_group(p)
        for f, k in zip(self.say, ("stdout_tail", "stderr_tail")):
            f.seek(0)
            res[k] = f.read()[-2000:].decode("utf-8", "replace")
        self.r["poc"] = res
        self.mark("poc end")

    def meanwhile(self, p, end):
        """Someone with more rights runs the target while the attacker is there. The attacker says when it may begin."""
        self.wait_for(lambda: p.poll() is not None or os.path.lexists("/out/ready"), end - time.monotonic())
        for _ in range(0 if self.l["absent"] else self.l.get("times", 1)):
            if time.monotonic() > end:
                break
            self.start(self.owner, self.l.get("stdout"))
            self.wait_for(self.target_done, end - time.monotonic())
            self.note_loaded()
        self.mark("target ran")
        try:
            os.close(os.open("/out/done", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644))  # never through a link
        except OSError:
            pass

    def run(self):
        j, how = self.j, self.l["start"]
        os.mkdir(ROOM, 0o700)
        for name in (driver.T_OUT, driver.T_ERR):
            open(name, "wb").close()
        self.check_programs()
        self.r["marker_dir_empty_before"] = True
        self.r["launch"] = {"argv": self.argv, "env_keys": sorted(self.env), "stdin": self.l.get("stdin") or "/dev/null"}
        self.libraries()
        self.install()
        self.r["config_check"] = {"inner_sees_marker": self.attacker_sees(), "inner_binds_marker": False}
        if self.r.get("launch_error"):
            return
        self.open_door()
        if not self.start_peers():
            return
        if how == "service" and not self.l["absent"]:
            self.start(self.owner)
            if not self.wait_ready() or not self.run_victim():
                return
        if self.l["first_look"] and how != "service":  # does it run here at all?
            if self.l.get("stdin") and not os.path.exists(self.l["stdin"]):
                self.r["launch_error"] = {"reason": "no_such_file", "file": self.l["stdin"]}
                return
            self.start(self.attacker if how == "attacker" else self.owner, self.l.get("stdout"))
            self.wait_for(self.target_done, FIRST_LOOK_S)
            self.note_loaded()
            if self.proc.poll() in (126, 127):
                self.r["launch_error"] = {"reason": "target_does_not_start", "exit": self.proc.poll()}
            return
        end = time.monotonic() + j["run_timeout_s"]
        self.mark("poc start")
        p = self.start_poc()
        if how == "meanwhile":
            self.meanwhile(p, end)
        self.end_poc(p, end)
        self.wait_for(lambda: any(d["uid"] != self.attacker["user"] for d in self.r["door"]), 1 if self.l["absent"] else j["settle_s"])

    def finish(self):
        self.note_loaded()
        code = self.proc.poll() if self.proc is not None else None
        self.r["still_running"] = self.proc is not None and code is None
        if code is not None and code < 0:
            self.r["target"] = {"event": "signal", "crash": {"signal": signal.Signals(-code).name}}
        else:
            self.r["target"] = {"event": "exited" if code is not None else "running", "code": code}
        driver.kill_group(self.proc)

    def collect(self):
        self.finish()
        self.r["loaded"] = sorted(self.r["loaded"] | {os.path.realpath(x) for x in self.r["loaded"]})
        self.r["changed"] = self.changed()
        self.r["attacker"] = {"uid": self.attacker["user"], "gid": self.attacker["group"]}
        self.r["stdout_tail"], self.r["stderr_tail"] = driver.tail(driver.T_OUT), driver.tail(driver.T_ERR)
        self.r["duration"] = round(time.monotonic() - self.t0, 3)
        for name in OUT_FILES:
            data = read_plain("/out/" + name)
            if data is not None:
                with open(os.path.join(driver.RESULT, "out." + name), "wb") as f:
                    f.write(data)


if __name__ == "__main__":
    sys.exit(driver.main(Local))
