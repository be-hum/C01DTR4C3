"""What code puts into an agent's input: published vulnerabilities, the format rules, and what to do after a refusal."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from vh.graph.state import Layout
from vh.jsonio import write_json
from vh.lab import box
from vh.nodes import bundles
from vh.nodes.dup_rules import fetch_refusal
from vh.nodes.poc_rules import channel_rules
from vh.sandbox.base import FORBIDDEN_ENV_PREFIX

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "infra"))
KNOWN = {"ok": True, "left_out": 0, "known": [
    {"id": "CVE-2020-1", "url": "https://osv.dev/vulnerability/CVE-2020-1", "text": "t", "refs": ["https://example.org/r"]}]}


def published(tmp_path: Path, monkeypatch, product: str | None, strings: list[str] | tuple[str, ...] = (), answer: str = json.dumps(KNOWN)):
    layout, asked = Layout(tmp_path), []
    monkeypatch.setattr(bundles.subprocess, "run",
                        lambda cmd, **k: asked.append(cmd[3:]) or subprocess.CompletedProcess(cmd, 0, answer, ""))
    write_json(layout.run_dir("r1") / "program.json", {"strings": [{"value": s} for s in strings]})
    out = layout.run_dir("r1") / "p0001/dup_checker/a1/out.json"
    r = bundles.published(layout, {"run_id": "r1"}, {"product": product, "version": "2.10"}, out)
    return r, asked, out.parent / "tool_log.jsonl"


def test_osv_is_asked_by_name_and_the_programs_own_repository(tmp_path, monkeypatch):
    r, asked, log = published(tmp_path, monkeypatch, "acmed", [
        "see https://github.com/acme/acmed/issues", "https://github.com/acme/acmed.git", "https://github.com/other/lib/x"])
    assert asked == [["acmed", "2.10", "https://github.com/acme/acmed"]] and r == KNOWN
    for u in ("https://osv.dev/vulnerability/CVE-2020-1", "https://example.org/r"):  # may be opened and cited
        assert fetch_refusal(u, log) is None


@pytest.mark.parametrize("product", [None, "-x", "a b"])
def test_osv_is_not_asked_without_a_product_name(tmp_path, monkeypatch, product):
    r, asked, log = published(tmp_path, monkeypatch, product)
    assert not r["ok"] and asked == [] and not log.exists()


def test_a_failed_lookup_stops_nothing(tmp_path, monkeypatch):
    r, _, log = published(tmp_path, monkeypatch, "acmed", answer="")
    assert not r["ok"] and not log.exists()


@pytest.mark.parametrize("dup, asked", [({"search": "off", "osv": True}, False), ({"search": "names", "osv": False}, False),
                                        ({"search": "names"}, True)])
def test_osv_follows_the_search_setting(tmp_path, monkeypatch, cfg, dup, asked):
    monkeypatch.setattr(bundles, "published", lambda *a: KNOWN)
    s = {"run_id": "r1", "current": {"path_id": "p0001", "path": {}}, "target": {"product": "acmed", "programs": [{"id": "acmed"}]}}
    task = bundles._task(Layout(tmp_path), s, "dup_checker", {**cfg, "dup": dup}, tmp_path / "out.json")
    assert ("published" in task) is asked


def test_osv_entries_are_merged_per_cve():
    import osv_lookup

    got = osv_lookup.merge([{"id": "CVE-2019-9999", "details": "a"}, {"id": "GHSA-x", "aliases": ["CVE-2020-1000"], "summary": "b"},
                            {"id": "DEBIAN-CVE-2019-9999"}, {"id": "CVE-2021-3333", "withdrawn": "2022"}])
    assert [x["id"] for x in got] == ["CVE-2020-1000", "CVE-2019-9999"]


def test_channel_rules_say_what_vh_refuses_and_when_it_stops():
    text = channel_rules({"run_timeout_s": 17})
    assert "17 seconds" in text and "SNITCH_NONCE" in text and "SNITCH_PC" in text
    assert all(p.rstrip("_") in text for p in (*FORBIDDEN_ENV_PREFIX, "LD_", "SNITCH_"))


def test_poc_writer_is_told_how_to_go_on_after_a_refusal():
    text = (ROOT / ".claude" / "agents" / "poc-writer.md").read_text(encoding="utf-8")
    assert "`rejected_out`" in text and "`task.found_in_this_run`" in text and "`task.channel_rules`" in text


@pytest.mark.parametrize("written", [True, False])
def test_a_refused_output_is_named_so_it_can_be_corrected(tmp_path, monkeypatch, cfg, written):
    from contextlib import contextmanager
    from types import SimpleNamespace

    from vh.graph import runner

    layout = Layout(tmp_path)
    d = layout.run_dir("r1") / "p0001/summarize/a1"
    write_json(d / "in.json", {"retry_errors": []})
    if written:
        write_json(d / "out.json", {"body": {}})
    p = {"kind": "agent", "agent": "summarize", "commit_tries": 0, "attempt": 1, "dir": layout.rel(d),
         "in": layout.rel(d / "in.json"), "out": layout.rel(d / "out.json")}

    @contextmanager
    def transaction(*_):
        yield SimpleNamespace(state={"pending": p, "current": {"path_id": "p0001"}}, abort=False)

    monkeypatch.setattr(runner, "transaction", transaction)
    monkeypatch.setattr(runner, "run_config", lambda *_: cfg)
    monkeypatch.setattr(runner, "_validate", lambda *_: (["bad"], None))
    assert not runner.commit(layout, "r1", "summarize")["ok"]
    got = json.loads((d / "in.json").read_text())
    assert got["retry_errors"] == ["bad"] and got["rejected_out"] == (p["out"] if written else None)


def test_the_tools_are_named_only_when_they_are_there(tmp_path):
    import lab_fetch

    assert box.tools_dir(tmp_path) is None
    (tmp_path / "_lab_tools" / "bin").mkdir(parents=True)
    assert box.tools_dir(tmp_path) == tmp_path / "_lab_tools"
    with pytest.raises(lab_fetch.Refused):  # never over an existing one
        lab_fetch.tools(tmp_path / "_lab_tools")


@pytest.mark.sandbox
@pytest.mark.timeout(300)
@pytest.mark.skipif(box.tools_dir(ROOT / "work") is None, reason="lab tools not fetched: infra/lab_fetch.py tools work/_lab_tools")
def test_valgrind_and_gef_work_in_the_lab(tmp_path):
    (tmp_path / "h.c").write_text("#include <stdlib.h>\n#include <string.h>\n"
                                  "int main(void) { char *p = malloc(37); memset(p, 1, 46); free(p); return 0; }\n")
    subprocess.run(["gcc", "-O0", "-fno-builtin", "-o", "h", "h.c"], cwd=tmp_path, check=True)
    m = box.Machine(box.Box(((str(tmp_path / "h"), "h"),), None, "/target/h", tmp_path / "home", tmp_path / "pkgs", box.tools_dir(ROOT / "work")))
    try:
        r = m.run("valgrind $TARGET 2>&1", 60, 20000)
        assert "Invalid write" in r["output"] and "block of size 37" in r["output"], r
        r = m.run("gef --batch -ex 'break free' -ex run -ex 'heap chunks' $TARGET 2>&1", 60, 20000)
        assert "Chunk(addr=" in r["output"], r
        assert "Read-only" in m.run("touch /tools/x 2>&1", 10, 2000)["output"]
    finally:
        m.close()


def test_the_tools_are_not_offered_where_their_libc_differs(tmp_path):
    from vh.lab.server import box_for
    from vh.sandbox.docker import DockerBox

    (tmp_path / "work" / "_lab_tools" / "bin").mkdir(parents=True)
    exe = tmp_path / "t"
    exe.write_bytes(b"x")
    s = {"run_id": "r1", "current": {"path_id": "p0001"},
         "target": {"format": "elf", "programs": [{"id": "t", "role": "main", "path": str(exe), "sha256": "0" * 64}]}}
    assert box_for(Layout(tmp_path), s).tools and box_for(Layout(tmp_path), s, DockerBox).tools is None


@pytest.mark.parametrize("status, searches, refused", [
    ("not_found", 0, True), ("not_found", 1, False), ("unverifiable", 0, False)])
def test_how_much_to_search_is_the_agents_call(tmp_path, status, searches, refused):
    """Only "nothing is public" needs a search behind it: from memory nobody can know that."""
    from vh import schemas
    from vh.nodes import dup_rules

    log = tmp_path / "tool_log.jsonl"
    queries = [f"acmed overflow {i}" for i in range(searches)]
    log.write_text("".join(json.dumps({"tool": "WebSearch", "query": q, "live": True, "urls": []}) + "\n" for q in queries))
    body = {"status": status, "queries": queries, "evidence": []}
    assert bool(schemas.errors("dup_checker", body) + dup_rules.errors(body, log)) is refused


def test_a_search_answered_from_memory_does_not_count(tmp_path):
    from vh.nodes import dup_rules

    log = tmp_path / "tool_log.jsonl"
    log.write_text(json.dumps({"tool": "WebSearch", "query": "acmed", "live": False, "urls": []}) + "\n")
    assert dup_rules.errors({"status": "not_found", "queries": ["acmed"], "evidence": []}, log)


def test_a_published_entry_may_settle_it_without_a_search(tmp_path):
    from vh.nodes import dup_rules

    url, log = "https://osv.dev/vulnerability/CVE-2020-1", tmp_path / "tool_log.jsonl"
    log.write_text(json.dumps({"tool": "osv", "live": True, "urls": [url]}) + "\n")
    same = {"url": url, "title": "t", "same_defect": True, "relevance": "same cause"}
    assert dup_rules.errors({"status": "duplicate", "queries": [], "evidence": [same]}, log) == []
