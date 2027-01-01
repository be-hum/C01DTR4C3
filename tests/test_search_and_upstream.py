import json
import subprocess

from vh.hooks_policy import _search_results
from vh.nodes.bundles import upstream_history


HITS = json.dumps({"results": [{"url": "https://example.org/a", "title": "t", "snippet": "s"}]})


def test_search_results_in_every_shape_the_hook_may_get():
    for resp in (HITS, json.dumps({"result": HITS}), [{"type": "text", "text": HITS}], {"content": [{"type": "text", "text": HITS}]}, {"result": None, "content": HITS}):
        assert _search_results(resp)["results"][0]["content"][0]["url"] == "https://example.org/a"


def test_an_error_or_nothing_is_not_a_live_search():
    for resp in ("boom", json.dumps({"error": "x"}), json.dumps({"results": []}), None, []):
        assert _search_results(resp) == {}


def test_commits_after_the_analysed_release_are_listed_and_logged(tmp_path):
    repo = tmp_path / "up"
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "old"], check=True)
    subprocess.run([*git, "tag", "v-1_2_3"], check=True)
    subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "fix it"], check=True)

    class L:
        root = tmp_path
    dup = {"upstream": "up/.git", "upstream_product": "curl", "upstream_url": "https://h/c", "upstream_tag": "v-{under}"}
    got = upstream_history(L, dup, {"product": "curl", "version": "1.2.3"}, tmp_path / "o" / "in.json")
    [line] = got["commits"]
    assert line.endswith(" fix it") and got["commit_url"] == "https://h/c/commit/"
    assert got["commit_url"] + line.split()[0] in (tmp_path / "o" / "tool_log.jsonl").read_text()
    assert upstream_history(L, dup, {"product": "other", "version": "1.2.3"}, tmp_path / "o" / "in.json") is None
    assert upstream_history(L, dup, {"product": "curl", "version": "9.9.9"}, tmp_path / "o" / "in.json") is None
