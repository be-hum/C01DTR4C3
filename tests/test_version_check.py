import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("version_check", Path(__file__).parents[1] / "infra" / "version_check.py")
vc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vc)


def test_version_from_the_bytes_and_the_newest_release():
    assert vc.version_in(b"\0libcurl/8.18.0\0", "curl") == "8.18.0"
    assert vc.version_in(b"wget/1.2.3", "curl") is None
    tags = ["curl-8_9_1", "curl-8_24_0", "curl-8_18_0", "tiny-curl-9_0_0", "curl-8_25_0-rc1"]
    assert vc.latest(tags, "curl-{under}") == "8.24.0"
