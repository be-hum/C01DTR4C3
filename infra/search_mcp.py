"""MCP server with one tool, web_search, on the local SearXNG (infra/searxng.sh). The models in use have no web search of
their own. The guard hook checks the query before it leaves, and logs the URLs that came back.

Lives outside `vh/`: the analysis package never talks to outside hosts.
"""
from __future__ import annotations

import json
import os
import urllib.parse
import urllib.request

from mcp.server.fastmcp import FastMCP

URL = f"http://127.0.0.1:{os.environ.get('COLDTRACE_SEARXNG_PORT', '8899')}/search"
mcp = FastMCP("search")


@mcp.tool()
def web_search(query: str) -> str:
    """Search the web. Returns JSON: results (url, title, snippet) and the engines that did not answer."""
    try:
        with urllib.request.urlopen(f"{URL}?{urllib.parse.urlencode({'q': query, 'format': 'json'})}", timeout=30) as r:
            got = json.load(r)
    except (OSError, ValueError) as exc:
        return json.dumps({"error": f"search is not available: {type(exc).__name__}"})
    results = [{"url": x["url"], "title": str(x.get("title") or "")[:200], "snippet": str(x.get("content") or "")[:400]}
               for x in got.get("results", [])[:10] if x.get("url")]
    return json.dumps({"results": results, "unresponsive": [e[0] for e in got.get("unresponsive_engines", [])]},
                      ensure_ascii=False)


if __name__ == "__main__":
    mcp.run()
