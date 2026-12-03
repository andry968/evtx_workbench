#!/usr/bin/env python3
"""F0 MCP baseline: definitions + eight deterministic scenarios.

Starts the release server on a loopback port with a temporary data/config dir,
loads one evidence file through the REST API, drives the MCP endpoint with the
tools and prompts that exist today, and writes a normalized transcript.

No LLM and no external network: everything talks to 127.0.0.1. Token counts are
an estimator (``ceil(utf8_bytes / 4)``) because the project has no tokenizer
dependency; the estimator is recorded next to the number so F2 compares the
same metric, not a different one.

Usage:
    python3 scripts/mcp_baseline.py --evidence .corpus/samples/foo.evtx \
        --out docs/transcripts/f0-baseline.json
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

TOKEN = "f0-baseline-token"
PROTOCOL = "2025-06-18"
ROOT = Path(__file__).resolve().parent.parent
BINARY = ROOT / "native" / "target" / "release" / "evtx-workbench"


def estimate_tokens(payload) -> int:
    text = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    return math.ceil(len(text.encode("utf-8")) / 4)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def http(url: str, method: str = "GET", body=None, headers=None, timeout=30):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, method=method)
    request.add_header("Content-Type", "application/json")
    for key, value in (headers or {}).items():
        request.add_header(key, value)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        raw = response.read()
        return response.status, dict(response.headers), raw


def wait_for_server(base: str, timeout: float = 20.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            http(base + "/")
            return
        except (urllib.error.URLError, ConnectionError):
            time.sleep(0.1)
    raise SystemExit("server did not start")


class Mcp:
    def __init__(self, url: str):
        self.url = url
        self.session = ""
        self.next_id = 1

    def _post(self, message):
        headers = {
            "Authorization": f"Bearer {TOKEN}",
            "Accept": "application/json, text/event-stream",
        }
        if self.session:
            headers["mcp-session-id"] = self.session
        _, response_headers, raw = http(self.url, "POST", message, headers)
        session = response_headers.get("mcp-session-id") or response_headers.get(
            "Mcp-Session-Id"
        )
        if session:
            self.session = session
        text = raw.decode("utf-8", "replace")
        for line in text.splitlines():
            if line.startswith("data:"):
                data = line[5:].strip()
                if data:
                    return json.loads(data)
        return json.loads(text) if text.strip() else {}

    def request(self, method: str, params=None):
        message = {
            "jsonrpc": "2.0",
            "id": self.next_id,
            "method": method,
            "params": params or {},
        }
        self.next_id += 1
        return self._post(message)

    def notify(self, method: str) -> None:
        self._post({"jsonrpc": "2.0", "method": method})

    def tool(self, name: str, arguments=None):
        return self.request("tools/call", {"name": name, "arguments": arguments or {}})

    def prompt(self, name: str, arguments=None):
        return self.request("prompts/get", {"name": name, "arguments": arguments or {}})


def normalise(value, session_id: str, case_id: str, evidence_id: str):
    text = json.dumps(value, sort_keys=True)
    text = text.replace(session_id, "<session_id>")
    text = text.replace(case_id, "<case_id>")
    text = text.replace(evidence_id, "<evidence_id>")
    text = re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z", "<ts>", text)
    text = re.sub(r'"elapsed_ms"\s*:\s*\d+', '"elapsed_ms":"<n>"', text)
    return json.loads(text)


SCENARIOS = [
    (
        "triage",
        "prompt triage_session, then summary and findings",
        [
            ("prompt", "triage_session", {"session_id": "$SESSION"}),
            ("tool", "get_summary", {"session_id": "$SESSION", "include_health": True}),
            ("tool", "find_findings", {"session_id": "$SESSION"}),
        ],
    ),
    (
        "failed_logons",
        "search 4625 and read the account's logon timeline",
        [
            ("tool", "search_events", {"session_id": "$SESSION", "event_id": 4688}),
            ("tool", "get_logons", {"session_id": "$SESSION"}),
        ],
    ),
    (
        "user_timeline",
        "prompt investigate_user plus that account's logons",
        [
            ("prompt", "investigate_user", {"session_id": "$SESSION", "user": "PC01$"}),
            ("tool", "get_logons", {"session_id": "$SESSION", "user": "PC01$"}),
        ],
    ),
    (
        "explain_event",
        "prompt explain_event and a catalog lookup",
        [
            ("prompt", "explain_event", {"id": "4688"}),
            ("tool", "lookup_event_ids", {"ids": [4688, 4624, 5156]}),
        ],
    ),
    (
        "case_overview",
        "prompt investigate_case plus the merged case timeline",
        [
            ("prompt", "investigate_case", {"case_id": "$CASE"}),
            ("tool", "case_events", {"case_id": "$CASE", "per_page": 50}),
        ],
    ),
    (
        "case_correlate",
        "cross-evidence join",
        [("tool", "case_correlate", {"case_id": "$CASE", "window_seconds": 300})],
    ),
    (
        "process_tree",
        "4688/4689 parenting",
        [("tool", "process_tree", {"session_id": "$SESSION"})],
    ),
    (
        "neighbour_detail",
        "neighbours then one full record",
        [
            ("tool", "neighbors", {"session_id": "$SESSION", "record_id": "$RECORD"}),
            (
                "tool",
                "get_event",
                {"session_id": "$SESSION", "record_id": "$RECORD", "include_xml": True},
            ),
        ],
    ),
]


def expand(value, session_id: str, case_id: str, record_id: str):
    if isinstance(value, dict):
        return {
            key: expand(item, session_id, case_id, record_id)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [expand(item, session_id, case_id, record_id) for item in value]
    if value == "$SESSION":
        return session_id
    if value == "$CASE":
        return case_id
    if value == "$RECORD":
        return record_id
    return value


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    evidence = Path(args.evidence).resolve()
    if not BINARY.exists():
        raise SystemExit(f"build the release binary first: {BINARY}")
    port = free_port()
    data_dir = tempfile.mkdtemp(prefix="evtxwb-f0-data-")
    config_dir = tempfile.mkdtemp(prefix="evtxwb-f0-config-")
    env = dict(os.environ)
    env.update(
        {
            "XDG_DATA_HOME": data_dir,
            "XDG_CONFIG_HOME": config_dir,
            "EVTXWB_MCP": "1",
            "EVTXWB_MCP_TOKEN": TOKEN,
            "EVTXWB_PORT": str(port),
            "EVTXWB_EVIDENCE_ROOTS": str(evidence.parent),
            "HOST": "127.0.0.1",
        }
    )
    server = subprocess.Popen(
        [str(BINARY)],
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    base = f"http://127.0.0.1:{port}"
    try:
        wait_for_server(base)
        status, _, raw = http(
            base + "/api/cases",
            "POST",
            {"title": "F0 baseline", "path": str(evidence)},
        )
        if status not in (200, 201):
            raise SystemExit(f"cannot create case: {raw[:400]!r}")
        case = json.loads(raw)
        case_id = case["case_id"]
        evidence_id = case["evidence"][0]["id"]
        deadline = time.time() + 120
        while time.time() < deadline:
            _, _, raw = http(base + f"/api/cases/{case_id}")
            current = json.loads(raw)
            live = current.get("live") or []
            if live and all(item["status"] == "ready" for item in live):
                break
            time.sleep(0.2)
        else:
            raise SystemExit("case did not finish parsing")

        client = Mcp(base + "/mcp")
        client.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL,
                "capabilities": {},
                "clientInfo": {"name": "evtxwb-f0-baseline", "version": "1"},
            },
        )
        client.notify("notifications/initialized")

        tools = client.request("tools/list")["result"]
        prompts = client.request("prompts/list")["result"]
        sessions = client.tool("list_sessions")["result"]
        session_id = sessions["structuredContent"]["data"]["sessions"][0]["id"]
        first = client.tool(
            "search_events", {"session_id": session_id, "per_page": 1}
        )["result"]["structuredContent"]["data"]["events"][0]
        record_id = str(first["record_id"])

        transcript = {
            "generated_by": "scripts/mcp_baseline.py",
            "protocol": PROTOCOL,
            "evidence": evidence.name,
            "token_estimator": "ceil(utf8_bytes / 4)",
            "definitions": {
                "tools": len(tools["tools"]),
                "prompts": len(prompts["prompts"]),
                "tools_list_bytes": len(json.dumps(tools, sort_keys=True).encode()),
                "prompts_list_bytes": len(json.dumps(prompts, sort_keys=True).encode()),
                "estimated_tokens": estimate_tokens(tools) + estimate_tokens(prompts),
            },
            "scenarios": [],
        }

        for name, description, calls in SCENARIOS:
            entries = []
            for kind, method, arguments in calls:
                arguments = expand(arguments, session_id, case_id, record_id)
                if kind == "prompt":
                    response = client.prompt(method, arguments)
                else:
                    response = client.tool(method, arguments)
                normalised = normalise(response, session_id, case_id, evidence_id)
                entries.append(
                    {
                        "kind": kind,
                        "name": method,
                        "arguments": normalise(
                            arguments, session_id, case_id, evidence_id
                        ),
                        "response": normalised,
                        "bytes": len(json.dumps(normalised, sort_keys=True).encode()),
                    }
                )
            transcript["scenarios"].append(
                {
                    "name": name,
                    "description": description,
                    "calls": entries,
                    "bytes": sum(entry["bytes"] for entry in entries),
                    "estimated_tokens": sum(estimate_tokens(entry["response"]) for entry in entries),
                }
            )

        transcript["totals"] = {
            "scenario_bytes": sum(s["bytes"] for s in transcript["scenarios"]),
            "scenario_estimated_tokens": sum(
                s["estimated_tokens"] for s in transcript["scenarios"]
            ),
            "definitions_estimated_tokens": transcript["definitions"]["estimated_tokens"],
        }
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(transcript, indent=2, sort_keys=True) + "\n")
        print(
            json.dumps(
                {
                    "definitions": transcript["definitions"],
                    "scenarios": {
                        s["name"]: s["estimated_tokens"] for s in transcript["scenarios"]
                    },
                    "totals": transcript["totals"],
                    "out": str(out),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()


if __name__ == "__main__":
    sys.exit(main())
