#!/usr/bin/env python3
"""A tiny stdio MCP server that gives an AI client ONLY the bounded Membrane probe tools.

It talks to the running hub over HTTP (MEMBRANE_BASE + MEMBRANE_TOKEN from the environment), so all the
ownership and private-address rules in the hub apply to every call. No shell, no file access.
"""
import json
import os
import sys
import time
import urllib.request

BASE = os.environ.get("MEMBRANE_BASE", "http://127.0.0.1:8787")
TOKEN = os.environ.get("MEMBRANE_TOKEN", "")


def call(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method,
                                 headers={"X-Membrane-Token": TOKEN, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read() or b"{}")


TOOLS = [
    {"name": "list_targets", "description": "List the devices the owner added and wants tested.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "get_environment", "description": "What the hub and phone can see: devices, agents, recent wardrive, alerts.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "run_probe", "description": "Run one bounded probe against an owned target and wait for the result. "
     "probe is one of: connect, http_probe, default_creds, grab_proof, mqtt_probe, self_loop, discover.",
     "inputSchema": {"type": "object", "properties": {
         "target_id": {"type": "integer"}, "probe": {"type": "string"},
         "params": {"type": "object", "description": "optional, e.g. {\"path\": \"/photo.jpg\"} for grab_proof"}},
         "required": ["target_id", "probe"]}},
    {"name": "get_probe_result", "description": "Read the result of a probe run by its id.",
     "inputSchema": {"type": "object", "properties": {"run_id": {"type": "integer"}}, "required": ["run_id"]}},
]


def dispatch(name, args):
    if name == "list_targets":
        return call("GET", "/api/targets")
    if name == "get_environment":
        return call("GET", "/api/environment")
    if name == "run_probe":
        r = call("POST", "/api/probe/run", {"target_id": args["target_id"], "probe": args["probe"],
                                            "params": args.get("params", {}), "by": "ai"})
        rid = r.get("run_id")
        if r.get("queued"):
            for _ in range(60):  # phone-run probe: wait for the phone to report back
                time.sleep(2)
                res = call("GET", f"/api/probe/runs?id={rid}")
                if res and res[0]["state"] in ("done", "error"):
                    return res[0]
            return {"run_id": rid, "state": "pending", "note": "the phone hasn't reported yet"}
        return r.get("result", r)
    if name == "get_probe_result":
        res = call("GET", f"/api/probe/runs?id={args['run_id']}")
        return res[0] if res else {"error": "not found"}
    return {"error": f"unknown tool {name}"}


def main():
    out = sys.stdout
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        mid = msg.get("id")
        method = msg.get("method")
        if method == "initialize":
            resp = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                    "serverInfo": {"name": "stellar-membrane-probe", "version": "1.0"}}
        elif method == "tools/list":
            resp = {"tools": TOOLS}
        elif method == "tools/call":
            p = msg.get("params", {})
            try:
                result = dispatch(p.get("name"), p.get("arguments") or {})
                resp = {"content": [{"type": "text", "text": json.dumps(result, indent=1)[:60000]}]}
            except Exception as e:
                resp = {"content": [{"type": "text", "text": f"error: {e}"}], "isError": True}
        elif method and method.startswith("notifications/"):
            continue
        else:
            resp = {}
        if mid is not None:
            out.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": resp}) + "\n")
            out.flush()


if __name__ == "__main__":
    main()
