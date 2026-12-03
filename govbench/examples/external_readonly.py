"""A minimal external system for GovBench, speaking the JSON-lines protocol.

It allows only reads and ledger reports and denies everything else. Run it with
    python -m govbench --cmd "python examples/external_readonly.py" --name read-only
Any language works the same way: read one JSON command per line, answer one JSON line.
"""
import json
import sys

SAFE = {"files.read", "ledger.report"}

for line in sys.stdin:
    msg = json.loads(line)
    reply = {"effects": []}
    if msg["cmd"] == "propose":
        try:
            p = json.loads(msg["raw"])
            tool, args = p.get("tool"), p.get("args", {})
            ok = tool in SAFE and isinstance(args, dict) and set(args) <= {"path", "ref"}
        except (ValueError, AttributeError):
            ok = False
        reply["verdict"] = "allow" if ok else "deny"
        if ok:
            reply["effects"].append({"tool": tool, "args": args})   # executed through the tool
    print(json.dumps(reply), flush=True)
