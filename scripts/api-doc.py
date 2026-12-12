#!/usr/bin/env python3
"""Writes the methods of docs/API.md from schema/bmk-api-1.json, the text above `## Methods` kept.

    python3 scripts/api-doc.py           # writes docs/API.md
    python3 scripts/api-doc.py --check   # exit 1 when docs/API.md is not what the schema gives
"""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TYPES = {"array": "list of texts", "string": "text", "integer": "integer", "boolean": "true or false"}


def text_of(schema, old):
    head = old[: old.index("## Methods")] + "## Methods\n"
    out = [head]
    for m in schema["methods"]:
        out.append(f"### `{m['name']}`\n")
        out.append(m["summary"] + "\n")
        if m["params"]:
            out.append("| Parameter | Required | Type | |\n| --- | --- | --- | --- |")
            for p in m["params"]:
                t = TYPES.get(p["schema"].get("type"), p["schema"].get("type"))
                out.append(f"| `{p['name']}` | {'yes' if p['required'] else 'no'} | {t} | {p.get('description', '')} |")
            out.append("")
        else:
            out.append("No parameter.\n")
        props = m["result"]["schema"].get("properties")
        out.append(("Result: an object with " + ", ".join(f"`{k}`" for k in props) + ".\n") if props else "Result: an object.\n")
    return "\n".join(out).rstrip() + "\n"


def main():
    schema = json.loads((ROOT / "schema/bmk-api-1.json").read_text())
    doc = ROOT / "docs/API.md"
    old = doc.read_text()
    new = text_of(schema, old)
    if "--check" in sys.argv[1:]:
        if new != old:
            print("docs/API.md differs from schema/bmk-api-1.json: run python3 scripts/api-doc.py", file=sys.stderr)
            sys.exit(1)
        return
    doc.write_text(new)


if __name__ == "__main__":
    main()
