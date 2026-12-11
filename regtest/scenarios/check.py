"""the kit checker: compares the kit's reports in the three modes with the levels the scenarios
expect, output by output, and prints the table. The light mode is read twice: from electrs (Electrum
protocol), from an Esplora server and from a watch-only wallet of the node rescanned from a birthday;
each must give the levels the scenarios expect of light mode.

  python3 -I check.py DIR

Reads DIR/expected.json, DIR/report-full.json, DIR/report-light.json, DIR/report-light-bare.json,
DIR/report-esplora.json, DIR/report-esplora-bare.json, DIR/report-wallet.json, DIR/report-wallet-bare.json;
writes DIR/levels.md. Exit 1 on any difference.
"""

import json
import os
import sys

MODES = [("full", "report-full.json"), ("light", "report-light.json"), ("light_bare", "report-light-bare.json"),
         ("esplora", "report-esplora.json"), ("esplora_bare", "report-esplora-bare.json"),
         ("wallet", "report-wallet.json"), ("wallet_bare", "report-wallet-bare.json")]
# The level a reading must give: the Esplora and wallet readings are the light mode's.
AS = {"esplora": "light", "esplora_bare": "light_bare", "wallet": "light", "wallet_bare": "light_bare"}
SHORT = {"EXPOSED_AT_REST": "AT_REST", "EXPOSED_ON_SPEND": "ON_SPEND", "UNDETERMINED": "UNDETERMINED",
         "NOT_EXPOSED": "NOT_EXPOSED"}


def load(d, name):
    with open(os.path.join(d, name)) as f:
        return json.load(f)


def rules(o):
    out = []
    for e in o["evidence"]:
        r = e["rule"]
        if "via" in e:
            r += f" ({e['via']})"
        out.append(r)
    return ", ".join(out)


def main():
    if len(sys.argv) != 2:
        print("usage: check.py DIR", file=sys.stderr)
        sys.exit(2)
    d = sys.argv[1]
    expected = load(d, "expected.json")
    reports = {m: load(d, f) for m, f in MODES}
    problems = []
    want_history = {"full": "complete", "light": "partial", "light_bare": "partial", "esplora": "partial",
                    "esplora_bare": "partial", "wallet": "partial", "wallet_bare": "partial"}
    for m, r in reports.items():
        if r["facts"]["history"] != want_history[m]:
            problems.append(f"{m}: facts history is {r['facts']['history']}")
        known = {e["script_pubkey"] for e in expected}
        for o in r["outputs"]:
            if o["script_pubkey"] not in known:
                problems.append(f"{m}: unexpected output {o['outpoint']} ({o['script_pubkey']})")
    rows = []
    for e in expected:
        cells = []
        for m, _ in MODES:
            outs = [o for o in reports[m]["outputs"] if o["script_pubkey"] == e["script_pubkey"]]
            if not outs:
                problems.append(f"{m}: {e['label']}: no output reported")
                cells.append("missing")
                continue
            levels = {o["level"] for o in outs}
            want = e["expected"][AS.get(m, m)]
            if levels != {want}:
                problems.append(f"{m}: {e['label']}: {sorted(levels)} instead of {want}")
            flagged = {any(a["kind"] == "p2mr_pre_activation" for a in o["attributes"]) for o in outs}
            if flagged != {e["p2mr_pre_activation"]}:
                problems.append(f"{m}: {e['label']}: pre-activation flag {sorted(flagged)}")
            cell = "/".join(sorted(SHORT[x] for x in levels))
            if e["p2mr_pre_activation"]:
                cell += " +flag"
            cells.append(f"{cell}: {rules(outs[0])}")
        rows.append((e, cells))
    lines = ["| # | Output | Full mode (local index) | Light mode (Electrum) | Light mode, no neighbour scripts "
             "| Light mode (Esplora) | Esplora, no neighbour scripts | Light mode (node's wallet) | Wallet, no neighbour scripts |",
             "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for e, cells in rows:
        lines.append(f"| {e['scenario']} | {e['label']} | " + " | ".join(cells) + " |")
    tips = {m: f"{r['facts']['tip']['height']} {r['facts']['tip']['hash']}" for m, r in reports.items()}
    lines.append("")
    lines.append(f"Tip: {tips['full']}. Digests: " + ", ".join(f"{m} {r['digest']}" for m, r in reports.items()))
    table = "\n".join(lines) + "\n"
    with open(os.path.join(d, "levels.md"), "w") as f:
        f.write(table)
    print(table)
    if len(set(tips.values())) != 1:
        problems.append(f"the seven reports are at different tips: {tips}")
    # The scenario set itself: 15 outputs of the 9 scenarios (8 of the study, 1 of lot M1c), never fewer.
    scenarios = {e["scenario"] for e in expected}
    if len(expected) != 15 or scenarios != set(range(1, 10)):
        problems.append(f"expected.json holds {len(expected)} outputs of scenarios {sorted(scenarios)}, not 15 of 1 to 9")
    for p in problems:
        print(f"FAIL {p}")

    def mode_ok(m, pred=lambda e: True):
        return not any(p.startswith(f"{m}: ") for p in problems) and all(
            {o["level"] for o in reports[m]["outputs"] if o["script_pubkey"] == e["script_pubkey"]}
            == {e["expected"][AS.get(m, m)]}
            for e in expected if pred(e))

    def line(ok, text):
        print(f"{'PASS' if ok else 'FAIL'} {text}")
        return ok

    counted = len(expected) == 15 and scenarios == set(range(1, 10))
    neighbours = [e for e in expected if e["expected"]["light"] != e["expected"]["light_bare"]]
    oks = [
        line(counted and mode_ok("full"), "PASSING: full mode: the 15 outputs of the 9 scenarios at their expected level"),
        line(counted and mode_ok("light"), "PASSING: light mode: the 15 outputs at their expected level"),
        line(counted and mode_ok("light_bare") and all(e["expected"]["light_bare"] == "UNDETERMINED" for e in neighbours),
             "BREAKING: light mode without neighbour scripts: what it cannot see is UNDETERMINED, never a wrong level"),
        line(len(neighbours) == 3 and all(e["expected"]["light"] == "EXPOSED_AT_REST" for e in neighbours) and mode_ok("light"),
             "DERIVED: three scenarios are found in light mode only through the neighbour scripts (other encodings of the same keys)"),
        line(counted and not any("pre-activation flag" in p for p in problems),
             "DERIVED: the P2MR pre-activation flag is on exactly the two witness v2 outputs, in every mode"),
        line(counted and mode_ok("esplora"),
             "PASSING: light mode from an Esplora server: the 15 outputs at the level light mode expects"),
        line(counted and mode_ok("esplora_bare"),
             "BREAKING: Esplora without neighbour scripts: what it cannot see is UNDETERMINED, as with electrs"),
        line(counted and mode_ok("wallet"),
             "PASSING: light mode from the node's watch-only wallet: the 15 outputs at the level light mode expects"),
        line(counted and mode_ok("wallet_bare"),
             "BREAKING: the node's wallet without neighbour scripts: what it cannot see is UNDETERMINED, as with electrs"),
        line(len(set(tips.values())) == 1, "NEUTRAL: the seven readings of the three modes read the same tip"),
    ]
    if problems or not all(oks):
        sys.exit(1)
    print(f"PASS DERIVED: {len(expected)} outputs of 9 scenarios: every level as expected in the three modes, light mode from electrs, Esplora and the node's wallet")


if __name__ == "__main__":
    main()
