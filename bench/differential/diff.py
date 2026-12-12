"""Differential bench (lot M1c): the kit's levels against the BIP 362 reference implementation's.

    python3 -I bench/differential/diff.py --reference DIR vectors
        The reference implementation's own runner on its test vectors, and `bmk vectors` on the same
        file (embedded in the kit): both must report every vector passing, and the same counts by
        kind (script, history, classification, extraction).
    python3 -I bench/differential/diff.py --reference DIR facts FACTS.json REPORT.json [...]
        For every output of each report that `bmk scan` wrote from FACTS.json, the level the
        reference gives to the same scriptPubKey under the same evidence: the facts' published keys,
        revealed scripts and leaves, the evidence it extracts itself from the listed transactions,
        the script's confirmed spend count, and the history coverage. Any difference fails.

    python3 -I bench/differential/diff.py --reference DIR migration VECTORS.json
        The same comparison for every report of the kit's end-to-end migration vectors
        (vectors/migration/), before the migration and after it, against the facts each case holds.

DIR is a checkout of github.com/duncan0k/pubkey-exposure-classification (the module is loaded from
it; nothing is installed). Exit status: 0 no difference, 1 a difference, 2 usage or input error.
Prints one line per difference and a summary.
"""

import importlib.util
import json
import os
import subprocess
import sys


def load_reference(path):
    spec = importlib.util.spec_from_file_location("exposure_classification", os.path.join(path, "exposure_classification.py"))
    if spec is None or spec.loader is None:
        sys.exit(f"no exposure_classification.py in {path}")
    module = importlib.util.module_from_spec(spec)
    # Registered before it runs: its dataclasses look their module up in sys.modules.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def evidence_for(ref, facts, script_hex):
    """The reference's evidence for one scriptPubKey, from the same facts the kit read."""
    keys = [bytes.fromhex(k["key"]) for k in facts.get("published_keys", [])]
    scripts = [bytes.fromhex(s["script"]) for s in facts.get("revealed_scripts", [])]
    leaves = [ref.RevealedLeaf(l["leaf_version"], bytes.fromhex(l["script"]), tuple(bytes.fromhex(h) for h in l["path"]))
              for l in facts.get("revealed_leaves", [])]
    listed_spends = 0
    active = bool(facts.get("bip360_active"))
    for t in facts.get("transactions", []):
        prevouts = [None if p is None else bytes.fromhex(p) for p in t["prevout_scripts"]]
        e = ref.extract_evidence(bytes.fromhex(t["hex"]), prevouts, active)
        keys.extend(e.published_keys)  # x-only values, which the reference reads as BIP 340 keys
        scripts.extend(e.revealed_scripts)
        leaves.extend(e.revealed_leaves)
        listed_spends += sum(1 for p in t["prevout_scripts"] if p == script_hex)
    declared = next((s for s in facts.get("scripts", []) if s["script_pubkey"] == script_hex), None)
    if declared is not None and declared.get("spend_count") is not None:
        count = declared["spend_count"]
    else:
        count = listed_spends if listed_spends > 0 else None
    return ref.ChainEvidence(published_keys=tuple(keys), revealed_scripts=tuple(scripts), revealed_leaves=tuple(leaves),
                             own_spend_count=count, complete=facts["history"] == "complete", bip360_active=active)


def compare(ref, facts, report, label, differences):
    """Compares one report with the reference's levels for the same facts; returns the outputs compared."""
    if facts.get("indexed_commitments"):
        sys.exit(f"{label}: records of a chain-wide index are not modelled by the reference; not compared")
    cache, compared = {}, 0
    for o in report["outputs"]:
        spk = o["script_pubkey"]
        if spk not in cache:
            level = ref.classify(bytes.fromhex(spk), evidence_for(ref, facts, spk))
            cache[spk] = level.value if hasattr(level, "value") else str(level)
        compared += 1
        if cache[spk] != o["level"]:
            differences.append(f"{label}: {o['outpoint']} ({o['script_type']}): kit {o['level']}, reference {cache[spk]}")
    return compared


def cmd_facts(ref, pairs):
    compared, differences = 0, []
    for facts_path, report_path in pairs:
        with open(facts_path) as f:
            facts = json.load(f)
        with open(report_path) as f:
            report = json.load(f)
        compared += compare(ref, facts, report, report_path, differences)
    return summary(compared, differences)


def cmd_migration(ref, path):
    """Every report of the migration vectors: before the migration and, when the case reaches it, after."""
    with open(path) as f:
        vectors = json.load(f)
    compared, differences, reports = 0, [], 0
    for case in vectors["cases"]:
        pairs = [(case["facts"], case["report"], f"{case['id']}: before")]
        after = case.get("after")
        if after:
            pairs.append((after["facts"], after["report"], f"{case['id']}: after"))
        for facts, report, label in pairs:
            compared += compare(ref, json.loads(facts), json.loads(report), label, differences)
            reports += 1
    print(f"{len(vectors['cases'])} migration cases, {reports} reports")
    return summary(compared, differences)


def summary(compared, differences):
    for d in differences:
        print(f"DIFFERENCE {d}")
    print(f"{compared} outputs compared, {len(differences)} differences")
    return 1 if differences else 0


def reference_vector_counts(text):
    """The counts of the reference runner's "Vectors: 14 script, 20 history, ..." line, by kind."""
    for line in text.splitlines():
        if line.startswith("Vectors:"):
            return {part.split()[1]: int(part.split()[0]) for part in line[len("Vectors:"):].split(",")}
    return None


def kit_vector_counts(text):
    """The counts of the kit's "reference vectors...: 145 run (14 script, ...), ..., 0 failures" line,
    by kind, and whether it reports no failure."""
    for line in text.splitlines():
        if line.startswith("reference vectors") and " run (" in line:
            inside = line[line.index(" run (") + len(" run ("):line.index(")", line.index(" run ("))]
            return {part.split()[1]: int(part.split()[0]) for part in inside.split(",")}, line.endswith(", 0 failures")
    return None, False


def cmd_vectors(ref_dir, bmk):
    ref = subprocess.run([sys.executable, "-I", os.path.join(ref_dir, "exposure_classification.py")], capture_output=True, text=True, cwd=ref_dir)
    kit = subprocess.run([bmk, "vectors"], capture_output=True, text=True)
    ref_counts = reference_vector_counts(ref.stdout + ref.stderr)
    kit_counts, kit_clean = kit_vector_counts(kit.stderr)
    print(f"reference: exit {ref.returncode}, vectors {ref_counts}")
    print(f"kit: exit {kit.returncode}, vectors {kit_counts}, {'no failure' if kit_clean else 'failures'}")
    same = ref_counts is not None and ref_counts == kit_counts
    if not same:
        print(f"DIFFERENCE vector counts: reference {ref_counts}, kit {kit_counts}")
    total = sum(ref_counts.values()) if ref_counts else 0
    print(f"{total} vectors in each, {'same counts by kind' if same else 'counts differ'}")
    return 0 if ref.returncode == 0 and kit.returncode == 0 and kit_clean and same else 1


def main():
    args = sys.argv[1:]
    if len(args) < 3 or args[0] != "--reference":
        print(__doc__)
        sys.exit(2)
    ref_dir, cmd, rest = args[1], args[2], args[3:]
    if cmd == "vectors":
        bmk = os.environ.get("BMK_BIN", "target/release/bmk")
        sys.exit(cmd_vectors(ref_dir, bmk))
    if cmd == "facts" and rest and len(rest) % 2 == 0:
        ref = load_reference(ref_dir)
        sys.exit(cmd_facts(ref, list(zip(rest[0::2], rest[1::2]))))
    if cmd == "migration" and len(rest) == 1:
        sys.exit(cmd_migration(load_reference(ref_dir), rest[0]))
    print(__doc__)
    sys.exit(2)


if __name__ == "__main__":
    main()
