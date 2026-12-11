"""The kit's index tables against the reference scanner's, for regtest/tables-diff.sh.

  python3 -I tables-diff.py magic SRC DST
      copies the blk*.dat files of SRC (and its xor.dat) to DST, rewriting the regtest record magic
      fabfb5da to mainnet's f9beb4d9 and nothing else, as btc-exposure-index's regtest.sh does.
  python3 -I tables-diff.py compare --run DIR --height H
      compares the tables of DIR/kit-1 and DIR/reference, with checks in five classes.
"""

import hashlib
import json
import os
import pathlib
import struct
import sys

TABLES = (("pubkey_hash_index.bin", 20), ("script_hash_index_20.bin", 20), ("script_hash_index_32.bin", 32))


def fail(message):
    print(f"tables-diff: {message}", file=sys.stderr)
    sys.exit(1)


def magic(src, dst):
    src, dst = pathlib.Path(src), pathlib.Path(dst)
    dst.mkdir(parents=True)
    xor = src / "xor.dat"
    if xor.exists():
        data = xor.read_bytes()
        if any(data):
            fail("xor.dat is not zero: the node was not started with -blocksxor=0")
        (dst / "xor.dat").write_bytes(data)
    files = sorted(src.glob("blk*.dat"))
    if not files:
        fail(f"no blk*.dat in {src}")
    records = 0
    for source in files:
        data = bytearray(source.read_bytes())
        pos = 0
        while pos + 8 <= len(data):
            if data[pos:pos + 4] == bytes.fromhex("fabfb5da"):
                size = struct.unpack_from("<I", data, pos + 4)[0]
                if size < 80 or size > len(data) - pos - 8:
                    break
                data[pos:pos + 4] = bytes.fromhex("f9beb4d9")
                records += 1
                pos += 8 + size
            else:
                pos += 1
        (dst / source.name).write_bytes(data)
    print(f"magic: {records} block record(s) in {len(files)} file(s)")


def records(path, width):
    data = path.read_bytes()
    if len(data) % width:
        fail(f"{path}: not a whole number of {width}-byte records")
    return [data[i:i + width] for i in range(0, len(data), width)]


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def kit_sums(directory):
    sums = {}
    for line in (directory / "SHA256SUMS").read_text().splitlines():
        sums[line[66:]] = line[:64]
    return sums


class Checks:
    def __init__(self):
        self.failed = 0
        self.classes = set()

    def check(self, label, ok):
        print(("PASS " if ok else "FAIL ") + label)
        self.failed += 0 if ok else 1
        self.classes.add(label.split(":", 1)[0])


def differences(kit, ref):
    """Records of one side only, per table."""
    out = {}
    for name, width in TABLES:
        a, b = set(records(kit / name, width)), set(records(ref / name, width))
        out[name] = (sorted(a - b), sorted(b - a))
    return out


def levels(report):
    """Level by scriptPubKey (hex) of the outputs of a report."""
    out = {}
    for o in json.loads(report.read_text())["outputs"]:
        out.setdefault(o["script_pubkey"], set()).add(o["level"])
    return out


def filter_checks(run, expected, c):
    """The compact filter on the same chain: facts from the node's UTXO set, then joined to the
    filter's confirmed hits, both classified by bmk scan."""
    before, after = levels(run / "report-utxos.json"), levels(run / "report-filter.json")
    full = {e["script_pubkey"]: e["expected"]["full"] for e in expected}
    raised = sorted(s for s in after if before.get(s) == {"UNDETERMINED"} and after[s] == {"EXPOSED_AT_REST"})
    c.check(f"PASSING: the filter raises {len(raised)} output script(s) from UNDETERMINED to EXPOSED_AT_REST, "
            "each EXPOSED_AT_REST in full mode", bool(raised) and all(full.get(s) == "EXPOSED_AT_REST" for s in raised))
    wrong = sorted(s for s in after if "EXPOSED_AT_REST" in after[s] and full.get(s) not in (None, "EXPOSED_AT_REST"))
    c.check("NEUTRAL: no output is EXPOSED_AT_REST with the filter that full mode does not find so", not wrong)
    for s in wrong:
        print(f"    raised against full mode: {s}")
    labels = {e["script_pubkey"]: e["label"] for e in expected}
    raised_labels = {labels.get(s, s) for s in raised}
    for label in ("p2wpkh-key-spent-as-p2pkh", "p2sh-p2wpkh-key-spent-as-p2wpkh", "p2sh-p2wsh-script-spent-as-p2wsh",
                  "p2wpkh-key-in-revealed-leaf", "p2mr-root-of-revealed-leaf"):
        c.check(f"INVERSE: {label}: UNDETERMINED from the UTXO set alone, EXPOSED_AT_REST with the filter",
                label in raised_labels)
    need = (run / "need.txt").read_text().splitlines()
    shapes = all(len(l.split()) == 2 and l.split()[0].isdigit() and len(l.split()[1]) == 64 for l in need)
    leaked = [e["script_pubkey"] for e in expected if any(e["script_pubkey"][4:] in l for l in need)]
    c.check(f"DERIVED: --need names {len(need)} block(s), by height and hash only", bool(need) and shapes and not leaked)
    log = (run / "filter.log").read_text()
    c.check("DERIVED: the checker read exactly the blocks --need named", f"{len(need)} block(s) read" in log)

    single = json.loads((run / "facts-filter.json").read_text())
    signed = json.loads((run / "facts-manifest.json").read_text())
    members = ("published_keys", "revealed_scripts", "revealed_leaves")
    same = all(sorted(map(json.dumps, single.get(m, []))) == sorted(map(json.dumps, signed.get(m, []))) for m in members)
    update = json.loads(json.dumps([l for l in (run / "update.log").read_text().splitlines() if "entries" in l]))
    c.check("NEUTRAL: a signed base and update give the facts of the single filter, entry for entry",
            same and "2 file(s)" in signed["source"])
    c.check("DERIVED: the update is not empty: part of the evidence comes from it", bool(update)
            and " 0 entries" not in update[0])


def compare(run, height):
    run = pathlib.Path(run)
    kit, kit2, before, ref = run / "kit-1", run / "kit-2", run / "kit-before", run / "reference"
    c = Checks()

    diffs = differences(kit, ref)
    for name, width in TABLES:
        only_kit, only_ref = diffs[name]
        count = len(records(kit / name, width))
        c.check(f"PASSING: {name}: the kit's {count} record(s) are the reference's, record for record",
                not only_kit and not only_ref)
        for label, side in (("only in the kit", only_kit), ("only in the reference", only_ref)):
            for record in side[:20]:
                print(f"    {name}: {label}: {record.hex()}")
            if len(side) > 20:
                print(f"    {name}: {label}: {len(side) - 20} more")

    checkpoint = json.loads((ref / "checkpoint.json").read_text())
    listed = checkpoint.get("files", {})
    sums = kit_sums(kit)
    for name, _ in TABLES:
        ref_sha = sha256(ref / name)
        c.check(f"DERIVED: {name}: the kit's SHA256SUMS digest is the reference file's and its checkpoint's",
                sums.get(name) == ref_sha and listed.get(name, {}).get("sha256") == ref_sha)
    want = f"{height}\n"
    c.check(f"DERIVED: both last_indexed_height files say {height}",
            (kit / "last_indexed_height").read_text() == want and (ref / "last_indexed_height").read_text() == want)

    c.check("NEUTRAL: two runs of index-tables at the same height write the same files",
            kit_sums(kit) == kit_sums(kit2)
            and all((kit / n).read_bytes() == (kit2 / n).read_bytes() for n, _ in TABLES))

    expected = json.loads((run / "expected.json").read_text())
    reorged = [e for e in expected if e["label"] == "p2wpkh-spend-reorganised-away"]
    if len(reorged) != 1 or not reorged[0]["script_pubkey"].startswith("0014"):
        fail("expected.json has no P2WPKH output for scenario 8")
    program = bytes.fromhex(reorged[0]["script_pubkey"][4:])
    in_table = lambda d: program in set(records(d / "pubkey_hash_index.bin", 20))
    c.check("INVERSE: scenario 8's key, published only by a spend the reorganisation removed, was in the "
            "kit's tables before it and is in neither side's after", in_table(before) and not in_table(kit)
            and not in_table(ref))

    # The comparison itself: one record removed from a copy of the reference is found.
    name, width = TABLES[0]
    recs = records(ref / name, width)
    if recs:
        copy = run / "reference-minus-one"
        copy.mkdir(exist_ok=True)
        for n, _ in TABLES:
            (copy / n).write_bytes((ref / n).read_bytes())
        (copy / name).write_bytes(b"".join(recs[1:]))
        only_kit, only_ref = differences(kit, copy)[name]
        c.check("BREAKING: a reference table with one record removed is reported as differing, by that record",
                only_kit == [recs[0]] and not only_ref)
    else:
        c.check("BREAKING: the reference's key table is not empty, so the comparison can be checked", False)

    filter_checks(run, expected, c)

    missing = {"PASSING", "BREAKING", "NEUTRAL", "INVERSE", "DERIVED"} - c.classes
    if missing:
        print(f"FAIL the five classes are not all there (missing: {', '.join(sorted(missing))})")
        c.failed += 1
    print(f"tables-diff: {c.failed} failed")
    sys.exit(1 if c.failed else 0)


def main():
    args = sys.argv[1:]
    if len(args) == 3 and args[0] == "magic":
        magic(args[1], args[2])
    elif len(args) == 5 and args[0] == "compare" and args[1] == "--run" and args[3] == "--height":
        compare(args[2], int(args[4]))
    else:
        fail("usage: tables-diff.py magic SRC DST | compare --run DIR --height H")


if __name__ == "__main__":
    main()
