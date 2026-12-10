"""POC-K2: what the regtest node does (bitcoin-cli inside the node's container, so the host never
reads the RPC cookie). Regtest only; every key is a test key of the run.

  python3 -I node.py fund --keys-secret PATH --watch PATH --out DIR
      New signer wallet k2-<run>-signer holding the run's private descriptors; from the wallet
      k2-miner (created, and mined to maturity, on first use) it funds:
        A  P2TR key path, 86h/0h/0h/0/0, 0.5 BTC              EXPOSED_AT_REST (key in the output)
        B  P2WPKH 84h/0h/0h/0/0, 0.3 BTC, then spent by the signer (its key is published), then
           funded again with 0.4 and 0.05 BTC: two outputs     EXPOSED_AT_REST (spent-from script)
        C  P2WPKH 84h/0h/0h/0/1, 0.2 BTC, never spent          EXPOSED_ON_SPEND (complete history)
      Writes DIR/scenario.json.
  python3 -I node.py core-sign --keys-secret PATH --psbt IN --out OUT
      walletprocesspsbt in the signer wallet (sign, no finalisation); binary PSBT in and out.
  python3 -I node.py core-v2 --plan PATH --out OUT
      The plan's transaction as Bitcoin Core writes a PSBT by default (createpsbt, then
      utxoupdatepsbt): version 2.
  python3 -I node.py accept --tx HEXFILE      testmempoolaccept; exit 1 when refused
  python3 -I node.py send --tx HEXFILE        sendrawtransaction; prints the txid
  python3 -I node.py mine [--n N]             N blocks to k2-miner; prints the tip hash
  python3 -I node.py confirmations --txid T   prints the confirmations of a transaction
"""

import base64
import json
import os
import subprocess
import sys

CONTAINER = os.environ.get("K2_CORE_CONTAINER", "poc-k1-bitcoind")
CLI = ["docker", "exec", CONTAINER, "bitcoin-cli", "-regtest", "-rpccookiefile=/cookie/.cookie"]
MINER = "k2-miner"
FEE = 3000


def fail(msg):
    print(f"node.py: {msg}", file=sys.stderr)
    sys.exit(1)


def rpc(method, *args, wallet=None, named=None):
    cmd = list(CLI)
    if wallet:
        cmd.append(f"-rpcwallet={wallet}")
    if named is not None:
        cmd.append("-named")
    cmd.append(method)
    for a in args:
        cmd.append(a if isinstance(a, str) else json.dumps(a))
    for k, v in (named or {}).items():
        cmd.append(f"{k}={v if isinstance(v, str) else json.dumps(v)}")
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        fail(f"bitcoin-cli {method}: {p.stderr.strip()[:400]}")
    out = p.stdout.strip()
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return out


def btc(sats):
    return f"{sats / 1e8:.8f}"


def opts(argv):
    o = {}
    i = 0
    while i < len(argv):
        if not argv[i].startswith("--") or i + 1 >= len(argv):
            fail(f"bad argument {argv[i]}")
        o[argv[i][2:]] = argv[i + 1]
        i += 2
    return o


def load_wallet(name, create_named=None):
    loaded = rpc("listwallets")
    if name in loaded:
        return
    names = [w["name"] for w in rpc("listwalletdir")["wallets"]]
    if name in names:
        rpc("loadwallet", name)
    else:
        rpc("createwallet", named=create_named or {"wallet_name": name})


def miner_address():
    load_wallet(MINER)
    return rpc("getnewaddress", "", "bech32", wallet=MINER)


def mine(n, addr=None):
    return rpc("generatetoaddress", n, addr or miner_address())


def find(txid, spk_hex):
    tx = rpc("getrawtransaction", txid, 1)
    for o in tx["vout"]:
        if o["scriptPubKey"]["hex"] == spk_hex:
            return {"outpoint": f"{txid}:{o['n']}", "value_sats": round(o["value"] * 1e8)}
    fail(f"{txid} pays nothing to {spk_hex}")


def fund(o):
    secret = json.load(open(o["keys-secret"]))
    watch = json.load(open(o["watch"]))
    run = secret["run"]
    signer = f"k2-{run}-signer"
    for w in rpc("listwallets"):
        if w.startswith("k2-") and w != MINER:
            rpc("unloadwallet", w)  # wallets of earlier runs stay on disk, unloaded
    addr = miner_address()
    if rpc("getbalances", wallet=MINER)["mine"]["trusted"] < 5:
        mine(101, addr)
    if rpc("getbalances", wallet=MINER)["mine"]["trusted"] < 5:
        fail("the miner wallet has less than 5 BTC after mining 101 blocks")
    rpc("createwallet", named={"wallet_name": signer, "blank": True})
    for r in rpc("importdescriptors", secret["core_import"], wallet=signer):
        if not r.get("success"):
            fail(f"importdescriptors: {r}")

    def receive(form):
        for d in watch["descriptors"]:
            if d["desc"].startswith(form + "(") and not d["internal"]:
                return d["desc"]
        fail(f"no receive descriptor {form}()")

    a_addr = rpc("deriveaddresses", receive("tr"), [0, 0])[0]
    b_addr, c_addr = rpc("deriveaddresses", receive("wpkh"), [0, 1])
    spk = {k: rpc("validateaddress", v)["scriptPubKey"] for k, v in (("A", a_addr), ("B", b_addr), ("C", c_addr))}
    # Core and the descriptors must agree: the signer wallet owns the three addresses.
    for k, v in (("A", a_addr), ("B", b_addr), ("C", c_addr)):
        if not rpc("getaddressinfo", v, wallet=signer).get("ismine"):
            fail(f"the signer wallet does not own {k}")

    t1 = rpc("sendmany", "", {a_addr: 0.5, b_addr: 0.3, c_addr: 0.2}, wallet=MINER)
    mine(1, addr)
    a1, b1, c1 = find(t1, spk["A"]), find(t1, spk["B"]), find(t1, spk["C"])
    # B is spent once: its public key is now on the chain.
    txid, vout = b1["outpoint"].split(":")
    raw = rpc("createrawtransaction", [{"txid": txid, "vout": int(vout)}], {addr: btc(b1["value_sats"] - FEE)})
    signed = rpc("signrawtransactionwithwallet", raw, wallet=signer)
    if not signed["complete"]:
        fail("the spend of B was not signed")
    b_spend = rpc("sendrawtransaction", signed["hex"])
    mine(1, addr)
    t2 = rpc("sendtoaddress", b_addr, 0.4, wallet=MINER)
    t3 = rpc("sendtoaddress", b_addr, 0.05, wallet=MINER)
    tip = mine(1, addr)[-1]
    b2, b3 = find(t2, spk["B"]), find(t3, spk["B"])
    outputs = [
        dict(label="A: P2TR key path, 86h/0h/0h/0/0", script_pubkey=spk["A"], expected="EXPOSED_AT_REST", **a1),
        dict(label="B: P2WPKH 84h/0h/0h/0/0, spent from, funded again", script_pubkey=spk["B"], expected="EXPOSED_AT_REST", **b2),
        dict(label="B: P2WPKH 84h/0h/0h/0/0, second output", script_pubkey=spk["B"], expected="EXPOSED_AT_REST", **b3),
        dict(label="C: P2WPKH 84h/0h/0h/0/1, never spent", script_pubkey=spk["C"], expected="EXPOSED_ON_SPEND", **c1),
    ]
    state = {"run": run, "signer_wallet": signer, "miner_wallet": MINER, "tip": tip,
             "tip_height": rpc("getblockcount"), "b_spend": b_spend, "outputs": outputs,
             "spent_b_outpoint": b1["outpoint"]}
    json.dump(state, open(os.path.join(o["out"], "scenario.json"), "w"), indent=2)
    print(f"node.py fund: run {run}, signer wallet {signer}, 4 outputs funded, tip {state['tip_height']}",
          file=sys.stderr)


def core_sign(o):
    secret = json.load(open(o["keys-secret"]))
    signer = f"k2-{secret['run']}-signer"
    load_wallet(signer)
    b64 = base64.b64encode(open(o["psbt"], "rb").read()).decode()
    r = rpc("walletprocesspsbt", b64, True, "DEFAULT", True, False, wallet=signer)
    out = base64.b64decode(r["psbt"])
    open(o["out"], "wb").write(out)
    v = rpc("decodepsbt", r["psbt"])
    print(f"node.py core-sign: walletprocesspsbt in {signer}: complete={r['complete']}, "
          f"PSBT version {v.get('psbt_version')} returned", file=sys.stderr)


def core_v2(o):
    plan = json.load(open(o["plan"]))
    ins = []
    for i in plan["inputs"]:
        t, n = i["outpoint"].split(":")
        ins.append({"txid": t, "vout": int(n)})
    outs = [{x["address"]: btc(x["value_sats"])} for x in plan["outputs"]]
    p = rpc("createpsbt", ins, outs)
    p = rpc("utxoupdatepsbt", p)
    open(o["out"], "wb").write(base64.b64decode(p))
    print(f"node.py core-v2: createpsbt without psbt_version wrote version "
          f"{rpc('decodepsbt', p).get('psbt_version')}", file=sys.stderr)


def accept(o):
    hexa = open(o["tx"]).read().strip()
    r = rpc("testmempoolaccept", [hexa])[0]
    print(json.dumps(r))
    if not r.get("allowed"):
        fail(f"testmempoolaccept refused: {r.get('reject-reason')}")


def main():
    if len(sys.argv) < 2:
        fail(__doc__)
    cmd, o = sys.argv[1], opts(sys.argv[2:])
    if cmd == "fund":
        fund(o)
    elif cmd == "core-sign":
        core_sign(o)
    elif cmd == "core-v2":
        core_v2(o)
    elif cmd == "accept":
        accept(o)
    elif cmd == "send":
        print(rpc("sendrawtransaction", open(o["tx"]).read().strip()))
    elif cmd == "mine":
        print(mine(int(o.get("n", "1")))[-1])
    elif cmd == "confirmations":
        print(rpc("getrawtransaction", o["txid"], 1).get("confirmations", 0))
    else:
        fail(f"unknown command {cmd}")


if __name__ == "__main__":
    main()
