"""the kit scenario builder: the eight first regtest scenarios of the plan (P2PK and bare multisig,
P2PKH reuse, same key under another type, P2SH-P2WPKH, P2WSH script revealed then wrapped, P2TR key
and script paths with a P2MR-shaped output whose root a revealed leaf gives, witness versions 2
and 16, a spend reorganised away).

Runs bitcoin-cli inside the kit-regtest-bitcoind container (docker exec): the host never reads the RPC
cookie. Regtest only; every key is a test key derived from the run name.

  python3 -I build.py build --out DIR   scenarios 1 to 8, up to the block that confirms the spend of
                                        scenario 8
  python3 -I build.py reorg --out DIR   scenario 8: that block is reorganised away

Writes in DIR: custody-descriptors.json (listdescriptors of the scanned watch-only wallet),
expected.json (the level each output must get in each mode) and state.json.
"""

import hashlib
import json
import os
import subprocess
import sys
import time

CONTAINER = os.environ.get("KIT_CORE_CONTAINER", "kit-regtest-bitcoind")
CLI = ["docker", "exec", CONTAINER, "bitcoin-cli", "-regtest", "-rpccookiefile=/cookie/.cookie"]
MINER = "kit-miner"
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
# BIP 341's provably unspendable internal key: the Taproot output of scenario 6 has script paths only.
NUMS = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
AT_REST, ON_SPEND, UNDET = "EXPOSED_AT_REST", "EXPOSED_ON_SPEND", "UNDETERMINED"
FEE = 3000


def fail(msg):
    print(f"build.py: {msg}", file=sys.stderr)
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


def varint(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    return b"\xfe" + n.to_bytes(4, "little")


def b58check(payload):
    data = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    n = int.from_bytes(data, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + s


def tagged(tag, data):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()


def leaf_hash(script, version=0xC0):
    return tagged("TapLeaf", bytes([version]) + varint(len(script)) + script)


def branch(a, b):
    return tagged("TapBranch", min(a, b) + max(a, b))


def btc(sats):
    return f"{sats / 1e8:.8f}"


class Builder:
    def __init__(self, out, run):
        self.out = out
        self.run = run
        self.signer = f"kit-{run}-signer"
        self.other = f"kit-{run}-other"
        self.custody = f"kit-{run}-custody"
        self.expected = []
        self.custody_descs = []

    # Keys and descriptors ------------------------------------------------------------------
    def wif(self, label):
        seed = f"kit regtest test key/{self.run}/{label}".encode()
        k = int.from_bytes(hashlib.sha256(seed).digest(), "big") % (N - 1) + 1
        return b58check(b"\xef" + k.to_bytes(32, "big") + b"\x01")

    def pub(self, label):
        d = rpc("getdescriptorinfo", f"pk({self.wif(label)})")["descriptor"]
        return d[d.index("(") + 1 : d.index(")")]

    def xonly(self, label):
        return self.pub(label)[2:]

    def public(self, desc):
        """The public form, with checksum, of a descriptor (private keys allowed)."""
        return rpc("getdescriptorinfo", desc)["descriptor"]

    def with_checksum(self, desc):
        return desc + "#" + rpc("getdescriptorinfo", desc)["checksum"]

    def address(self, desc):
        return rpc("deriveaddresses", self.public(desc))[0]

    def import_private(self, wallet, descs):
        req = [{"desc": self.with_checksum(d), "timestamp": "now"} for d in descs]
        for r in rpc("importdescriptors", req, wallet=wallet):
            if not r.get("success"):
                fail(f"importdescriptors into {wallet}: {r}")

    # Chain helpers ------------------------------------------------------------------------
    def mine(self, n=1):
        return rpc("generatetoaddress", n, self.miner_addr)

    def spk(self, address):
        return rpc("validateaddress", address)["scriptPubKey"]

    def find(self, txid, spk_hex):
        tx = rpc("getrawtransaction", txid, 1)
        for o in tx["vout"]:
            if o["scriptPubKey"]["hex"] == spk_hex:
                return (txid, o["n"], round(o["value"] * 1e8))
        fail(f"{txid} pays nothing to {spk_hex}")

    def fund(self, address, sats):
        txid = rpc("sendtoaddress", address, btc(sats), wallet=MINER)
        return self.find(txid, self.spk(address))

    def fund_scripts(self, outputs):
        """One transaction paying raw scriptPubKeys (no address form), funded by the miner."""
        body = b"".join(sats.to_bytes(8, "little") + varint(len(s)) + s for s, sats in outputs)
        raw = (2).to_bytes(4, "little") + b"\x00" + varint(len(outputs)) + body + bytes(4)
        funded = rpc("fundrawtransaction", raw.hex(), {}, False, wallet=MINER)
        signed = rpc("signrawtransactionwithwallet", funded["hex"], wallet=MINER)
        if not signed["complete"]:
            fail("funding transaction not fully signed")
        txid = rpc("sendrawtransaction", signed["hex"])
        return [self.find(txid, s.hex()) for s, _ in outputs]

    def sign_spend(self, wallet, outs, fee=FEE):
        """A transaction spending `outs` [(txid, vout, sats)] to the miner, signed by `wallet`."""
        total = sum(v for _, _, v in outs)
        raw = rpc("createrawtransaction", [{"txid": t, "vout": n} for t, n, _ in outs],
                  {self.miner_addr: btc(total - fee)})
        signed = rpc("signrawtransactionwithwallet", raw, wallet=wallet)
        if not signed["complete"]:
            fail(f"spend not fully signed by {wallet}: {signed.get('errors')}")
        return signed["hex"]

    def spend(self, wallet, outs, fee=FEE):
        return rpc("sendrawtransaction", self.sign_spend(wallet, outs, fee))

    def expect(self, label, scenario, spk_hex, full, light, bare, p2mr_flag=False, why=""):
        self.expected.append({"label": label, "scenario": scenario, "script_pubkey": spk_hex,
                              "expected": {"full": full, "light": light, "light_bare": bare},
                              "p2mr_pre_activation": p2mr_flag, "why": why})

    # Phases -------------------------------------------------------------------------------
    def setup(self):
        loaded = rpc("listwallets")
        for w in loaded:
            if w.startswith("kit-") and w != MINER:
                rpc("unloadwallet", w)  # wallets of earlier runs stay on disk, unloaded
        if MINER not in loaded:
            names = [w["name"] for w in rpc("listwalletdir")["wallets"]]
            if MINER in names:
                rpc("loadwallet", MINER)
            else:
                rpc("createwallet", named={"wallet_name": MINER})
        self.miner_addr = rpc("getnewaddress", "", "bech32", wallet=MINER)
        height = rpc("getblockcount")
        if height < 200:
            self.mine(200 - height)
        rpc("createwallet", named={"wallet_name": self.signer})
        rpc("createwallet", named={"wallet_name": self.other, "blank": True})
        rpc("createwallet", named={"wallet_name": self.custody, "disable_private_keys": True, "blank": True})

    def build(self):
        w = self.wif
        self.setup()
        pk = {lab: self.pub(lab) for lab in ["K1", "K2", "K3", "K5", "K6", "A", "B", "C", "L1", "L2", "K11", "K12"]}

        # Scenario 1: P2PK and bare multisig 1-of-2.
        s_p2pk = bytes.fromhex("21" + pk["K1"] + "ac")
        s_bare = bytes.fromhex("51" + "21" + pk["K2"] + "21" + pk["K3"] + "52ae")
        self.fund_scripts([(s_p2pk, 1_010_000), (s_bare, 1_020_000)])
        self.mine()
        self.custody_descs += [self.public(f"pk({pk['K1']})"), self.public(f"multi(1,{pk['K2']},{pk['K3']})")]
        self.expect("p2pk", 1, s_p2pk.hex(), AT_REST, AT_REST, AT_REST, why="key in the scriptPubKey")
        self.expect("bare-multisig-1-of-2", 1, s_bare.hex(), AT_REST, AT_REST, AT_REST,
                    why="keys in the scriptPubKey")

        # Scenario 2: P2PKH spent from, then funded again (address reuse), in the scanned wallet.
        a2 = rpc("getnewaddress", "", "legacy", wallet=self.signer)
        o = self.fund(a2, 2_010_000)
        self.mine()
        self.spend(self.signer, [o])
        self.mine()
        self.fund(a2, 2_020_000)
        self.mine()
        self.expect("p2pkh-reused", 2, self.spk(a2), AT_REST, AT_REST, AT_REST,
                    why="its own scriptPubKey was spent from; the spend published the key")

        # Scenario 3: key K5 spent in P2PKH by another wallet, then a P2WPKH output to K5.
        self.import_private(self.other, [f"pkh({w('K5')})"])
        o = self.fund(self.address(f"pkh({pk['K5']})"), 3_010_000)
        self.mine()
        self.spend(self.other, [o])
        self.mine()
        a3 = self.address(f"wpkh({pk['K5']})")
        self.fund(a3, 3_020_000)
        self.custody_descs.append(self.public(f"wpkh({pk['K5']})"))
        # Scenario 4: key K6 spent in P2WPKH by another wallet, then a P2SH-P2WPKH output to K6;
        # and two fresh outputs of the scanned wallet whose keys appear nowhere.
        self.import_private(self.other, [f"wpkh({w('K6')})"])
        o = self.fund(self.address(f"wpkh({pk['K6']})"), 4_010_000)
        self.mine()
        self.spend(self.other, [o])
        self.mine()
        a4 = self.address(f"sh(wpkh({pk['K6']}))")
        self.fund(a4, 4_020_000)
        self.custody_descs.append(self.public(f"sh(wpkh({pk['K6']}))"))
        a4w = rpc("getnewaddress", "", "bech32", wallet=self.signer)
        a4s = rpc("getnewaddress", "", "p2sh-segwit", wallet=self.signer)
        o4w = self.fund(a4w, 4_030_000)
        self.fund(a4s, 4_040_000)
        self.mine()
        self.expect("p2wpkh-key-spent-as-p2pkh", 3, self.spk(a3), AT_REST, AT_REST, UNDET,
                    why="K5 published by a P2PKH spend of another wallet")
        self.expect("p2sh-p2wpkh-key-spent-as-p2wpkh", 4, self.spk(a4), AT_REST, AT_REST, UNDET,
                    why="K6 published by a P2WPKH spend of another wallet")
        self.expect("p2wpkh-fresh", 4, self.spk(a4w), ON_SPEND, UNDET, UNDET,
                    why="never spent in a block, key published nowhere; after the reorganisation a spend "
                        "of it waits in the mempool, which never counts")
        self.expect("p2sh-p2wpkh-fresh", 4, self.spk(a4s), ON_SPEND, UNDET, UNDET,
                    why="never spent, key published nowhere")

        # Scenario 5: 2-of-3 script spent in P2WSH by another wallet, then P2SH-P2WSH of the same script.
        ms_priv = f"multi(2,{w('A')},{w('B')},{w('C')})"
        ms_pub = f"multi(2,{pk['A']},{pk['B']},{pk['C']})"
        self.import_private(self.other, [f"wsh({ms_priv})"])
        o = self.fund(self.address(f"wsh({ms_pub})"), 5_010_000)
        self.mine()
        self.spend(self.other, [o])
        self.mine()
        a5 = self.address(f"sh(wsh({ms_pub}))")
        self.fund(a5, 5_020_000)
        self.mine()
        self.custody_descs.append(self.public(f"sh(wsh({ms_pub}))"))
        self.expect("p2sh-p2wsh-script-spent-as-p2wsh", 5, self.spk(a5), AT_REST, AT_REST, UNDET,
                    why="the witness script was revealed by a P2WSH spend of another wallet")

        # Scenario 6: P2TR key path in the scanned wallet; a script-path spend by another wallet
        # reveals a leaf; a P2MR-shaped output (witness v2) with the same tree, and a P2WPKH output
        # to the revealed leaf's key, in the scanned wallet.
        a6 = rpc("getnewaddress", "", "bech32m", wallet=self.signer)
        self.fund(a6, 6_010_000)
        leaf1 = bytes.fromhex("20" + self.xonly("L1") + "ac")
        leaf2 = bytes.fromhex("20" + self.xonly("L2") + "ac")
        root = branch(leaf_hash(leaf1), leaf_hash(leaf2))
        tr_priv = f"tr({NUMS},{{pk({w('L1')}),pk({self.xonly('L2')})}})"
        tr_pub = f"tr({NUMS},{{pk({self.xonly('L1')}),pk({self.xonly('L2')})}})"
        self.import_private(self.other, [tr_priv])
        o = self.fund(self.address(tr_pub), 6_020_000)
        self.mine()
        txid = self.spend(self.other, [o])
        wit = rpc("getrawtransaction", txid, 1)["vin"][0]["txinwitness"]
        if len(wit) != 3 or bytes.fromhex(wit[1]) != leaf1:
            fail("the Taproot spend did not take the script path of leaf pk(L1)")
        control = bytes.fromhex(wit[2])
        k = leaf_hash(bytes.fromhex(wit[1]), control[0] & 0xFE)
        for i in range(33, len(control), 32):
            k = branch(k, control[i : i + 32])
        if k != root:
            fail("the root recomputed from the revealed leaf differs from the tree's root")
        self.mine()
        s_p2mr = bytes.fromhex("5220") + root
        self.fund_scripts([(s_p2mr, 6_030_000)])
        a6l = self.address(f"wpkh({pk['L1']})")
        self.fund(a6l, 6_040_000)
        self.mine()
        self.custody_descs += [f"raw({s_p2mr.hex()})", self.public(f"wpkh({pk['L1']})")]
        self.expect("p2tr-key-path", 6, self.spk(a6), AT_REST, AT_REST, AT_REST, why="output key in the scriptPubKey")
        self.expect("p2mr-root-of-revealed-leaf", 6, s_p2mr.hex(), AT_REST, UNDET, UNDET, p2mr_flag=True,
                    why="its root is the root of a leaf and path revealed by another wallet's P2TR spend")
        self.expect("p2wpkh-key-in-revealed-leaf", 6, self.spk(a6l), AT_REST, UNDET, UNDET,
                    why="L1 published only inside a Taproot leaf revealed by another wallet")

        # Scenario 7: a witness version 2, 32-byte output and a witness version 16 output.
        s_v2 = bytes.fromhex("5220") + hashlib.sha256(f"kit/{self.run}/unrevealed root".encode()).digest()
        s_v16 = bytes.fromhex("6020") + hashlib.sha256(f"kit/{self.run}/version 16".encode()).digest()
        self.fund_scripts([(s_v2, 7_010_000), (s_v16, 7_020_000)])
        self.mine()
        self.custody_descs += [f"raw({s_v2.hex()})", f"raw({s_v16.hex()})"]
        self.expect("witness-v2-32-bytes", 7, s_v2.hex(), ON_SPEND, UNDET, UNDET, p2mr_flag=True,
                    why="P2MR-shaped, no leaf of its tree revealed")
        self.expect("witness-v16", 7, s_v16.hex(), UNDET, UNDET, UNDET, why="unknown witness version")

        # Scenario 9 (lot M1c): declared off-chain disclosures. A legacy address of the scanned wallet
        # signs a BIP 137 message that the user published; the wallet's P2WPKH account key was given
        # to a third party. Neither changes a level: the report marks the outputs, nothing more.
        a9 = rpc("getnewaddress", "", "legacy", wallet=self.signer)
        self.fund(a9, 9_010_000)
        self.mine()
        message = f"kit regtest {self.run}: this address is mine"
        signature = rpc("signmessage", a9, message, wallet=self.signer)
        armored = ("-----BEGIN BITCOIN SIGNED MESSAGE-----\n" + message + "\n-----BEGIN SIGNATURE-----\n"
                   + a9 + "\n" + signature + "\n-----END BITCOIN SIGNED MESSAGE-----\n")
        write_text(self.out, "signed-message.txt", armored)
        account = None
        for d in rpc("listdescriptors", wallet=self.signer)["descriptors"]:
            if d["desc"].startswith("wpkh(") and not d.get("internal"):
                account = d["desc"].split("]", 1)[1].split("/", 1)[0]
        if not account:
            fail("no P2WPKH account key in the signer wallet")
        write(self.out, "declarations.json", {"disclosed_xpub": account, "signed_address": a9})
        self.expect("p2pkh-declared-signed-message", 9, self.spk(a9), ON_SPEND, UNDET, UNDET,
                    why="never spent, key published nowhere on chain; a signed message published off chain "
                        "marks it, the level does not change")

        # Scenario 8: O1 (K11) and O2 (K12), scanned wallet; T spends both and is confirmed in a block
        # that the reorg phase replaces by a branch where T2 spends O2 only.
        self.import_private(self.signer, [f"wpkh({w('K11')})", f"wpkh({w('K12')})"])
        a8 = self.address(f"wpkh({pk['K11']})")
        o1 = self.fund(a8, 8_010_000)
        o2 = self.fund(self.address(f"wpkh({pk['K12']})"), 8_020_000)
        self.mine()
        t_hex = self.sign_spend(self.signer, [o1, o2])
        t2_hex = self.sign_spend(self.signer, [o2], fee=FEE * 2)
        # Left unconfirmed after the reorganisation: it publishes the key of p2wpkh-fresh.
        mempool_hex = self.sign_spend(self.signer, [o4w])
        t = rpc("sendrawtransaction", t_hex)
        stale = self.mine()[0]
        if t not in rpc("getblock", stale, 1)["tx"]:
            fail("the spend of scenario 8 is not in the block just mined")
        self.expect("p2wpkh-spend-reorganised-away", 8, self.spk(a8), ON_SPEND, UNDET, UNDET,
                    why="its only spend was confirmed in a block that a reorganisation replaced")

        # The scanned wallet: the signer's public descriptors and the outputs above, watch-only.
        req = []
        for d in rpc("listdescriptors", wallet=self.signer)["descriptors"]:
            item = {"desc": d["desc"], "timestamp": "now"}
            if "range" in d:
                item["range"] = [0, 99]
            req.append(item)
        for d in self.custody_descs:
            req.append({"desc": d if "#" in d else self.with_checksum(d), "timestamp": "now"})
        for r in rpc("importdescriptors", req, wallet=self.custody):
            if not r.get("success"):
                fail(f"importdescriptors into the custody wallet: {r}")
        exported = rpc("listdescriptors", wallet=self.custody)
        write(self.out, "custody-descriptors.json", exported)
        write(self.out, "expected.json", self.expected)
        state = {"run": self.run, "miner_address": self.miner_addr, "custody_wallet": self.custody,
                 "stale_block": stale, "stale_height": rpc("getblock", stale, 1)["height"],
                 "reorged_spend": t, "replacement_hex": t2_hex, "mempool_spend_hex": mempool_hex,
                 "kept_output": f"{o1[0]}:{o1[1]}", "tip": rpc("getbestblockhash")}
        write(self.out, "state.json", state)
        print(f"built run {self.run}: {len(self.expected)} expected outputs, "
              f"{len(exported['descriptors'])} descriptors in the scanned wallet; "
              f"scenario 8 spend {t} in block {state['stale_height']} {stale}")


def reorg(out):
    state = json.load(open(os.path.join(out, "state.json")))
    stale, t = state["stale_block"], state["reorged_spend"]
    if rpc("getbestblockhash") != stale:
        fail("the tip is no longer the block of scenario 8; run build again")
    rpc("invalidateblock", stale)
    if t not in rpc("getrawmempool"):
        fail("the reorganised spend did not return to the mempool")
    replacement = rpc("generateblock", state["miner_address"], [state["replacement_hex"]])["hash"]
    if t in rpc("getrawmempool"):
        fail("the reorganised spend is still in the mempool")
    rpc("generatetoaddress", 1, state["miner_address"])
    rpc("reconsiderblock", stale)
    best = rpc("getbestblockhash")
    tips = {x["hash"]: x["status"] for x in rpc("getchaintips")}
    if rpc("getblockheader", stale)["confirmations"] != -1 or tips.get(stale) is None:
        fail("the block of scenario 8 is still on the best chain")
    txid, vout = state["kept_output"].split(":")
    if rpc("gettxout", txid, int(vout)) in (None, ""):
        fail("the output of scenario 8 is not unspent after the reorganisation")
    # A spend that stays in the mempool: no mode may count it.
    pending = rpc("sendrawtransaction", state["mempool_spend_hex"])
    if pending not in rpc("getrawmempool") or rpc("getbestblockhash") != best:
        fail("the unconfirmed spend is not waiting in the mempool")
    state["mempool_spend"] = pending
    state["reorg"] = {"replacement_block": replacement, "stale_status": tips[stale], "best": best,
                      "height": rpc("getblockcount")}
    state["tip"] = best
    write(out, "state.json", state)
    print(f"reorganised: block {state['stale_height']} {stale} is now {tips[stale]}; "
          f"replacement {replacement}; tip {state['reorg']['height']} {best}; "
          f"unconfirmed spend {pending} left in the mempool")


def write(out, name, value):
    with open(os.path.join(out, name), "w") as f:
        json.dump(value, f, indent=2)
        f.write("\n")


def write_text(out, name, text):
    with open(os.path.join(out, name), "w") as f:
        f.write(text)


def main():
    if len(sys.argv) != 4 or sys.argv[1] not in ("build", "reorg") or sys.argv[2] != "--out":
        fail("usage: build.py build|reorg --out DIR")
    out = sys.argv[3]
    os.makedirs(out, exist_ok=True)
    if sys.argv[1] == "build":
        run = os.environ.get("KIT_RUN") or time.strftime("%Y%m%d%H%M%S")
        Builder(out, run).build()
    else:
        reorg(out)


if __name__ == "__main__":
    main()
