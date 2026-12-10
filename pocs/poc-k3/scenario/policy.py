"""POC-K3: writes the policy file (TOML) of a smoke run. Standard library only.

  python3 -I policy.py --keys KEYS_PUBLIC_JSON --dest DESCRIPTOR [--dest DESCRIPTOR ...]
                       --hours open|closed --out FILE

The approvers are the keys named treasury-1, treasury-2 and risk-1 in KEYS_PUBLIC_JSON (written by
k3-approver keygen); the log key is the one named log. The cap is 1.5 BTC per batch; one approval
up to 0.5 BTC, two above, three above 1 BTC. Allowed hours, in UTC:

  open    from an hour before now to two hours after (split at midnight), so the run's gates fall
          inside;
  closed  from three to four hours after now, so the run's gates fall outside.
"""

import datetime as dt
import json
import sys

DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]


def opts(argv):
    o = {"dest": []}
    i = 0
    while i < len(argv):
        if not argv[i].startswith("--") or i + 1 >= len(argv):
            sys.exit(f"policy.py: bad argument {argv[i]}")
        k, v = argv[i][2:], argv[i + 1]
        if k == "dest":
            o["dest"].append(v)
        else:
            o[k] = v
        i += 2
    return o


def windows(start, end):
    """Windows of the form 'Wed 09:13-12:14' covering [start, end), split at midnight."""
    start = start.replace(second=0, microsecond=0)
    if end.second or end.microsecond:
        end = end.replace(second=0, microsecond=0) + dt.timedelta(minutes=1)
    out = []
    cur = start
    while cur < end:
        midnight = cur.replace(hour=0, minute=0) + dt.timedelta(days=1)
        seg_end = min(end, midnight)
        last = "24:00" if seg_end == midnight else seg_end.strftime("%H:%M")
        out.append(f"{DAYS[cur.weekday()]} {cur.strftime('%H:%M')}-{last}")
        cur = seg_end
    return out


def main():
    o = opts(sys.argv[1:])
    keys = {k["name"]: k["key"] for k in json.load(open(o["keys"]))["keys"]}
    now = dt.datetime.now(dt.timezone.utc)
    if o["hours"] == "open":
        wins = windows(now - dt.timedelta(hours=1), now + dt.timedelta(hours=2))
    elif o["hours"] == "closed":
        wins = windows(now + dt.timedelta(hours=3), now + dt.timedelta(hours=4))
    else:
        sys.exit("policy.py: --hours open or closed")
    if not o["dest"]:
        sys.exit("policy.py: at least one --dest")
    q = json.dumps
    lines = [
        f"# POC-K3 test policy ({o['hours']} hours), written {now.strftime('%Y-%m-%dT%H:%M:%SZ')}. Regtest only.",
        "[policy]",
        "version = 1",
        'name = "poc-k3 regtest custody"',
        'network = "regtest"',
        "",
        "[limits]",
        "max_sats_per_batch = 150_000_000      # 1.5 BTC per batch (one plan, one transaction)",
        "max_fee_sats_per_batch = 20_000",
        "max_feerate_sat_vb = 50.0",
        f"windows_utc = [{', '.join(q(w) for w in wins)}]",
        "",
        "[destinations]",
        "allowed_descriptors = [",
        *[f"    {q(d)}," for d in o["dest"]],
        "]",
        "",
        "[approvals]",
        "quorum = 1                            # one approval up to 0.5 BTC",
        "approvers = [",
        *[f"    {{ name = {q(n)}, key = {q(keys[n])} }}," for n in ("treasury-1", "treasury-2", "risk-1")],
        "]",
        "",
        "[[approvals.thresholds]]",
        "above_sats = 50_000_000               # above 0.5 BTC: two approvals",
        "quorum = 2",
        "",
        "[[approvals.thresholds]]",
        "above_sats = 100_000_000              # above 1 BTC: three",
        "quorum = 3",
        "",
        "[log]",
        f"key = {q(keys['log'])}",
        "",
    ]
    open(o["out"], "w").write("\n".join(lines))
    print(f"policy.py: {o['out']}: windows {', '.join(wins)}", file=sys.stderr)


if __name__ == "__main__":
    main()
