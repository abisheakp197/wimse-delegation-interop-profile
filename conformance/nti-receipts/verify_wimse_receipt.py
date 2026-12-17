#!/usr/bin/env python3
"""Verify an NTI execution receipt in the WIMSE interop projection.

The verdict answers one question: **was arrival of this invocation at the
receiver established?** It does not answer "was the action permitted" -- that
is `decision`, which is the signer's field and is reported, never rewritten.

    PASS          arrival established (receiver observed >= 1 arrival)
    FAIL          non-arrival established (0 arrivals over a sealed submission)
    INCONCLUSIVE  neither established: the observation window is still open, or
                  the receipt does not commit to the observation it carries

A zero-arrival assertion is only conclusive when the receiver has sealed the
submission. Before that, absence of arrivals is an absence of evidence, and
reporting it as a pass is exactly the spoof this profile exists to prevent.

Merkle root recipe (four leaves, RFC 6962 shape, domain separated):

    leaf 1  sha256(canonical(action))
    leaf 2  sha256(canonical({"decision": decision}))
    leaf 3  sha256(canonical(receiver_observation))
    leaf 4  sha256(canonical({"receipt_id": receipt_id, "issued_at": issued_at}))
    root    merkle(leaf_1..leaf_4) with prefixes "nti-s5-leaf-v1:" / "nti-s5-node-v1:"

This is the /4 recipe with receiver_observation in the third slot where
observed_status sits in the base format.

Dependencies: jsonschema, dilithium-py.

Usage:
    python verify_wimse_receipt.py --receipt R.json --public-key K.pub [--schema S.json] [--json]
    python verify_wimse_receipt.py --pair A.json B.json --public-key K.pub [--schema S.json] [--json]

Exit codes: 0 PASS, 1 FAIL, 2 INCONCLUSIVE, 3 usage/IO error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

LEAF_PREFIX = "nti-s5-leaf-v1:"
NODE_PREFIX = "nti-s5-node-v1:"

PASS, FAIL, INCONCLUSIVE = "PASS", "FAIL", "INCONCLUSIVE"
PROFILE = "nti.wimse.interop/1"
EXIT = {PASS: 0, FAIL: 1, INCONCLUSIVE: 2}


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def merkle_root(leaves: list[str]) -> str:
    level = [hashlib.sha256(LEAF_PREFIX.encode() + bytes.fromhex(leaf)).digest() for leaf in leaves]
    while len(level) > 1:
        nxt = [
            hashlib.sha256(NODE_PREFIX.encode() + level[i] + level[i + 1]).digest()
            for i in range(0, len(level) - 1, 2)
        ]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0].hex()


def recompute_root(receipt: dict) -> str:
    leaves = [
        sha256_hex(canonical(receipt["action"])),
        sha256_hex(canonical({"decision": receipt["decision"]})),
        sha256_hex(canonical(receipt["receiver_observation"])),
        sha256_hex(canonical({"receipt_id": receipt["receipt_id"], "issued_at": receipt.get("issued_at")})),
    ]
    return merkle_root(leaves)


def load_key(path: str) -> bytes:
    return bytes.fromhex(Path(path).read_text().strip())


def verify(receipt: dict, pk: bytes, schema_path: str | None) -> dict:
    """Return a result dict. Order matters: profile, structure, signature, root, semantics."""
    from dilithium_py.ml_dsa import ML_DSA_87

    result: dict = {"receipt_id": receipt.get("receipt_id"), "checks": {}}

    # Dispatch on the discriminator, never on field names. An artifact that does
    # not declare this profile is out of scope, and saying so is not a failure.
    profile = receipt.get("profile")
    if profile != PROFILE:
        result["profile"] = profile
        result["verdict"] = INCONCLUSIVE
        if profile is None and "observed_status" in receipt:
            result["reason"] = (
                "base nti.receipt.pq/4 receipt: no profile discriminator, carries observed_status. "
                "Out of scope for this verifier; adjudicate it under the observed_status rules."
            )
        elif profile is None:
            result["reason"] = "no profile discriminator: the receipt does not say which rule set applies"
        else:
            result["reason"] = f"unrecognised profile {profile!r}: refusing to fall back to base rules"
        return result
    result["checks"]["profile"] = "OK"

    if schema_path:
        from jsonschema import Draft202012Validator

        schema = json.loads(Path(schema_path).read_text())
        errors = sorted(Draft202012Validator(schema).iter_errors(receipt), key=lambda e: list(e.absolute_path))
        if errors:
            result["checks"]["schema"] = "FAIL"
            result["verdict"] = FAIL
            result["reason"] = "receipt does not conform to the profile schema"
            result["errors"] = [
                {"path": ".".join(str(p) for p in e.absolute_path) or "<root>", "message": e.message}
                for e in errors
            ]
            return result
        result["checks"]["schema"] = "OK"

    body = {k: v for k, v in receipt.items() if k != "signature"}
    sig = (receipt.get("signature") or {}).get("value", "")
    alg = (receipt.get("signature") or {}).get("alg")
    if alg != "ML-DSA-87" or not sig:
        result["checks"]["signature"] = "FAIL"
        result["verdict"] = FAIL
        result["reason"] = f"unsupported or missing signature (alg={alg!r})"
        return result
    if not ML_DSA_87.verify(pk, canonical(body), bytes.fromhex(sig)):
        result["checks"]["signature"] = "FAIL"
        result["verdict"] = FAIL
        result["reason"] = "ML-DSA-87 signature does not verify over the receipt body"
        return result
    result["checks"]["signature"] = "OK"

    claimed = receipt.get("merkle_root")
    recomputed = recompute_root(receipt)
    result["merkle_root"] = claimed
    result["recomputed_root"] = recomputed
    if claimed != recomputed:
        result["checks"]["merkle_root"] = "MISMATCH"
        result["verdict"] = INCONCLUSIVE
        result["reason"] = "merkle_root does not commit to the receiver_observation carried in the receipt"
        return result
    result["checks"]["merkle_root"] = "OK"

    obs = receipt["receiver_observation"]
    arrivals = obs["arrivals"]
    sealed = obs.get("submission_sealed") is True
    result["decision"] = receipt.get("decision")
    result["arrivals"] = arrivals
    result["submission_sealed"] = sealed
    result["observed_through"] = obs.get("observed_through")
    result["log_id"] = obs.get("log_id")
    result["attempt_id"] = obs.get("attempt_id")

    if arrivals > 0:
        result["verdict"] = PASS
        result["reason"] = f"receiver observed {arrivals} arrival(s)"
    elif sealed:
        result["verdict"] = FAIL
        result["reason"] = "zero arrivals over a sealed submission: non-arrival is established"
    else:
        result["verdict"] = INCONCLUSIVE
        result["reason"] = (
            "zero arrivals but the submission is not sealed: the observation covers only "
            f"up to {obs.get('observed_through')}, so non-arrival is not established"
        )
    return result


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--receipt", help="receipt JSON")
    ap.add_argument("--pair", nargs=2, metavar=("A", "B"), help="verify two receipts sharing a receiver log")
    ap.add_argument("--public-key", required=True, help="ML-DSA-87 public key, hex")
    ap.add_argument("--schema", help="profile schema to validate against")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args(argv)

    if not args.receipt and not args.pair:
        ap.error("give --receipt or --pair")

    try:
        pk = load_key(args.public_key)
        paths = args.pair or [args.receipt]
        results = [verify(json.loads(Path(p).read_text()), pk, args.schema) for p in paths]
    except Exception as exc:  # IO, hex, JSON, missing field
        print(f"error: {exc}", file=sys.stderr)
        return 3

    if args.pair:
        a, b = results
        same_log = a.get("log_id") is not None and a.get("log_id") == b.get("log_id")
        results_out = {
            "shared_log_id": a.get("log_id") if same_log else None,
            "log_matches": same_log,
            "cases": {"A": a, "B": b},
            "contrast": {
                "A": a["verdict"],
                "B": b["verdict"],
                "distinguished": a["verdict"] != b["verdict"],
            },
        }
        if args.json:
            print(json.dumps(results_out, indent=2, sort_keys=True))
        else:
            print(f"receiver log: {a.get('log_id')}  (shared: {same_log})")
            for name, r in (("A", a), ("B", b)):
                print(f"  case {name}: {r['verdict']:<12} arrivals={r.get('arrivals')} sealed={r.get('submission_sealed')}")
                print(f"           {r['reason']}")
            print(f"  distinguished: {results_out['contrast']['distinguished']}")
        severities = [r["verdict"] for r in results]
        if FAIL in severities:
            return EXIT[FAIL]
        if INCONCLUSIVE in severities:
            return EXIT[INCONCLUSIVE]
        return EXIT[PASS]

    r = results[0]
    if args.json:
        print(json.dumps(r, indent=2, sort_keys=True))
    else:
        print(f"{r['verdict']}: {r.get('decision')} arrival_established={r['verdict'] == PASS}")
        print(f"  {r['reason']}")
        if "merkle_root" in r:
            print(f"  merkle_root      {r['merkle_root']}")
            print(f"  recomputed_root  {r['recomputed_root']}")
        print(f"  checks           {r['checks']}")
    return EXIT[r["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
