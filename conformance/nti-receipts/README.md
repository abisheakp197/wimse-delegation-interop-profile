# WIMSE interop projection: signed receipt, pinned verifier, zero-arrival cases

Artifacts for `conformance/schema/nti-receipt-schema.json` (the PR #2 schema). One
signed receipt that conforms to it, a verifier pinned to this revision, and the
two zero-arrival cases that differ only in whether the receiver had sealed the
submission.

Pinned revision: tag **`nti-wimse-receipts-v1`**.

## Files

| Path | What it is |
| --- | --- |
| `receipts/WIMSE-EX-01-execution-observed.json` | Signed receipt, `arrivals: 1`, sealed. Verdict `PASS`. |
| `receipts/WIMSE-A-zero-arrivals-window-open.json` | Signed receipt, `arrivals: 0`, window open at 10 s. Verdict `INCONCLUSIVE`. |
| `receipts/WIMSE-B-zero-arrivals-sealed-submission.json` | Signed receipt, `arrivals: 0`, submission sealed. Verdict `FAIL`. |
| `keys/WIMSE-EX-01.pub` | ML-DSA-87 public key (2592 bytes, hex). All three receipts are signed by it. |
| `verify_wimse_receipt.py` | Verifier. `jsonschema` + `dilithium-py` only. |

The A and B receipts share `receiver_observation.log_id` and `attempt_id`; they
differ in `submission_sealed` and in how far `observed_through` extends. Same
receiver, same attempt, different state of the record.

## Pinned command

```console
$ git clone --depth 1 --branch nti-wimse-receipts-v1 \
    https://github.com/abisheakp197/wimse-delegation-interop-profile.git wimse-pin
$ cd wimse-pin
$ python -m venv .venv && .venv/bin/pip install jsonschema dilithium-py
$ .venv/bin/python conformance/nti-receipts/verify_wimse_receipt.py \
    --receipt conformance/nti-receipts/receipts/WIMSE-EX-01-execution-observed.json \
    --public-key conformance/nti-receipts/keys/WIMSE-EX-01.pub \
    --schema conformance/schema/nti-receipt-schema.json
PASS: Allow arrival_established=True
  receiver observed 1 arrival(s)
  merkle_root      cebc7f7b646f281470395ddb9389a6f402e47beb8240fee239e1640020acaea4
  recomputed_root  cebc7f7b646f281470395ddb9389a6f402e47beb8240fee239e1640020acaea4
  checks           {'schema': 'OK', 'signature': 'OK', 'merkle_root': 'OK'}
```

The A/B contrast in one command:

```console
$ .venv/bin/python conformance/nti-receipts/verify_wimse_receipt.py \
    --pair conformance/nti-receipts/receipts/WIMSE-A-zero-arrivals-window-open.json \
           conformance/nti-receipts/receipts/WIMSE-B-zero-arrivals-sealed-submission.json \
    --public-key conformance/nti-receipts/keys/WIMSE-EX-01.pub \
    --schema conformance/schema/nti-receipt-schema.json
receiver log: log:receiver:tool-host:example-lab:2026-12-13  (shared: True)
  case A: INCONCLUSIVE arrivals=0 sealed=False
  case B: FAIL         arrivals=0 sealed=True
  distinguished: True
```

Exit codes: `0` PASS, `1` FAIL, `2` INCONCLUSIVE, `3` usage or IO error.

## Merkle roots

| Receipt | `merkle_root` |
| --- | --- |
| `WIMSE-EX-01-execution-observed` | `cebc7f7b646f281470395ddb9389a6f402e47beb8240fee239e1640020acaea4` |
| `WIMSE-A-zero-arrivals-window-open` | `4721fa32d97f7917f3a8124a773c1bb868c7c20241ec999c2e55ae11a97a4547` |
| `WIMSE-B-zero-arrivals-sealed-submission` | `ba6f416ac27e0aece5f1561645a575139e6d90ffaa6970e32f2c3bd4af575295` |

Recipe, four leaves, RFC 6962 shape with the project's domain separation:

```text
leaf 1  sha256(canonical(action))
leaf 2  sha256(canonical({"decision": decision}))
leaf 3  sha256(canonical(receiver_observation))
leaf 4  sha256(canonical({"receipt_id": receipt_id, "issued_at": issued_at}))
root    merkle(leaf 1..4), leaf prefix "nti-s5-leaf-v1:", node prefix "nti-s5-node-v1:"
```

`canonical` is UTF-8 JSON with sorted keys and no whitespace. This is the base
`/4` recipe with `receiver_observation` in the third slot where `observed_status`
sits. `signer_id` is covered by the signature, not by the root.

## What the verdict means

The verdict answers one question: **was arrival of this invocation at the
receiver established?**

| `arrivals` | `submission_sealed` | Verdict | Why |
| --- | --- | --- | --- |
| `>= 1` | either | `PASS` | The receiver observed the invocation. |
| `0` | `true` | `FAIL` | Non-arrival is established over the whole submission. |
| `0` | `false` or absent | `INCONCLUSIVE` | The window is open. Absence of arrivals so far is not absence of arrivals. |

`decision` is the signer's pre-execution field. The verifier reports it and
never rewrites it: a receipt can carry `decision: "Allow"` and still come back
`FAIL` on the arrival question, because those are different questions. That is
the point of Case B.

Case A is the spoof this profile exists to stop: a signer asserts zero arrivals
after 10 s of an open window and asks to be believed. The verifier refuses to
award a pass and refuses to award a finding. It says `INCONCLUSIVE`.

## Binding semantics: `receipt_id` and `attempt_id`

`receiver_observation` now carries both, and the schema requires them:

- `receipt_id` is the receipt this observation belongs to. It stops an
  observation being lifted from one receipt and attached to another: the value
  is inside leaf 3, so moving it breaks the root.
- `attempt_id` is the receiver's identifier for the submission attempt. It is
  distinct per retry even when the capability token, grant or proof is shared.
  Sharing a token across two attempts is normal; sharing an `attempt_id` is a
  replay claim.

`log_id` names the append-only log the observation came from, so two
observations can be compared as a sequence. A and B share it deliberately.

## Profile discriminator

`schema` is `const "nti.receipt.pq/4"` and optional, so it cannot separate the
base format from this projection: both carry it. `profile` does that job, and
the schema requires it here.

| `profile` | Meaning | Dispatch |
| --- | --- | --- |
| `"nti.wimse.interop/1"` | WIMSE projection | `receiver_observation` rules, zero-arrival semantics |
| absent | base `nti.receipt.pq/4` | `observed_status` rules |

A verifier MUST dispatch on `profile` and MUST NOT infer the profile from the
presence of `receiver_observation` or `observed_status`. Inferring from field
names lets a producer choose the weaker rule set by renaming a field: a receipt
that omits `receiver_observation` would be read as a base-`/4` artifact and
escape the zero-arrival rule entirely.

If `profile` is present but not recognised, the answer is `INCONCLUSIVE`, not a
fallback to base rules.

Passing one of the four base `/4` receipts to this verifier returns
`INCONCLUSIVE` with an out-of-scope reason and exit `2`. It does not crash and
it does not adjudicate the receipt under the wrong rule set.

## Negative controls

Run against this revision, each must not pass:

| Tampering | Result |
| --- | --- |
| `arrivals` flipped `0` to `1`, signature untouched | `FAIL`, signature |
| `receiver_observation` removed | `FAIL`, schema |
| correct receipt, wrong public key | `FAIL`, signature |
| valid signature, `merkle_root` replaced | `INCONCLUSIVE`, root mismatch |

The last one matters: it is the only way to show the root check is live rather
than dead code, because the signature normally fails first.

## Scope

The private key is not in this repository. The receipts are fixed artifacts; to
re-sign you need a key of your own and the recipe above. `revoked_at` is
carried as `null` in all three receipts: nothing was revoked in these cases.
