# Evidence ledger — cordon-verification

Generated 2026-12-03 from a clean shallow clone at `HEAD`.

| Claim | Command | Verdict |
|---|---|---|
| Repository is cloneable | `gh repo clone zkzWilliamzhou/cordon-verification` | PASS |
| Tests are runnable | `python3 -m unittest discover -s tests -q` | FAIL |
| README is present | `test -f README.md` | PASS |

## Observed output (first 30 lines)

```text
======================================================================
ERROR: test_at05_signature_roundtrip (test_cordon.TestPin.test_at05_signature_roundtrip)
----------------------------------------------------------------------
Traceback (most recent call last):
  File "/private/var/folders/62/lq64tx1173zbb5wlrbwfbqs80000gn/T/ev-9iyf2kxz/cordon-verification/tests/test_cordon.py", line 227, in test_at05_signature_roundtrip
    pin.keygen(keys)  # needs CORDON_KEY_PASSPHRASE in env
    ~~~~~~~~~~^^^^^^
  File "/private/var/folders/62/lq64tx1173zbb5wlrbwfbqs80000gn/T/ev-9iyf2kxz/cordon-verification/src/cordon/pin.py", line 67, in keygen
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
ModuleNotFoundError: No module named 'cryptography'

======================================================================
ERROR: test_at05_wrong_key_rejected (test_cordon.TestPin.test_at05_wrong_key_rejected)
----------------------------------------------------------------------
Traceback (most recent call last):
  File "/private/var/folders/62/lq64tx1173zbb5wlrbwfbqs80000gn/T/ev-9iyf2kxz/cordon-verification/tests/test_cordon.py", line 243, in test_at05_wrong_key_rejected
    pin.keygen(k1)
    ~~~~~~~~~~^^^^
  File "/private/var/folders/62/lq64tx1173zbb5wlrbwfbqs80000gn/T/ev-9iyf2kxz/cordon-verification/src/cordon/pin.py", line 67, in keygen
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
ModuleNotFoundError: No module named 'cryptography'

----------------------------------------------------------------------
Ran 55 tests in 4.764s

FAILED (errors=2)
```

Exit code: `1`

## Limits

This ledger records **runnable smoke evidence only**. It does not prove correctness, security, or fitness for production. Commands were executed locally on 2026-12-03; CI status must be checked separately on GitHub Actions.
