# ADR 0001 — Cryptographic agility and post-quantum readiness for audit evidence

**Proposed for security review · 2026-12-31**

## Decision

Keep optional HMAC-SHA256 for the v2 audit ledger. Keep signing and verification in
the Python standard library. Defer public-key signatures until an independent
reviewer needs to authenticate an export without gaining authority to sign it.

The Guardrails scanner environment has its own dependency lock. Updating
`cryptography` there leaves the ledger format, accepted algorithms and runtime
dependencies unchanged. Mellyn makes no claim of post-quantum signature support.

## What a reviewer can establish today

Consider an auditor who receives a log that ends at a clean shutdown. Every entry
can be genuine even if the operator later restarted Mellyn and recorded more events.

- **Consistency.** An unkeyed hash chain lets the auditor check how entries link
  together. Anyone able to replace the entire file can also recompute the chain.
- **Authentication.** With signing enabled and the key protected, HMAC lets a
  trusted operator detect changes by someone who can write the log but lacks the
  key. Anyone given the verification secret can also generate valid tags. Keep
  that secret inside the operator's trust boundary.
- **Completeness.** To establish the expected end, compare against a trusted
  checkpoint or sequence and hash retained outside the log writer's control.
  An older signed shutdown seal can still be valid. Without independent end
  evidence, keep the default `VALID PREFIX, END UNPROVEN` result (exit 3).

See [threat TM-06](../THREAT_MODEL.md) and the
[rollback and checkpoint tests](../../tests/test_audit_integrity_and_durability.py).

## When to revisit

If an external auditor needs offline verification, first assess a detached
signature over a versioned export manifest. Bind the ledger identity, sequence
range, end hash and exact file digests. An auditor could verify that the signer
endorsed those bytes. The auditor would still need a trusted public key obtained
independently and a way to establish which export is current. A signature alone
cannot establish that the writer recorded every event truthfully.

| Candidate | Reason to evaluate | Evidence needed |
| --- | --- | --- |
| [ES384](https://www.rfc-editor.org/rfc/rfc7518#section-3.4) | A recipient already verifies JWS with P-384 and SHA-384. | Verify an export with the recipient's implementation, including its signature encoding. |
| [ML-DSA-65](https://csrc.nist.gov/pubs/fips/204/final) | A recipient requires post-quantum signatures or the retention policy calls for them. | Confirm independent verifier and backend support. Measure artifact size and verification cost on target systems. |

Before adopting either option, document key custody, rotation, revocation and
how reviewers verify historical exports. Test a known-good external fixture and
reject a changed file, wrong key, unsupported algorithm or unsigned substitution.
Keep rollback tests separate. A local sign-and-verify round trip alone cannot
demonstrate interoperability.

The [signing interfaces](../../src/mellyn/core/audit_signing.py) separate signing
from verification. The current algorithm allowlist still accepts only
`hmac-sha256`. Any change to that boundary requires a separate security review.
