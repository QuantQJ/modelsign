# Follow-on policy work (not implemented in the RFC 3161 branch)

Keep these independent of KMS signing. Do not market timestamping as revocation,
rollback prevention, or global transparency.

1. Signed model identity and security epoch: add a stable, namespace-scoped
   model_id and nonnegative integer security_version inside the signed card.
   Deployments can enforce an explicit floor; stateful high-water marks require
   atomic locking, persistence, tenant/key scoping, recovery and an explicit
   administrative downgrade procedure. Never order versions using signed_at.
   A first-use cache alone cannot detect an initial replay, and deleting/resetting
   it loses its protection. Require trusted publisher identity before updating it.
2. Root-signed trust bundles: schema must bind issuer, audience, bundle sequence,
   issuance/expiry, full public-key identity and key-status policy. Freshness needs
   a trusted clock and/or externally pinned bundle sequence; signed issue times
   alone do not prevent replay within the validity window. Revocation policy must
   distinguish compromise from administrative retirement. A conservative
   key_compromise policy can reject all artifacts, including historical ones.
   A timestamp is an upper bound on signature existence: it does not prove signing
   happened after a key's valid_from time or establish the actual compromise time.
   Interval policy must account for TSA accuracy, not compare bare strings.
3. Transparency: inclusion in a signed tree proves membership in that particular
   tree, not global visibility, freshness, uniqueness or freedom from split views.
   Those properties require pinned/witnessed checkpoints, consistency proofs,
   freshness policy and/or gossip. An older valid inclusion proof is replayable.
   Store external proof appendages outside their own hashed payload to avoid
   self-reference; keep the exact envelope digest and log identity explicit.

No trust-bundle schema, commercial hosting promise or compliance claim is shipped
here. Those are separate designs with separate failure-mode tests.
