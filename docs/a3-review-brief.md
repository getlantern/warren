# A3 protocol review: brief for human reviewers

DESIGN.md's *Next steps* step A3 asks for two reviews before private groups
ship: an independent review of the Ed25519 blinding and expanded-key signer
in `group/keys`, and a human review of what the formal model doesn't cover:
join and rejoin sessions, invite-use counting, and the retry grace window.

The independent review is done: Codex (OpenAI) reviewed `group/keys` and
made a first pass over the rest, on 2026-12-02 at `f58c831`. This brief
says what it covered, what came of it, and what it leaves to you. Start
with *Open questions*; the design is in `docs/groups-design.md` (*Invites*,
which covers rejoining, and *Removal*).

## What the independent review found

**Cryptography: no exploitable defect** in the blinding, the expanded-key
signer or sealing. It reimplemented the derivation and signing in Python
and matched the pinned test vectors.

- Blinding (`group/keys/keys.go:54`, `group/keys/identity.go:156`, `:237`):
  the factor is HKDF-SHA256 from the group secret `G` with a fixed-width
  period, the scalar a SHA-512 reduction mod l of the factor and the
  member's key; public and private paths agree, encodings are canonical
  and subgroup-checked, labels separate every use. Without `G`, rendezvous
  keys don't link to identities or across periods (an assessment under the
  usual assumptions, not a proof). With `G`, every period's mapping is
  computable; a leaked blinded scalar plus its factor gives back the
  identity scalar.
- Signing (`group/keys/identity.go:181`, with the blinded nonce prefix
  derived at `:237`): the nonce prefix hashes the identity's secret prefix
  with the factor, so nonces are secret and differ
  across periods and groups; signatures verify as pure Ed25519 (RFC 8032).
  Unlike Tor's published A.2 formula, the prefix includes the factor, which
  is safer here; keep it.
- The `crypto.Signer` adapter (`group/keys/identity.go:54`) refuses
  prehashed and context modes rather than signing them as plain Ed25519.
- Sealing (`group/keys/seal.go:31`): a fresh ephemeral X25519 key per seal,
  HKDF over the ECDH secret, XChaCha20-Poly1305 with the context as
  associated data; the all-zero nonce is safe because each key is fresh.
  Sealing doesn't authenticate the sender: signed roster operations do.

**Join, rejoin and invite accounting**: it walked twelve cases (forged
joins, replays, rejoins as admissions, delayed approvals, concurrent
overspending, replayed operations, fabricated approval evidence, use past
expiry, removal after issuance, lost answers, roster-only rejoins, oversized
answers) and found each handled, except the two below.

## Fixed since

- **F1, invite connections lacked transport limits** (#52): an unverified
  invite caller could open unbounded streams and QUIC connections. Invite
  sessions now get member sessions' limits (`serveOptions`, one connection,
  8 streams).
- **F2, a killed invite stayed a locator** (#53): a removal marked earlier
  invites dead, but the issuer kept listening until expiry plus an hour,
  so a removed member holding its old link could find the issuer. Once a
  node folds the removal, those invites refuse new callers at once, and the
  host authorizes a caller by the kind of key it called; their listeners
  are removed promptly, and a removal that fails is retried at the next
  `Tick`. A joiner stranded mid-join by a removal needs a fresh invite (the
  trade-off chosen).

## Open questions

These are design decisions, not bugs found. Each has a concrete scenario.

### Q1: is `RetryGrace` a hard deadline, or a cleanup policy?

`join.RetryGrace` (`group/join/invite.go:119`) is an hour past expiry
during which a joiner whose answer was lost may ask again. The retry
exception in `admit` (`group/join/session.go:363`) has no time limit of its
own: the runtime enforces the hour only by removing listeners as it rotates
(`group/node/invites.go:67`). A connection already open, a late `Tick`, or
a standalone `join.Serve` caller can answer a valid member's retry after
the hour. It never admits an outsider. Should the deadline be checked in
admission, and open sessions bounded by it?

**Decided: a deadline.** Admission refuses a retry past `Invite.Deadline`
(expiry plus `RetryGrace`), and `join.Answer` and the node's join session
end there.

### Q2: how does retry state survive an issuer restart?

Invite private keys (`join.Issued`) and the receipts of rejoins answered
with the roster alone (`Issued.Answered`, `group/join/invite.go:141`) are
held only in memory. After a restart the issuer can't listen for its
invites unless the app restores them, and even restored, losing `Answered`
strands a rejoiner whose answer was lost: no roster operation records that
approval, so after the invite expires or is spent its retry is refused.
What should persist, and should receipts be saved before an answer is
acknowledged?

**Decided: persist receipts.** `join.Issued` encodes itself, key and
receipts included (`MarshalBinary`). `AdminConfig.Persist` saves a
receipt before its answer is made, and refuses the rejoiner if saving
fails. A node with `Config.Invites` saves each invite it issues and each
receipt, deletes an invite once it's dropped, and serves the invites
passed back as `Config.Issued` after a restart.

### Q3: should sending the answer hold the group?

`join.Answer` writes its response inside `Node.Do`
(`group/node/invites.go:218`), which holds the group exclusively. An
approved joiner, or a member retrying, can stop reading a large answer and
exhaust flow control, holding the group until the session times out:
synchronization and the application of removals wait meanwhile. One stall
is bounded by the timeout; repeated ones aren't. Should the answer be
committed and snapshotted under `Do` and sent after releasing it?

**Decided: send after releasing.** `join.Prepare` decides, commits and
encodes the answer under `Do`; `Reply.Send` writes it once the group is
free (`join.Answer` is the two together, for a standalone caller).

## Where to look

- `docs/groups-design.md`: *Invites* for invites, retries and rejoining,
  *Removal* for the grace window.
- `group/join`: `Issue` and the invite link (`invite.go`), the session
  (`session.go`: `Serve`, `Verify`, `Answer`, `admit`, `Join`).
- `group/roster`: invite accounting (`InviteState`, `Usable`; uses counted
  and invites killed in the fold, `roster.go:426`, `:431`, `:634`).
- `group/node/invites.go`: issuing, listening and rotating, serving joins.
- Tests: `group/join/join_test.go`, `group/roster/invite_test.go`,
  `group/node/invites_test.go`; `go test ./group/...` runs them.

The independent review's full report, with every case and file reference,
is kept with the project notes; ask for it if it would help.
