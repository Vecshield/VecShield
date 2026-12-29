# ADR 0006: An erasure covers one store, and so does forgetting

Status: accepted (2026-12-04)

## Context

A subject can be erased three ways: directly through the API (one store, one
person), through a DSAR (several stores, a second person where separation of
duties applies), and from the CLI (one store, connected by command-line
options, with no deployment state). The three had drifted apart. A direct
erasure dropped the subject's index rows in every store, though it had deleted
data from only one. A DSAR erasure dropped none and sealed no receipt. The CLI
receipt held the raw subject.

Two of the choices made in bringing them back together look odd from the code
alone, so they are recorded here.

## Decision

1. **Forgetting is per store.** When an erasure from a store is verified, the
   subject's subject-index rows for *that store* are dropped, and no others.
   The reason for forgetting at all is that an index that outlived the chunks
   it pointed at is a standing record that a particular person asked to be
   forgotten. That holds only for the store whose chunks were deleted and
   verified. Rows for other stores still point at data that is there, and they
   are how the next request about the subject finds it.
   `ScanHistory.forget_subject` takes the store as a required argument, so
   "forget everywhere" cannot happen by omission.

2. **A receipt produced outside a deployment does not name the subject.** The
   CLI can erase with no state directory: no audit log, no subject salt, no
   index. Its receipt then carries `"subject": null` and says it was produced
   outside a deployment, rather than the raw identifier or a key made with a
   one-off salt. A receipt is kept as evidence, often for years. One holding
   the identifier would itself be a record of the person. A key made with a
   salt nobody keeps looks like an identifier but can never be checked. With
   `--state-dir`, the CLI erases as the server does: the receipt is sealed in
   the audit chain and names the subject by its subject key. (This takes
   effect when CLI erasure moves onto the same erasure path as the server;
   until then the CLI receipt still holds the raw subject.)

## Considered options

- **Forget everywhere once any store is erased** (the old behaviour). Rejected:
  it hides the subject's remaining data from the index.
- **Forget only once every store holding the subject is erased.** Rejected: a
  verified erasure would leave its own store's rows behind until unrelated
  stores were dealt with, and "every store" changes as stores are registered.
- **Require a state directory for CLI erasure.** Rejected: the CLI is also the
  out-of-band path where no server exists.
