# ADR 0007 — Tenant isolation for a declared retrieval role

## Context

The exhaustive sweep in [ADR 0001](0001-exhaustive-tenant-isolation.md)
tests filters through the audit connection. An auditor can read an entire
table even when PostgreSQL limits each application session to one tenant.

## Decision

Connectors may implement `row_security_isolation(collection, tenant_field)`.
For shared tables the isolation probe requests evidence about the declared
retrieval role. Missing evidence preserves the existing HIGH finding.
PostgreSQL checks role membership, ownership, row security and the applicable
read policies. The connector recognises a narrow set of tenant equalities
described in the [pgvector guide](../pgvector.md#row-level-security-and-tenant-isolation).
It keeps policy text out of stored audit evidence because SQL can include
private values.

## Consequences

Recognised policies produce a LOW review finding. A predicate bound to
`CURRENT_USER` can accompany a passing exhaustive sweep. A predicate bound
to a session setting requires review of the application and leaves coverage
incomplete. A leak always fails. Complex policies may need manual review
even when they are sound.
