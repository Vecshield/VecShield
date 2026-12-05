# VecShield

VecShield inspects vector stores for sensitive data, isolation gaps and risky
configuration, and carries out the remediations and data-subject erasures that
follow from what it finds.

## Language

### Subjects and erasure

**Subject**:
The person an **Erasure** or **DSAR** is about, named by an identifier such as
an email address or phone number.
_Avoid_: data subject, user, identifier

**Erasure**:
Deleting a **Subject**'s chunks from one store and verifying that the store no
longer serves them. An erasure always concerns exactly one store.
_Avoid_: deletion, purge, forget

**DSAR**:
A recorded request to carry out **Erasures** of one **Subject** across one or
more stores, executed by a second person where separation of duties applies.
In VecShield a DSAR is always an erasure request; there is no access or export
kind.
_Avoid_: rights request, erasure request

**Erasure receipt**:
The record of one **Erasure**: what was deleted, how it was verified, and what
was not covered. Within a deployment it is sealed in the hash-chained audit log
and names the **Subject** only by **Subject key**; produced outside one, it
does not name the **Subject** at all.
_Avoid_: certificate, proof

**Subject index**:
The keyed record of which stores and collections a **Subject**'s identifiers
were seen in, holding no identifier in clear.
_Avoid_: PII map

**Subject key**:
The keyed, one-way hash that names a **Subject** in the audit log and in
**Erasure receipts** without revealing who they are.

**Forget**:
To drop a **Subject**'s **Subject index** rows for a store once an **Erasure**
from that store is verified.
