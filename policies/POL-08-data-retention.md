# POL-08: Data retention and deletion

Policy ID: POL-08
Severity: medium

## Policy
Personal data is kept only as long as its documented retention period and is deleted everywhere it was copied when that period ends or the person asks.

## Requirements
- Tables and stores holding personal data have a retention period and an automated purge job or TTL.
- Account-deletion and erasure requests remove the data from every store: primary database, caches, search indexes, object storage and analytics copies.
- Personal data is not copied into logs, caches or exports without an expiry.
- Soft-deleted personal data is purged within 30 days.

## Violations (what reviewers and the checker flag)
- A deletion function that removes the database row but not the cached copy, uploaded files or search index entry.
- Caching personal data with no TTL.
- Writing exports of personal data to permanent storage with no expiry.

## Compliant pattern
Writes of personal data set a TTL/expiry, and delete paths cover each store the data was written to.

## How to report
Cite this policy as POL-08. Report a violation only when the code shown does something these requirements forbid, or clearly omits something they require for the data or operation it handles.
