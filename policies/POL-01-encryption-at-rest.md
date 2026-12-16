# POL-01: Encryption of data at rest

Policy ID: POL-01
Severity: critical

## Policy
Sensitive data must be encrypted whenever it is stored: databases, files, object storage, caches, queues and backups.

## Requirements
- Sensitive data means personal data, credentials and tokens, health, payment and financial data, and customer content.
- Encrypt with AES-256-GCM (or another authenticated cipher) or a managed KMS/envelope-encryption service. Keys come from a KMS or secret manager, never from code.
- Object storage buckets and managed databases must have server-side encryption turned on; code that creates them must set it explicitly.
- Field-level encryption is required for national IDs, payment card data and health records, even inside an encrypted database.
- Temporary files and exports holding sensitive data are encrypted or deleted as soon as they are used.

## Violations (what reviewers and the checker flag)
- Writing personal or health data to a file, cache or bucket in plaintext (e.g. `json.dump(patient, open(path, 'w'))`).
- Creating an S3 bucket or uploading objects with no `ServerSideEncryption` / bucket encryption configuration.
- Storing card numbers, SSNs or medical records in a database column without field-level encryption.
- Hardcoding or generating an encryption key in source code.

## Compliant pattern
Data is passed through an approved encryption helper (KMS client, `cryptography` AESGCM/Fernet with a key loaded from the secret manager) before being written, or the storage call sets encryption explicitly.

## How to report
Cite this policy as POL-01. Report a violation only when the code shown does something these requirements forbid, or clearly omits something they require for the data or operation it handles.
