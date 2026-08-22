# ChainVote — Identity Realm Architecture Spec (Phase 2)

**Version:** 0.2.0-prototype  
**Status:** IMPLEMENTED & VERIFIED (Phase 2)  
**Security Classification:** Identity Realm (Decoupled from Ballot Realm)  
**Prototype Scope Notice:** Research prototype exclusively utilizing synthetic mock voter data. No connection to Aadhaar, UIDAI, ECI, or live government systems.

---

## 1. Subsystem Overview

The **ChainVote Identity Realm** provides mock voter registration, profile storage, authentication credential verification, multi-factor authentication (MFA), and session management for the ChainVote digital voting research framework.

In alignment with the core architectural principle of **Identity / Ballot Separation**, the Identity Realm handles exclusively *who can participate* and never possesses visibility into *what choices are made*.

```
+-----------------------------------------------------------------------------------+
|                               IDENTITY REALM                                      |
|                                                                                   |
|  +--------------------+     +---------------------+     +----------------------+  |
|  | Mock Registration  | --> | Argon2id & MFA      | --> | Active Session       |  |
|  | & Synthetic Rolls  |     | Credential Checker  |     | Management (Bearer)  |  |
|  +--------------------+     +---------------------+     +----------------------+  |
|            |                           |                           |              |
|            v                           v                           v              |
|  +-----------------------------------------------------------------------------+  |
|  |             SQL Database: voters, sessions, security_audit_logs             |  |
|  |  (ZERO ballot fields, ZERO choices, ZERO ciphertexts, ZERO tracking codes)  |  |
|  +-----------------------------------------------------------------------------+  |
+-----------------------------------------------------------------------------------+
                                          |
                                          | Cryptographic Airgap
                                          | (Blind Signatures / Pseudonymous Tokens)
                                          v
+-----------------------------------------------------------------------------------+
|                                BALLOT REALM                                       |
|  (Future Phases: Homomorphic ElGamal Encrypted Ballots, Merkle Bulletin Board)   |
+-----------------------------------------------------------------------------------+
```

---

## 2. Mock Voter Data Architecture

To ensure strict compliance with research and privacy constraints, all voter records in this subsystem are synthetic mock entities:

1. **Synthetic EPIC Format:** Enforces prefix `MOCK-` (e.g. `MOCK-IND-KA-094181`). Inputs missing this prefix are rejected to prevent confusion with real government IDs.
2. **Synthetic Internal Identifier:** Formatted as `CV-MOCK-XXXXXX` (e.g. `CV-MOCK-000001`).
3. **No Real PII:** All names, dates of birth, emails, and phone numbers are generated exclusively for demonstration and automated testing.

### Seed Dataset (`data/mock_voters.json`)
The prototype includes a predefined seed dataset covering distinct test profiles:
- Standard eligible active voter without MFA (`CV-MOCK-000001`)
- Eligible active voter with MFA enabled (`CV-MOCK-000002`)
- Overseas diaspora mock voter (`CV-MOCK-000003`)
- Administratively suspended mock voter (`CV-MOCK-000004`)
- Underage mock citizen profile (`CV-MOCK-000005`)
- Senior citizen mock voter profile (`CV-MOCK-000006`)
- Electoral roll disqualified profile (`CV-MOCK-000007`)

---

## 3. Database Schema

The Identity Realm database schema is managed via SQLAlchemy and deployed to SQLite in this prototype.

### 3.1 `voters` Table

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | Integer | Primary Key, Auto-increment | Internal surrogate row ID |
| `voter_id` | String(64) | Unique, Indexed, Not Null | Public synthetic ID (`CV-MOCK-XXXXXX`) |
| `epic_number` | String(64) | Unique, Indexed, Not Null | Synthetic mock EPIC number (`MOCK-IND-...`) |
| `full_name` | String(255) | Not Null | Synthetic demo citizen name |
| `date_of_birth` | Date | Not Null | Date of birth for eligibility evaluation |
| `constituency_code` | String(64) | Indexed, Not Null | Parliamentary/Assembly constituency code |
| `state_code` | String(8) | Indexed, Not Null | State / UT postal code (e.g. `KA`, `DL`) |
| `email` | String(255) | Unique, Indexed, Not Null | Contact email for notifications |
| `password_hash` | String(255) | Not Null | Argon2id password hash string |
| `mfa_secret` | String(128) | Nullable | Base32 TOTP secret key |
| `mfa_enabled` | Boolean | Default False, Not Null | Multi-factor activation flag |
| `is_active` | Boolean | Default True, Not Null | Administrative account activation flag |
| `is_eligible` | Boolean | Default True, Not Null | Electoral roll qualification status |
| `failed_login_attempts`| Integer | Default 0, Not Null | Brute-force failure counter |
| `locked_until` | DateTime | Nullable | Timestamp until account lockout expires |
| `created_at` | DateTime | Default UTC, Not Null | Account creation timestamp |
| `updated_at` | DateTime | Default UTC, Not Null | Record update timestamp |

### 3.2 `sessions` Table

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | Integer | Primary Key, Auto-increment | Internal surrogate row ID |
| `session_id` | String(64) | Unique, Indexed, Not Null | Public session reference (`sess-...`) |
| `voter_id` | String(64) | Indexed, Not Null | Associated synthetic voter ID |
| `token_hash` | String(64) | Unique, Indexed, Not Null | SHA-256 hash of client bearer token |
| `is_revoked` | Boolean | Default False, Not Null | Revocation state flag |
| `created_at` | DateTime | Default UTC, Not Null | Session creation timestamp |
| `expires_at` | DateTime | Not Null | Session expiration timestamp |
| `last_activity_at` | DateTime | Default UTC, Not Null | Last request activity timestamp |

### 3.3 `security_audit_logs` Table

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | Integer | Primary Key, Auto-increment | Internal surrogate row ID |
| `event_id` | String(64) | Unique, Indexed, Not Null | Event identifier (`evt-...`) |
| `timestamp` | DateTime | Default UTC, Not Null | UTC event timestamp |
| `event_type` | String(64) | Indexed, Not Null | Event category enum string |
| `severity` | String(16) | Indexed, Not Null | `INFO`, `WARNING`, `CRITICAL` |
| `voter_id` | String(64) | Indexed, Nullable | Associated voter ID if known |
| `client_ip_hash` | String(64) | Nullable | Salted HMAC-SHA256 hash of client IP |
| `details` | Text | Nullable | Scrubbed JSON telemetry metadata |

---

## 4. Architectural Separation Guarantees

1. **Schema Isolation:** The Identity tables contain zero foreign keys, references, or columns related to elections, contests, candidates, ballots, votes, or receipts.
2. **Repository Isolation:** The Identity data access layer exposes zero interfaces for ballot generation or recording.
3. **API Isolation:** Identity API routers strictly limit operations to authentication, credential rotation, MFA setup, profile access, and eligibility inspection.
4. **Boundary Unit Verification:** Automated test `test_privacy_boundaries.py` inspects all database tables and Pydantic schemas via reflection on every test run to ensure zero ballot-related attributes ever enter the Identity Realm.
