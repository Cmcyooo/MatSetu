# ChainVote: Project Implementation Plan & Lifecycle Roadmap

> **Project Version:** 0.2.0-PROTOTYPE  
> **Status:** Phase 1 (Locked) | Phase 2 (Completed & Verified)  
> **Scope:** Academic Research Prototype for Verifiable Remote Digital Voting in India (Synthetic Mock Identities Only)

---

## 1. Project Phase Matrix

```
+---------------------------------------------------------------------------------------------------------+
|                                    CHAINVOTE PHASE LIFECYCLE MATRIX                                     |
+-------+-----------------------------------------------+----------------+--------------------------------+
| Phase | Focus Domain                                  | Current Status | Primary Deliverables           |
+-------+-----------------------------------------------+----------------+--------------------------------+
| **1** | Architecture, Threat & Security Modeling      | **LOCKED**     | Complete architectural specs,  |
|       |                                               |                | STRIDE models, ADRs 001–008.   |
+-------+-----------------------------------------------+----------------+--------------------------------+
| **2** | Identity, Registration & Authentication       | **COMPLETED**  | Mock voter registration,       |
|       | (Identity Realm)                              | **& VERIFIED** | Argon2id, RFC 6238 TOTP MFA,   |
|       |                                               |                | session lifecycle, audit logs. |
+-------+-----------------------------------------------+----------------+--------------------------------+
| **3** | Anonymous Credentials & Blind Signatures      | *PLANNED*      | Chaumian RSA Blind Signature / |
|       | (Cryptographic Decoupling)                    | *(Phase 3)*    | Blind Schnorr token protocol.  |
+-------+-----------------------------------------------+----------------+--------------------------------+
| **4** | Client-Side Ballot Encryption & NIZK Proofs   | *PLANNED*      | Additive Homomorphic ElGamal,  |
|       | (Ballot Preparation)                          | *(Phase 4)*    | Fiat-Shamir CDS 0/1 proofs.    |
+-------+-----------------------------------------------+----------------+--------------------------------+
| **5** | Merkle Bulletin Board & Ledger Service        | *PLANNED*      | Append-only Merkle ledger,     |
|       | (Ballot Ingestion & Storage)                  | *(Phase 5)*    | nullifiers, inclusion proofs.  |
+-------+-----------------------------------------------+----------------+--------------------------------+
| **6** | Distributed Threshold Decryption & Tallying   | *PLANNED*      | k-of-n Shamir key ceremony,    |
|       | (Decryption Authority)                        | *(Phase 6)*    | Chaum-Pedersen DLEQ ZKPs.      |
+-------+-----------------------------------------------+----------------+--------------------------------+
| **7** | Public Verification Suite & End-to-End Audit  | *PLANNED*      | Cast-as-Intended Benaloh verifier,|
|       | (E2E-V Verification)                          | *(Phase 7)*    | Recorded-as-Cast Merkle auditor.|
+-------+-----------------------------------------------+----------------+--------------------------------+
```

---

## 2. Phase 1 — Architecture, Threat & Security Modeling [LOCKED]

- [x] Functional and Non-Functional Requirements Specification ([docs/requirements.md](requirements.md))
- [x] Modular System Architecture & Actor Trust Matrix ([docs/architecture.md](architecture.md))
- [x] STRIDE Threat Model & Implementation Risk Register ([docs/threat-model.md](threat-model.md))
- [x] Cryptographic Security Definitions & Key Lifecycle ([docs/security-model.md](security-model.md))
- [x] Mathematical Privacy Unlinkability & Blind Signature Mechanics ([docs/privacy-model.md](privacy-model.md))
- [x] Tiered Data Classification & Schema Specifications ([docs/data-model.md](data-model.md))
- [x] Architecture Decision Records ADR-001 through ADR-008 ([docs/decisions.md](decisions.md))

---

## 3. Phase 2 — Identity, Registration & Authentication [COMPLETED & VERIFIED]

### 3.1 Implemented Capabilities
- [x] **Synthetic Mock Voter Registration:** Standardized `MOCK-` prefixed EPIC identifiers, synthetic demographic attributes, and deterministic `CV-MOCK-XXXXXX` voter ID assignment.
- [x] **Argon2id Password Security:** Memory-hard hashing ($m=65536\text{ KiB}, t=3, p=4$), constant-time verification, and timing attack neutralization dummy hash execution.
- [x] **Multi-Factor Authentication (MFA Prototype):** RFC 6238 TOTP secret generation, `otpauth://` provisioning URI generation, initial code verification/activation, and secondary login challenge workflow.
- [x] **Deterministic Eligibility Engine:** Decoupled `EligibilityService` verifying active status, minimum voting age ($\ge 18$ years), electoral qualification flag, and constituency mapping.
- [x] **Bearer Session Lifecycle:** 256-bit CSPRNG token generation, SHA-256 at-rest token hashing, sliding expiration, and immediate explicit token revocation via logout.
- [x] **Brute-Force & Rate Limiting Controls:** Sliding-window request throttling (30 req/min per IP/path) and automatic 5-minute account lockout after 5 consecutive failed authentication attempts.
- [x] **Zero-PII Security Audit Telemetry:** Structured audit logging with salted HMAC-SHA256 IP anonymization and automatic recursive redaction of sensitive credentials and tokens.
- [x] **Architectural Privacy Airgap:** Reflection-based tests confirming zero ballot, contest, candidate, choice, ciphertext, or nullifier fields within the Identity Realm.
- [x] **Automated Test Suite:** 36 automated unit, integration, and security tests passing with 100% success rate.
- [x] **Documentation:** Detailed specifications in [docs/identity-architecture.md](identity-architecture.md), [docs/authentication-model.md](authentication-model.md), and [docs/phase-2-security-review.md](phase-2-security-review.md).

---

## 4. Future Phases Roadmap (Pre-Implementation Scope)

### Phase 3 — Anonymous Credentials & Blind Signatures
- **Objective:** Bridge the eligibility verification and anonymous ballot submission without linking voter identity to voting tokens.
- **Components:** Chaumian Blind Signature protocol implementation (RSA-4096 / Blind Schnorr), blinding/unblinding client modules, issuance accounting, and public token count attestations.

### Phase 4 — Client-Side Ballot Preparation & Homomorphic Encryption
- **Objective:** Enable voter clients to locally encrypt candidate choices before transmission over untrusted networks.
- **Components:** Additive Homomorphic ElGamal encryption over Ristretto255 / Secp256k1, Fiat-Shamir transformed NIZK proofs of plaintext well-formedness (CDS 0/1 proofs), and the Benaloh "Audit or Cast" interactive challenge.

### Phase 5 — Append-Only Merkle Bulletin Board & Ballot Ingestion
- **Objective:** Provide a public, tamper-evident ledger for encrypted ballots and unforgeable receipts.
- **Components:** Ballot ingestion validation pipeline, cryptographic nullifier double-spend prevention store, incremental binary Merkle Tree engine, and $\mathcal{O}(\log N)$ inclusion audit receipt generation.

### Phase 6 — Distributed Threshold Decryption & Homomorphic Tallying
- **Objective:** Tally election results without decrypting individual ballots or placing trust in a single private key.
- **Components:** $k$-of-$n$ verifiable secret sharing (Feldman VSS), homomorphic aggregate multiplication ($\prod C_j$), distributed trustee partial decryption ceremonies, and Chaum-Pedersen discrete logarithm equality proofs.

### Phase 7 — Public Verification Suite & Universal Auditability
- **Objective:** Enable independent observers, journalists, political parties, and voters to independently audit the election outcome.
- **Components:** Standalone Python/Web verification script to download the complete ledger, recompute Merkle roots, verify all zero-knowledge proofs, and independently derive candidate tally totals.
