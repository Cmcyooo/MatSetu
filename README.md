# ChainVote

> **A Secure, Verifiable, and Privacy-Preserving Remote Digital Voting Framework (Research Prototype)**

[![Architecture Status](https://img.shields.io/badge/Architecture-Phase%201%20Complete-success)](docs/architecture.md)
[![Security Model](https://img.shields.io/badge/Security-Zero--Trust%20Verifiability-blue)](docs/security-model.md)
[![Privacy Model](https://img.shields.io/badge/Privacy-Chaum%20Blind%20Signatures-purple)](docs/privacy-model.md)
[![License](https://img.shields.io/badge/License-Academic%20Research-lightgrey)](#disclaimer)

---

## 1. Prototype vs Production

> [!IMPORTANT]
> **Prototype Classification & Operational Scope:**
> - **Academic Research Prototype:** ChainVote is an academic research prototype engineered to demonstrate the feasibility of verifiable, privacy-preserving remote voting.
> - **Standard Cryptographic Libraries:** Cryptographic modules must exclusively utilize established, peer-reviewed libraries (e.g. standard NIST/RFC-compliant primitives). Custom crypto algorithms are strictly prohibited.
> - **Mock Voter Identities:** The system operates solely on synthetic demographic datasets and simulated credentials.
> - **Zero Government Identity Integration:** No live integration with Aadhaar (UIDAI), the Election Commission of India (ECI), DigiLocker, or national electoral databases exists or is permitted.
> - **Not for Real Elections:** The prototype is **not** suitable or authorized for deployment in an actual public or governmental election.
> - **Prerequisite for Production Consideration:** Substantial formal cryptographic verification, independent security audits, nation-scale stress testing, and statutory electoral commission frameworks would be strictly mandatory prior to any production consideration.

---

## 2. Problem Statement

Enabling remote voting for eligible citizens (including overseas non-resident citizens and remote electors) introduces severe technical challenges:
1. How do we authenticate remote voters and ensure only eligible electors receive ballots?
2. How do we enforce strictly **one person, one vote** across asynchronous digital channels?
3. How do we guarantee **ballot secrecy**, ensuring no server, database administrator, or eavesdropper can link a voter's identity to their candidate selection?
4. How do we achieve **End-to-End Verifiability (E2E-V)** so that voters can verify their votes were counted accurately without trusting central election servers?

Traditional web voting platforms rely on trusting central databases. If an administrator, cloud provider, or database is compromised, the entire election integrity and voter privacy collapse.

---

## 3. Project Objectives

ChainVote establishes a zero-trust, mathematically verifiable digital voting architecture that simultaneously provides:

* 🛡️ **Voter Eligibility & Multi-Factor Authentication:** Verified using mock credentials without ever exposing ballot choices.
* 🗳️ **One-Person-One-Vote Enforcement:** Cryptographically guaranteed through blind tokens and unforgeable nullifiers.
* 🔒 **Mathematical Ballot Secrecy:** Architectural and cryptographic unlinkability under documented trust assumptions using Chaumian Blind Signatures and Additive Homomorphic ElGamal encryption.
* 📜 **Tamper-Evident Public Bulletin Board:** Append-only cryptographic Merkle Tree log providing non-repudiable inclusion receipts.
* 🔍 **End-to-End Verifiability (E2E-V):**
  - **Cast-as-Intended:** Interactive Benaloh audit challenge on client devices.
  - **Recorded-as-Cast:** Merkle inclusion audit paths verified against published state roots.
  - **Tallied-as-Recorded:** Publicly verifiable homomorphic tallying with zero-knowledge proofs.
* 🔑 **Decentralized Decryption Authority:** $k$-of-$n$ threshold secret sharing preventing any single party or server from decrypting ballots.

---

## 4. Architectural Principle: Blockchain Is Not a Security Requirement

ChainVote does **not** employ a distributed blockchain merely because the project is named ChainVote. 

In electronic voting architectures, blockchain is frequently misapplied as a buzzword. For the core requirements of an election publication layer, a heavy, decentralized blockchain is neither strictly required nor uniquely suited. The current ChainVote prototype implements an **Append-Only Merkle Tree Bulletin Board** (similar to Certificate Transparency logs) because the essential security requirements are:
- **Tamper Evidence:** Any modification of historical records changes the cryptographic root.
- **Append-Only Records:** State transitions only permit the addition of new ballot leaves.
- **Public Auditability:** The full ledger state can be mirrored and verified independently by observers and political parties.
- **Cryptographic Inclusion Proofs:** Voters obtain lightweight $\mathcal{O}(\log N)$ Merkle audit paths to verify their individual ballot inclusion.
- **Verifiable State Commitments:** Ephemeral roots are signed periodically by the bulletin board and attested by observers.

### When a Distributed Blockchain/Consensus Layer Would Actually Be Justified
A multi-node distributed blockchain / Byzantine Fault Tolerant (BFT) consensus network would be justified in an advanced, multi-party production deployment under the following specific operational conditions:
1. **Multi-Stakeholder Adversarial Governance:** When multiple sovereign or mutually distrusting authorities (e.g., competing political parties, election commissions, judicial oversight bodies, international monitors) each demand write-validation authority without trusting a central bulletin board operator.
2. **Censorship & Availability Resistance:** When a single bulletin board hosting entity could attempt selective denial of service (refusing to accept valid ballot submissions from specific regions) or split-view attacks.
3. **Byzantine Fault Tolerance:** When the election network must maintain continuous ingestion consensus despite up to $f < n/3$ actively malicious or offline validator nodes.

For the academic research prototype, an append-only Merkle Tree bulletin board with digital signatures provides all necessary mathematical verifiability properties without the latency, financial cost, complexity, and public wallet-linkability risks of public blockchains.

---

## 5. High-Level System Architecture

```
+---------------------------------------------------------------------------------------------------------+
|                                    CHAINVOTE HIGH-LEVEL ARCHITECTURE                                     |
+---------------------------------------------------------------------------------------------------------+

  [ Voter Client Device ]
        |
        |--- 1. Authenticate (Mock ID + Passkey) ----> [ Authentication & Eligibility Service ]
        |                                                            |
        |<-- 2. Issue Blind Signature (sigma(T')) <------------------+ (Marks has_voted = true)
        |
        |=== 3. Local Unblind: (T, sigma(T)), Derive Nullifier
        |=== 4. Local Encrypt: Homomorphic ElGamal C = (alpha, beta) + NIZK Proof
        |
        |--- 5. Submit Anonymous Ballot (C, Proof, T, sigma(T), Nullifier) via Privacy Proxy
        |                                                            |
        v                                                            v
  [ Ballot Ingestion Service ] <-------------------------------------+
        |
        |--- 6. Verify Signature & Proof; Check Nullifier is Unspent
        |--- 7. Atomically Append to Merkle Tree Bulletin Board
        |
        v
  [ Append-Only Merkle Ledger ] ==================> [ Public Ledger Explorer & Auditor Tools ]
        |                                           - Independent Merkle Root Verification
        | (After Election Closes)                   - NIZK Proof Auditing
        v                                           - Cast-as-Intended Verification
  [ Homomorphic Aggregator ]
        |
        |--- 8. Aggregate Ciphertexts (C_total = PRODUCT C_j)
        |
        v
  [ Distributed Threshold Trustees (k-of-n) ]
        |
        |--- 9. Compute Partial Decryption Shares + Chaum-Pedersen DLEQ ZKPs
        |
        v
  [ Certified Final Tally & Public Proofs ]
```

---

## 6. Implementation Risk Register

The table below outlines the highest-risk technical and cryptographic components, the challenges in achieving implementation correctness, and the mandatory verification protocols (*detailed in [docs/threat-model.md](docs/threat-model.md)*):

| Component / Mechanism | Correctness & Implementation Challenges | Required Testing & Review Protocols |
| :--- | :--- | :--- |
| **Blind Signature Implementation** | Timing attacks, padding oracle flaws, improper blinding factor sampling in $\mathbb{Z}_N^*$. | RFC 9474 RSABSSA (`RSABSSA-SHA384-PSSZERO-Deterministic`, RSA-4096) and standard RSASSA-PSS verification, constant-time execution benchmarks, cryptographic audits. |
| **Anonymous Credential Lifecycle** | Race conditions in token issuance flags, token replay, nullifier collisions across elections. | Atomic serializable database transactions, double-spend concurrency tests. |
| **Homomorphic Encryption** | Group encoding inconsistencies, small subgroup attacks, point conversion errors in ElGamal. | Property-based tests (`Hypothesis`), established curve libraries (Ristretto255/Secp256k1). |
| **NIZK Proofs** | Fiat-Shamir transcript vulnerabilities, missing public parameter bindings, unsound CDS OR proofs. | Strict Fiat-Shamir transcript bindings, malformed proof fuzzing, negative test suites. |
| **Threshold Key Ceremony** | Faulty polynomial evaluation in Shamir sharing, rogue key attacks, improper share reconstruction. | Feldman Verifiable Secret Sharing (VSS) with public commitments, simulated offline node tests. |
| **Trustee Compromise** | Key share leakage during rest/transit, rogue quorum collusion ($\ge k$ trustees), invalid partial shares. | Hardware Security Module (HSM) share isolation, mandatory Chaum-Pedersen DLEQ ZKP verification. |
| **Client-Side Compromise** | DOM manipulation, XSS, untrusted JavaScript runtime, compromised browser CSPRNG. | Interactive Benaloh challenge ("Audit or Cast"), strict CSP/SRI, secondary device verification. |
| **Metadata Leakage** | Network timing correlation, client IP addresses in server logs, transport header fingerprinting. | Privacy ingress proxies, IP stripping, automated randomized delays, uniform payload padding. |
| **Coercion Resistance** | Physical shoulder surfing, selling random seed $r$, forced credential surrender in remote settings. | Threat model boundary documentation, research into re-voting schemes (JCJ/Civitas) for future phases. |

---

## 7. Documentation Index

The technical foundation for ChainVote is documented across dedicated architectural specifications:

| Document | Description |
| :--- | :--- |
| 📋 [docs/requirements.md](docs/requirements.md) | Comprehensive functional, non-functional, security, and privacy requirements |
| 🏛️ [docs/architecture.md](docs/architecture.md) | Modular architecture, actor trust matrix, cryptographic design, and Mermaid diagrams |
| 🎯 [docs/threat-model.md](docs/threat-model.md) | Threat modeling, STRIDE analysis, attack surface catalog, and Implementation Risk Register |
| 🔐 [docs/security-model.md](docs/security-model.md) | Cryptographic security definitions, key lifecycle, E2E-V, and anomaly taxonomy |
| 👁️ [docs/privacy-model.md](docs/privacy-model.md) | Mathematical unlinkability under trust assumptions, Chaum blind signature mechanics, and metadata defenses |
| 🗄️ [docs/data-model.md](docs/data-model.md) | Data classification (Public/Sensitive/Confidential/Secret) and entity schemas |
| ⚖️ [docs/decisions.md](docs/decisions.md) | Architecture Decision Records (ADRs 001–008) explaining all design choices |
| 🆔 [docs/identity-architecture.md](docs/identity-architecture.md) | **Phase 2:** Identity Realm architecture, mock database schemas, and airgap design |
| 🔑 [docs/authentication-model.md](docs/authentication-model.md) | **Phase 2:** Argon2id parameters, TOTP MFA challenge flow, session lifecycle, and brute-force controls |
| 🛡️ [docs/phase-2-security-review.md](docs/phase-2-security-review.md) | **Phase 2:** Security and threat review, credential evaluation, and privacy boundary audit |
| 🪪 [docs/anonymous-credential-protocol.md](docs/anonymous-credential-protocol.md) | **Phase 3A/3B:** RFC 9474 RSABSSA anonymous credential protocol, nullifier construction, and issuer contract |

---

## 8. Phase 2 Prototype — Identity & Authentication Subsystem

Phase 2 establishes the **Identity Realm**, providing synthetic voter registration, Argon2id credential verification, RFC 6238 TOTP Multi-Factor Authentication, and bearer session management.

### 8.1 Getting Started & Installation

```bash
# 1. Clone repository and install dependencies
pip install -r requirements.txt

# 2. Configure environment (uses safe defaults automatically)
cp .env.example .env
```

### 8.2 Running the Development Server

```bash
# Launch FastAPI backend with auto-reload
python src/main.py
# or:
uvicorn src.main:app --host 127.0.0.1 --port 8000 --reload
```

The interactive Swagger API documentation is available at:
`http://127.0.0.1:8000/docs`

### 8.3 Running the Automated Test Suite

```bash
# Run the complete test suite (79 unit, integration, cryptographic, concurrency, and privacy boundary tests)
python -m pytest -v
```

### 8.4 REST API Endpoints Overview

| Method | Endpoint | Description | Auth Required |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | System health check and prototype disclaimer | None |
| `POST` | `/api/v1/auth/register` | Register new synthetic voter (`MOCK-...` EPIC) | None (Rate Limited) |
| `POST` | `/api/v1/auth/login` | Primary login (Argon2id password verification) | None (Rate Limited) |
| `POST` | `/api/v1/auth/mfa/setup` | Generate TOTP secret and provisioning URI | Bearer Token |
| `POST` | `/api/v1/auth/mfa/verify-setup` | Verify initial TOTP code and enable MFA | Bearer Token |
| `POST` | `/api/v1/auth/mfa/verify-login` | Verify TOTP code during login challenge | None (Rate Limited) |
| `POST` | `/api/v1/auth/logout` | Revoke active bearer session token | Bearer Token |
| `GET` | `/api/v1/auth/me` | Fetch authenticated voter profile | Bearer Token |
| `GET` | `/api/v1/voter/eligibility` | Evaluate eligibility for authenticated voter | Bearer Token |
| `GET` | `/api/v1/voter/eligibility/{voter_id}` | Administrative eligibility lookup by ID | None |
| `GET` | `/api/v1/audit/logs` | Query sanitized security telemetry logs | None |
| `GET` | `/api/v1/credentials/issuer-key` | Fetch issuer RSA public key (N, e), ciphersuite, and SHA-256 fingerprint | None |
| `POST` | `/api/v1/credentials/issue` | Issue one RFC 9474 RSABSSA blind signature per voter per election (idempotent on identical blinded message) | Bearer Token |

---

## 9. Project Development Roadmap

- [x] **Phase 1: Requirements & System Architecture** *(Complete & Locked)*
  - Complete technical specifications, security models, privacy proofs, and ADRs.
- [x] **Phase 2: Identity, Registration & Authentication Subsystem** *(Complete & Verified)*
  - Synthetic mock voter registration, Argon2id hashing, RFC 6238 TOTP MFA, session tokens, brute-force defenses, and strict domain privacy isolation.
- [ ] **Phase 3: Core Cryptographic Engine & Anonymous Credentials** *(Partially Complete — 3A & 3B done)*
  - [x] **Phase 3A:** RFC 9474 RSABSSA protocol specification, credential structure, canonical serialization, and deterministic nullifier construction.
  - [x] **Phase 3B:** Anonymous credential issuer — `RSABSSA-SHA384-PSSZERO-Deterministic` blind signatures (RSA-4096), `credential_issuances` ledger with `UNIQUE(voter_id, election_id)`, issuer-key and issuance endpoints, and RFC 9474 A.4 vector + concurrency/idempotency/privacy tests.
  - [ ] Homomorphic ElGamal encryption, NIZK proofs, and ballot tracking engine.
- [ ] **Phase 4: Merkle Bulletin Board & Nullifier Store**
  - Append-only cryptographic Merkle Tree ledger, inclusion proof generator, and double-voting prevention.
- [ ] **Phase 5: Decoupled Backend Microservices**
  - Authentication Service (Mock Identity DB) & Ballot Ingestion Service with privacy proxy.
- [ ] **Phase 6: Client Web Application & Auditor Suite**
  - Voter voting interface, Trustee ceremony dashboard, and standalone Python universal verifier script.
- [ ] **Phase 7: Comprehensive Security Audit & Benchmark Validation**
  - End-to-end integration tests, double-voting attack simulations, and performance benchmarks.


