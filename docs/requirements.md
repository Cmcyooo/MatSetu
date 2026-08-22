# ChainVote: Requirements Specification

> **Document Version:** 1.0.0-PROTOTYPE  
> **Status:** Research / Architectural Draft  
> **Project Scope:** Academic Research Prototype for Verifiable Remote Voting in India (Mock Identity Only)  
> **Notice:** *This specification describes a research prototype. It is NOT designed, verified, or authorized for production elections or integration with live government systems (Aadhaar, ECI NVSP, etc.).*

---

## 1. Prototype vs Production

> [!IMPORTANT]
> **Prototype Classification & Operational Scope:**
> - **Research Prototype:** ChainVote is exclusively an academic research prototype designed to explore verifiable remote voting architectures.
> - **Established Cryptographic Libraries:** All cryptographic implementations must use established, peer-reviewed libraries (e.g., standard NIST/RFC-compliant primitives). Custom or ad-hoc cryptographic algorithms must never be implemented.
> - **Mock Voter Identities:** The system operates solely on synthetic, mock voter datasets.
> - **Zero Government Identity Integration:** No live integration with Aadhaar (UIDAI), the Election Commission of India (ECI), DigiLocker, or national electoral databases exists or is permitted in this prototype.
> - **Not for Real Elections:** The prototype is **not** suitable or authorized for deployment in an actual public or governmental election.
> - **Prerequisite for Production Consideration:** Substantial formal cryptographic verification, independent security audits, nation-scale stress testing, and legal/statutory frameworks would be strictly mandatory prior to any production consideration.

---

## 2. Overview & Objectives

ChainVote is a research and prototyping framework designed to investigate end-to-end verifiable (E2E-V), privacy-preserving digital voting mechanisms suitable for remote participation (such as non-resident citizens or remote electors).

The overarching goal is to achieve eight foundational voting guarantees simultaneously:
1. **Voter Eligibility & Authentication:** Only legitimately registered, eligible voters can obtain voting credentials.
2. **One-Person-One-Vote Enforcement:** No voter can cast more than one tallied ballot in a given election.
3. **Ballot Secrecy (Zero Linkability):** Mathematical and architectural separation between a voter's identity and their ballot choice under documented trust assumptions.
4. **Vote Integrity:** Ballots cannot be altered, spoofed, or forged once constructed.
5. **Resistance to Vote Manipulation:** Ballots are encrypted end-to-end on client devices prior to transmission; intermediate nodes cannot inspect or alter choices.
6. **Individual Verifiability (Cast-as-Intended & Recorded-as-Cast):** Voters can independently verify that their ballot was properly formed and recorded on the public bulletin board without revealing their vote.
7. **Universal Verifiability (Tallied-as-Recorded):** Anyone (auditors, observers, political parties, citizens) can cryptographically verify that all recorded ballots were correctly tallied without decrypting individual ballots.
8. **Transparent Threshold Counting:** Decryption keys are held in shares by independent distributed trustees; decryption requires a quorum and produces zero-knowledge proofs of correct tallying.

---

## 3. Functional Requirements (FR)

### 2.1 User Registration & Identity Management (Mock / Demo Only)
* **FR-REG-01 (Mock Identity Onboarding):** The system shall allow mock voter registration using synthetic identity parameters (Mock Voter ID / EPIC number, synthetic demographic data, mock postal code/constituency, mock public key / passkey).
* **FR-REG-02 (Zero Live Government System Linkage):** The system shall strictly prohibit network calls or data bindings to live Indian government identity infrastructure (Aadhaar UIDAI, ECI electoral roll databases, DigiLocker).
* **FR-REG-03 (Constituency Mapping):** Each mock voter record shall be assigned to a specific parliamentary/assembly constituency and jurisdiction code for ballot scoping.
* **FR-REG-04 (Credential Enrollment):** The system shall support enrollment of mock multi-factor credentials (password/passkey + mock TOTP/SMS OTP simulator + client-side cryptographic keypair).

### 2.2 Voter Authentication & Session Issuance
* **FR-AUT-01 (Multi-Factor Mock Authentication):** The Authentication Service shall verify voter credentials against the mock voter database using secure password hashing (Argon2id) and simulated secondary factors.
* **FR-AUT-02 (Authentication Token Issuance):** Upon successful authentication, the service shall issue a short-lived, cryptographically signed authentication session token (JWT/PASETO).
* **FR-AUT-03 (Replay & Rate Limiting):** The authentication endpoint shall enforce exponential backoff, rate limiting, and nonce validation to prevent credential stuffing.

### 2.3 Election Lifecycle Management
* **FR-ELC-01 (Election Creation):** Election administrators shall be able to create elections with parameterized metadata (title, description, start timestamp, end timestamp, constituency scope, voting rules).
* **FR-ELC-02 (State Machine Transitions):** An election shall transition through strictly defined lifecycle states:
  $$\text{Draft} \longrightarrow \text{KeyCeremony} \longrightarrow \text{Active} \longrightarrow \text{Closed} \longrightarrow \text{Tallying} \longrightarrow \text{Published} \longrightarrow \text{Archived}$$
* **FR-ELC-03 (Constituency & Candidate Setup):** Administrators shall configure candidate rosters, party affiliations, candidate cryptographic identifiers, and voting rules (e.g., Single-Choice First-Past-The-Post, NOTA - None of the Above).
* **FR-ELC-04 (Cryptographic Parameter Publication):** Prior to election activation, the election public key, threshold parameters, generator constants, and Merkle tree parameters shall be immutably published to the public bulletin board.

### 2.4 Anonymous Voting Credential Issuance
* **FR-CRD-01 (Eligibility Verification):** The Eligibility Service shall verify that an authenticated voter is eligible for the specified election and has not previously been issued a voting credential for this election.
* **FR-CRD-02 (Blind Token Issuance Protocol):** The Authentication Service shall execute a cryptographic Blind Signature protocol (e.g., Chaumian RSA Blind Signature or Blind Schnorr) with the voter's client. The service signs a blinded token without learning the underlying vote token or nullifier.
* **FR-CRD-03 (Issuance Audit Mark):** The Eligibility Service shall record that voter $V_i$ has received their voting credential for election $E_k$ ($has\_received\_token = \text{true}$), preventing dual issuance.
* **FR-CRD-04 (Unblinded Token Derivation):** The client device shall mathematically unblind the signed credential to produce a valid anonymous voting token $(T, \sigma(T))$ and a derived unique nullifier $Nullifier = H(T \parallel \text{secret})$.

### 2.5 Ballot Preparation & Client-Side Encryption
* **FR-BAL-01 (Constituency-Specific Ballot Rendering):** The client application shall retrieve the verified candidate roster for the voter's constituency.
* **FR-BAL-02 (Client-Side Asymmetric Encryption):** The client shall encrypt the voter's selection using the election public key via Additive Homomorphic ElGamal encryption:
  $$C = (\alpha, \beta) = (g^r, h^r \cdot g^m) \pmod p$$
  where $m \in \{0, 1\}$ represents candidate selection vectors, and $r \xleftarrow{\$} \mathbb{Z}_q$ is a fresh cryptographic randomness generated on the client.
* **FR-BAL-03 (Zero-Knowledge Well-Formedness Proof):** The client shall compute a Non-Interactive Zero-Knowledge (NIZK) Proof (using the Fiat-Shamir heuristic) proving that the plaintext vector encodes a valid vote (e.g., $\sum m_i = 1$ and each $m_i \in \{0, 1\}$) without disclosing $m$.
* **FR-BAL-04 (Cast-as-Intended Verification / Benaloh Challenge):** The client UI shall provide an interactive challenge mode ("audit ballot") allowing voters to verify that the encryption was performed faithfully before committing to cast.

### 2.6 Ballot Submission & Duplicate Prevention
* **FR-SUB-01 (Decoupled Submission):** The voter client shall submit the encrypted ballot, the NIZK validity proof, the unblinded anonymous credential $(T, \sigma(T))$, and the nullifier to the Voting Service over a privacy-preserving transport layer.
* **FR-SUB-02 (Credential & Proof Verification):** The Voting Service shall:
  1. Verify the signature $\sigma(T)$ against the Election Authority's public signing key.
  2. Verify the NIZK proof of ballot well-formedness.
  3. Verify that the election is in the `Active` state.
* **FR-SUB-03 (Nullifier Uniqueness & Replay Check):** The Voting Service shall verify that the nullifier has not been recorded previously in the election's spent nullifier set.
* **FR-SUB-04 (Atomic Ledger Insertion):** Upon successful verification, the Voting Service shall atomically append the encrypted ballot and nullifier to the Merkle Tree Bulletin Board and mark the nullifier as spent.
* **FR-SUB-05 (Cryptographic Receipt Generation):** The Voting Service shall return a cryptographic receipt containing:
  - Ballot Tracking Code: $H(\text{Ciphertext} \parallel \text{Nullifier} \parallel \text{Timestamp})$
  - Merkle Inclusion Path & Leaf Index
  - Digital signature of the Bulletin Board.

### 2.7 Verification & Audit
* **FR-VRF-01 (Individual Recorded-as-Cast Verification):** A voter shall be able to enter their tracking code into a standalone public verification tool to verify that their encrypted ballot leaf exists at the exact Merkle root published by the ledger.
* **FR-VRF-02 (Universal Bulletin Board Verification):** Independent auditors and members of the public shall be able to download the complete append-only log of encrypted ballots, recompute the Merkle root, verify all NIZK proofs of well-formedness, and check nullifier non-duplication.

### 2.8 Homomorphic Tallying & Threshold Decryption
* **FR-TAL-01 (Homomorphic Ballot Aggregation):** Upon election closure, the Counting Service shall aggregate all encrypted ballot ciphertexts homomorphically without decrypting any individual ballot:
  $$C_{\text{total}} = \left( \prod_{j=1}^N \alpha_j, \prod_{j=1}^N \beta_j \right) = \left( g^{\sum r_j}, h^{\sum r_j} \cdot g^{\sum m_j} \right)$$
* **FR-TAL-02 (Threshold Decryption Ceremony):** A distributed set of $k$-of-$n$ independent trustees shall each submit their partial decryption share $S_i = (\alpha_{\text{total}})^{s_i}$ alongside a Chaum-Pedersen Zero-Knowledge Proof of discrete logarithm equality.
* **FR-TAL-03 (Tally Computation & ZKP Verification):** The Counting Service shall verify all trustee ZKPs, combine the $k$ shares using Lagrange interpolation to compute $g^{\sum m_j}$, and solve the discrete logarithm over the bounded candidate tally space.
* **FR-TAL-04 (Verifiable Result Publication):** The system shall publish the candidate totals along with all trustee decryption shares and ZK proofs to the public bulletin board.

### 2.9 Security Logging & Monitoring
* **FR-LOG-01 (Immutable Security Audit Log):** All administrative actions, key generation events, state changes, authentication anomalies, and rate-limit violations shall be recorded in a tamper-evident append-only log.
* **FR-LOG-02 (Zero-PII / Zero-Choice Logging):** Security logs shall strictly omit plaintext identity attributes, auth credentials, unblinded tokens, and vote selections.

---

## 4. Non-Functional Requirements (NFR)

### 4.1 Security
* **NFR-SEC-01 (Zero-Trust Cryptographic Core):** The system must not rely on the perimeter security of servers alone. Trust must be rooted in verifiable mathematics, threshold quorums, and append-only cryptographic logs.
* **NFR-SEC-02 (Standard Cryptographic Primitives):** All cryptography must utilize standard, peer-reviewed primitives (NIST/RFC approved curves and algorithms: SHA-256, Ed25519, RSA-4096 / Ed25519 for Blind Signatures, Curve25519 / Ristretto255 / Secp256k1 for discrete-log ElGamal). No custom or unproven crypto algorithms shall be implemented.
* **NFR-SEC-03 (Defense-in-Depth):** Every component must enforce input validation, strict type schemas, parameterized SQL queries, CORS policies, CSP headers, and mutual TLS (mTLS) for inter-service communication.

### 4.2 Privacy & Anonymity
* **NFR-PRV-01 (Mathematical Unlinkability under Stated Assumptions):** Under the documented cryptographic hardness assumptions, endpoint integrity, and non-collusion of $\ge k$ trustees, the probability of an adversary linking an identified voter $V$ to their ballot choice $B$ must be no greater than random guessing among all voters in the same constituency ($1/N$).
* **NFR-PRV-02 (Forward Secrecy):** Compromise of identity credentials or session keys at time $t_2$ must not compromise ballot secrecy for votes cast at time $t_1$.
* **NFR-PRV-03 (Data Minimization):** The voting ingestion pipeline shall strip all transport-layer identifiers (IP addresses, User-Agent strings, HTTP headers) prior to processing and ledger recording.

### 4.3 Auditability & Transparency
* **NFR-AUD-01 (Public Universal Verifiability):** The entire election ledger, cryptographic parameters, zero-knowledge proofs, and tally computations must be exportable in open, standard formats (JSON/CSV) for independent verification using third-party verification scripts.
* **NFR-AUD-02 (Dispute Resolution):** In the event of a dispute, cryptographic Merkle proofs and trustee ZK proofs must serve as mathematical evidence of inclusion or exclusion.

### 4.4 Scalability & Performance
* **NFR-PRF-01 (Ballot Ingestion Latency):** The Voting Service shall process ballot submissions (including token verification and NIZK proof validation) within $\le 500\text{ ms}$ under normal prototype load.
* **NFR-PRF-02 (Batch Merkle Tree Insertion):** The Ledger layer shall support incremental Merkle Tree batching with insertion complexity $\mathcal{O}(\log N)$ per batch.
* **NFR-PRF-03 (Homomorphic Aggregation Scalability):** Homomorphic multiplication of $100,000$ ballots for a constituency shall complete in $\le 60\text{ seconds}$ on standard commodity hardware.

### 4.5 Reliability & Availability
* **NFR-REL-01 (Stateless Ingestion with Persistent Append Log):** The Voting API nodes shall be stateless to enable horizontal scaling, with state persistence backed by durable distributed append-only storage.
* **NFR-REL-02 (Byzantine Fault Tolerance among Trustees):** The counting ceremony shall remain resilient against up to $n - k$ offline or malicious trustees in a $k$-of-$n$ threshold scheme.

### 4.6 Usability & Accessibility
* **NFR-USA-01 (Voter Experience Simplicity):** The voting interface shall guide voters through candidate selection, review, encryption, and receipt generation in $\le 4$ intuitive steps without exposing raw cryptographic keys or formulas.
* **NFR-USA-02 (Accessibility Compliance):** The web interface shall comply with WCAG 2.1 Level AA guidelines for color contrast, screen reader compatibility, and keyboard navigation.

---

## 5. Requirement Traceability Matrix

| Requirement Area | Primary Component | Verification Method |
| :--- | :--- | :--- |
| Mock Registration & Auth | Auth Service | Unit/Integration Tests against Mock DB |
| Anonymous Credential Issuance | Blind Signature Subsystem | Cryptographic Token Unlinkability Tests under Assumptions |
| Client Ballot Encryption | Frontend Web Crypto / SDK | Homomorphic Properties & NIZK Verifier Tests |
| Duplicate Vote Prevention | Voting Service + Nullifier Store | Double-Spend Simulation Tests |
| Immutable Logging & Receipts | Merkle Bulletin Board | Merkle Tree Audit Path Verification Tests |
| Homomorphic Tally & Decryption | Trustee & Counting Services | Threshold Decryption & ZKP Verification Tests |
| Universal Auditability | Public Auditor Script | Standalone Verification Suite Execution |
