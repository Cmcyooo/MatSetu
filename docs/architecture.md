# ChainVote: System Architecture & Technical Design

> **Document Version:** 1.0.0-PROTOTYPE  
> **Status:** Research / Architectural Specification  
> **Target Audience:** Systems Architects, Cryptographers, Security Engineers, Academic Reviewers  
> **Notice:** *Research prototype architecture. Utilizes mock identity data. Does not integrate with live government systems.*

---

## 1. Prototype vs Production

> [!IMPORTANT]
> **Prototype Classification & Operational Scope:**
> - **Academic Research Prototype:** ChainVote is an experimental research prototype engineered to demonstrate the feasibility of verifiable, privacy-preserving remote voting frameworks.
> - **Standard Cryptographic Libraries:** All cryptographic modules must utilize peer-reviewed, standard implementations (e.g. NIST/RFC standard elliptic curves, SHA-256, RSA-FDH/Chaum blinding). Ad-hoc or homebrewed cryptography is prohibited.
> - **Mock Voter Identities:** The system is built exclusively around synthetic demographic datasets and simulated credentials.
> - **Zero Government System Integration:** ChainVote does not connect, interface, or integrate with Aadhaar (UIDAI), the Election Commission of India (ECI), or live electoral databases.
> - **Not for Real Elections:** This software is not certified, verified, or authorized for deployment in actual governmental elections.
> - **Prerequisite for Production Consideration:** Any real-world consideration would mandate extensive formal mathematical verification, multi-party security audits, HSM integration, and statutory electoral commission oversight.

---

## 2. Architectural Principles & Philosophy

ChainVote is structured around the principle of **Zero-Trust Verifiability with Cryptographic Separation of Concerns**. In traditional voting systems, privacy and integrity often rely on the absolute trustworthiness of central database administrators, application servers, or network perimeters. ChainVote eliminates single points of trust by enforcing mathematical proofs, cryptographic unlinkability under documented trust assumptions, append-only logs, and distributed threshold authority.

### Core Architecture Axioms
1. **Mathematical Unlinkability under Stated Trust Assumptions:** Secrecy must not depend on database administrators "promising not to look." Cryptographic blind tokens ensure that identity authentication and ballot submission are mathematically decoupled, provided the underlying cryptographic hardness, endpoint integrity, and non-collusion assumptions hold.
2. **End-to-End Verifiability (E2E-V):**
   - *Cast-as-Intended:* The voter verifies that their local device produced a ciphertext accurately encoding their choice.
   - *Recorded-as-Cast:* The voter receives a cryptographic inclusion proof that their encrypted ballot is present in the public append-only bulletin board.
   - *Tallied-as-Recorded:* Any third party can independently verify that the final tally matches the sum of the recorded encrypted ballots through zero-knowledge proofs.
3. **Threshold Trust (No Single Decryption Key):** No individual, server, or election officer possesses the private key capable of decrypting ballots. Decryption requires a verifiable quorum of independent trustees.
4. **Append-Only Immutability:** All voting events, parameters, encrypted ballots, and proofs are committed to a cryptographic Merkle Bulletin Board / verifiable append-only ledger.

---

## 2. System Actors & Threat / Trust Matrix

| Actor | Permitted Actions | Data Access | Strict Prohibitions | Trust Assumptions | Compromise Impact |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Voter** | Authenticate, request blind token, encrypt ballot, submit ballot + token, verify receipt. | Own mock identity, own plaintext choice, own tracking receipt. | Access to other voters' ballots, private trustee keys, or spent nullifier secrets. | Trusted only to act on their own behalf; cannot forge signatures. | Individual ballot could be leaked or cast maliciously on compromised device. Mitigated by Benaloh challenge and receipt audit. |
| **2. Election Authority** | Define election parameters, candidate rosters, constituencies, launch & close elections. | Election configuration, public keys, aggregate public statistics. | Access to plaintext ballots, individual voter-choice bindings, or private keys. | Trusted to configure election parameters accurately and adhere to schedule. | Cannot alter recorded ballots or decrypt individual votes without colluding with threshold trustees. |
| **3. Authentication Service** | Verify mock voter identity, validate eligibility, sign blinded credential requests, log issuance. | Mock identity database, authentication logs, blinded token requests. | Access to unblinded voting tokens, nullifiers, encrypted ballots, or candidate choices. | Trusted to authenticate only valid mock voters and sign only 1 token per eligible voter. | If compromised, attacker could issue unauthorized voting tokens. Mitigated by public token count audits and threshold blind signing. |
| **4. Voting Service (Ingestion)** | Validate unblinded tokens, verify NIZK proofs, verify nullifier freshness, append to ledger. | Unblinded tokens, nullifiers, encrypted ciphertexts, NIZK proofs. | Access to voter identity records, IP-identity mappings, or plaintext votes. | Semi-honest (honest-but-curious). Enforces append-only order. | Cannot alter votes (invalidates NIZK/signatures). Dropped votes are detected immediately by voters via Merkle inclusion checks. |
| **5. Counting / Decryption Trustees** | Generate distributed key shares, compute homomorphic sum, submit partial decryptions with ZK proofs. | Aggregated ciphertext, own private key share, public election parameters. | Access to individual plaintext ballots or voter identities. | At least $k$ out of $n$ trustees are honest and do not collude. | If $< k$ trustees are compromised, secrecy and integrity hold. If $\ge k$ collude, ballot secrecy could be broken, but falsified tally is prevented by ZK proofs. |
| **6. Ledger / Bulletin Board** | Maintain append-only Merkle Tree, compute state roots, issue cryptographic inclusion proofs. | Public ciphertexts, nullifiers, Merkle trees, state roots, proofs. | Confidential identity data, network PII, private keys. | Trusted for data availability and append-only consistency across observers. | Fork attacks or dropped leaves are publicly detectable by any auditor comparing signed roots. |
| **7. Audit Service & Public Observers** | Download public ledger, verify Merkle consistency, verify NIZK proofs, recompute tally and ZK proofs. | All public bulletin board data, proofs, and aggregate results. | Any private key or confidential identity data. | Zero trust required. Operates completely independently using public mathematical proofs. | An auditor failure only affects that specific auditor's report; cannot alter system state or election outcome. |
| **8. Security Monitoring System** | Ingest non-sensitive telemetry, monitor rate limits, flag anomalous network patterns. | Redacted system logs, request volume metrics, error codes. | Identity credentials, voter choices, unblinded tokens. | Trusted to generate alerts without interfering with valid voting traffic. | False alarms or missed attacks. Cannot decrypt votes or forge ballots. |

---

## 3. Modular System Architecture

ChainVote is structured into decoupled logical services communicating via secure gRPC / mTLS APIs with strict domain separation between **Identity Management** and **Ballot Processing**.

```mermaid
flowchart TB
    subgraph ClientLayer [Client & Voter Interface Layer]
        VP[Voter Web Portal]
        TP[Trustee Ceremony Dashboard]
        AP[Admin Management Portal]
        EP[Public Ledger Explorer & Audit Tool]
    end

    subgraph GatewayLayer [API Gateway & Ingress Protection]
        GW[API Gateway / Rate Limiting & TLS Termination]
        ANON[Privacy Ingress Proxy / Metadata Stripper]
    end

    subgraph IdentityDomain [Identity & Credential Domain]
        AUTH[Authentication Service]
        ELIG[Eligibility Service]
        BLIND[Blind Credential Issuer]
        ID_DB[(Mock Identity & Enrollment DB)]
    end

    subgraph VotingDomain [Anonymous Voting & Ledger Domain]
        VOTE_SVC[Ballot Ingestion Service]
        NUL_STORE[(Spent Nullifier Registry)]
        MERKLE[Merkle Bulletin Board Engine]
        LEDGER_DB[(Immutable Append-Only Log)]
    end

    subgraph TallyDomain [Threshold Tally & Decryption Domain]
        TALLY_SVC[Homomorphic Aggregation Service]
        T1[Trustee Node 1]
        T2[Trustee Node 2]
        Tn[Trustee Node N]
    end

    subgraph AuditDomain [Public Verification & Monitoring]
        AUDIT[Universal Verifier Engine]
        SEC_MON[Security Telemetry & Anomaly Detector]
    end

    VP -->|1. Mock Auth & Blind Token Req| GW
    GW --> AUTH
    AUTH --> ELIG
    ELIG --> BLIND
    AUTH <--> ID_DB

    VP -->|2. Encrypted Ballot + Unblinded Token| ANON
    ANON --> VOTE_SVC
    VOTE_SVC --> NUL_STORE
    VOTE_SVC --> MERKLE
    MERKLE --> LEDGER_DB

    TALLY_SVC --> LEDGER_DB
    TALLY_SVC <--> T1
    TALLY_SVC <--> T2
    TALLY_SVC <--> Tn

    EP --> AUDIT
    AUDIT --> LEDGER_DB
    SEC_MON -.-> GW
    SEC_MON -.-> VOTE_SVC
```

### Component Details

#### 1. Authentication & Eligibility Service
- **Role:** Handles mock citizen onboarding, multi-factor credential authentication, and election eligibility checks.
- **Data Boundary:** Stores synthetic demographic data, mock voter IDs, hashed credentials, and election token issuance flags (`has_voted_token_issued`).
- **Isolation:** Strictly isolated from the ballot ingestion pipeline and nullifier storage.

#### 2. Anonymous Voting Credential Service (Blind Token Issuer)
- **Role:** Implements the server side of the Chaum Blind Signature protocol.
- **Function:** Signs blinded random messages $m' = m \cdot r^e \pmod N$ submitted by authenticated voters without learning the underlying message $m$.
- **Audit Record:** Emits public attestation of total credentials issued per constituency.

#### 3. Ballot Ingestion Service
- **Role:** Entry point for encrypted ballot submissions.
- **Function:**
  1. Validates the signature $\sigma(T)$ on the unblinded token $T$.
  2. Evaluates the Non-Interactive Zero-Knowledge (NIZK) proof of ballot well-formedness.
  3. Verifies that the nullifier $Nullifier = H(T \parallel \text{election\_id})$ has not been spent.
  4. Commits the transaction atomically to the spent nullifier registry and Merkle Bulletin Board.

#### 4. Cryptographic Engine
- **Role:** Core cryptographic library shared across client SDK and backend services.
- **Capabilities:**
  - *Client:* Client-side CSPRNG, Additive Homomorphic ElGamal encryption, Fiat-Shamir NIZK proof generation, Chaum blinding/unblinding.
  - *Server:* NIZK proof verification, RSA/ECDSA blind signature verification, Merkle leaf and root computation.
  - *Trustees:* Distributed Key Generation (DKG), threshold partial decryption, Chaum-Pedersen discrete logarithm equality proofs.

#### 5. Ledger & Merkle Bulletin Board Service
- **Role:** High-integrity, append-only cryptographic storage.
- **Structure:** Implements an incremental Merkle Tree (similar to Certificate Transparency / Trillian). Each leaf represents an encrypted ballot package.
- **Inclusion Proofs:** Produces $\mathcal{O}(\log N)$ Merkle audit paths for any submitted ballot.

#### 6. Counting & Threshold Decryption Service
- **Role:** Orchestrates the post-election tally ceremony.
- **Function:**
  1. Homomorphically aggregates all encrypted candidate vectors into a single constituency ciphertext.
  2. Distributes the aggregate ciphertext to $n$ independent Trustee nodes.
  3. Receives $k$ partial decryptions and verifies each trustee's zero-knowledge proof of discrete logarithm equality.
  4. Solves the small discrete logarithm space to yield final candidate vote counts.
  5. Publishes tally certificates and proofs to the public bulletin board.

---

## 4. Cryptographic Primitives & Design

```
+---------------------------------------------------------------------------------------------------------+
|                                    CHAINVOTE CRYPTOGRAPHIC BLUEPRINT                                     |
+------------------------------+----------------------------------+---------------------------------------+
| Primitive                    | Concrete Standard Specification  | Primary Purpose & Threat Mitigated    |
+------------------------------+----------------------------------+---------------------------------------+
| Cryptographic Hash Function  | SHA-256 / SHA-3-256 (FIPS 180-4) | Merkle Tree hashing, nullifier        |
|                              |                                  | derivation, Fiat-Shamir challenges.   |
|                              |                                  | Threat: Preimage/collision attacks.   |
+------------------------------+----------------------------------+---------------------------------------+
| Digital Signatures           | Ed25519 (RFC 8032)               | System service authentication, state  |
|                              |                                  | root signing, trustee identity.       |
|                              |                                  | Threat: Impersonation & forgery.      |
+------------------------------+----------------------------------+---------------------------------------+
| Anonymous Credentials        | Chaumian Blind Signatures        | Identity-ballot decoupling; ensures   |
| (Blind Signatures)           | (RSA-FDH-4096 / Blind Schnorr)   | one-token-per-voter anonymously.      |
|                              |                                  | Threat: Voter linkage & tracking.     |
+------------------------------+----------------------------------+---------------------------------------+
| Asymmetric Homomorphic       | Additive Homomorphic ElGamal     | End-to-end client encryption with     |
| Encryption                   | over Ristretto255 / Secp256k1    | universal homomorphic aggregation.    |
|                              |                                  | Threat: Eavesdropping & vote readout. |
+------------------------------+----------------------------------+---------------------------------------+
| Zero-Knowledge Proofs        | Fiat-Shamir Transformed NIZK     | Proves ciphertext encodes valid vote  |
| of Well-Formedness           | (CDS 1-out-of-L OR Proofs)       | in {0,1} without revealing candidate. |
|                              |                                  | Threat: Ballot stuffing / invalid math|
+------------------------------+----------------------------------+---------------------------------------+
| Threshold Secret Sharing &   | Shamir (k-of-n) + Feldman VSS    | Distributes election private key;     |
| Threshold Decryption         | with Chaum-Pedersen DLEQ Proofs  | prevents unilateral decryption.       |
|                              |                                  | Threat: Rogue authority decryption.   |
+------------------------------+----------------------------------+---------------------------------------+
| Cryptographic Nullifiers     | HMAC-SHA256(Secret, ElectionID)  | Prevents double-voting on public log  |
|                              | or H(UnblindedToken || Const)    | without disclosing voter identity.    |
|                              |                                  | Threat: Double voting / replay.       |
+------------------------------+----------------------------------+---------------------------------------+
```

### Detailed Cryptographic Workflows

#### A. Homomorphic ElGamal Encryption
Given a cyclic group $\mathbb{G}$ of prime order $q$ with generator $g$, and election public key $h = g^s$ (where $s$ is the shared secret):
1. For candidate $i \in \{1, \dots, L\}$, let vote $m_i \in \{0, 1\}$ with $\sum m_i = 1$.
2. Client samples random $r_i \xleftarrow{\$} \mathbb{Z}_q$.
3. Ciphertext pair: $C_i = (\alpha_i, \beta_i) = (g^{r_i}, h^{r_i} \cdot g^{m_i})$.
4. Aggregation across all $N$ voters for candidate $i$:
   $$\alpha_{\text{total}, i} = \prod_{j=1}^N \alpha_{j, i} = g^{\sum_{j=1}^N r_{j, i}}, \quad \beta_{\text{total}, i} = \prod_{j=1}^N \beta_{j, i} = h^{\sum_{j=1}^N r_{j, i}} \cdot g^{\sum_{j=1}^N m_{j, i}}$$

#### B. Threshold Decryption with Zero-Knowledge Proof
Each trustee $k$ holding secret share $s_k$ receives $(\alpha_{\text{total}}, \beta_{\text{total}})$:
1. Trustee computes partial decryption factor $D_k = (\alpha_{\text{total}})^{s_k}$.
2. Trustee generates a Chaum-Pedersen proof of discrete logarithm equality:
   $$\text{ZKP}\left\{ s_k : h_k = g^{s_k} \land D_k = (\alpha_{\text{total}})^{s_k} \right\}$$
3. When $k$ valid shares are combined via Lagrange coefficients $\lambda_k$:
   $$D = \prod_{k=1}^k D_k^{\lambda_k} = (\alpha_{\text{total}})^s = h^{\sum r_j}$$
4. Tally factor: $g^{\text{Total}} = \beta_{\text{total}} / D = g^{\sum m_j}$.
5. Solve for $\text{Total} \in [0, N]$ using Pollard's kangaroo or precomputed table.

---

## 5. End-to-End Conceptual Voting Flow

```mermaid
sequenceDiagram
    autonumber
    actor Voter as Voter (Client Device)
    participant Auth as Auth & Eligibility Service
    participant Blind as Blind Token Issuer
    participant VoteSvc as Voting Ingestion Service
    participant Ledger as Merkle Bulletin Board
    participant Trustees as Threshold Trustees

    Note over Voter,Auth: Phase 1: Authentication & Credential Issuance
    Voter->>Auth: Authenticate (Mock ID + Passkey + OTP)
    Auth-->>Voter: Issue Auth Session Token
    Voter->>Voter: Generate secret token T, compute blinded token T' = Blind(T, r)
    Voter->>Blind: Request Blind Signature (Auth Session, T')
    Blind->>Auth: Verify eligibility and mark has_received_token = true
    Blind-->>Voter: Blind Signature sigma(T')
    Voter->>Voter: Unblind: sigma(T) = Unblind(sigma(T'), r); Derive Nullifier = H(T)

    Note over Voter,Ledger: Phase 2: Ballot Encryption & Submission
    Voter->>Voter: Select Candidate (m); Sample randomness r_v
    Voter->>Voter: Encrypt: C = (g^r_v, h^r_v * g^m)
    Voter->>Voter: Generate NIZK Validity Proof PI
    Voter->>VoteSvc: Submit Ballot { C, PI, T, sigma(T), Nullifier } (via Privacy Proxy)
    VoteSvc->>VoteSvc: Verify sigma(T), Verify PI, Check Nullifier is fresh
    VoteSvc->>Ledger: Append Ballot to Merkle Tree & Mark Nullifier Spent
    Ledger-->>VoteSvc: Merkle Leaf Index & Inclusion Proof
    VoteSvc-->>Voter: Signed Cryptographic Receipt & Tracking Code

    Note over Voter,Ledger: Phase 3: Individual Verification
    Voter->>Ledger: Query Tracking Code on Public Explorer
    Ledger-->>Voter: Return Merkle Inclusion Path to Root (Recorded-as-Cast Verified)

    Note over Ledger,Trustees: Phase 4: Homomorphic Tally & Threshold Decryption
    Ledger->>Trustees: Homomorphically Aggregate Ciphertexts -> C_total
    Trustees->>Trustees: Compute Partial Decryption Shares D_k + Chaum-Pedersen ZKPs
    Trustees->>Ledger: Publish Shares D_k, ZKPs, and Final Decrypted Counts
```

### Step-by-Step Data & Security Specification

| Step | Data In | Processing Performed | Data Out | Data Visibility | Security / Privacy Property Achieved |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Authentication** | Mock ID, Password, Mock OTP | Argon2id verification, MFA check, eligibility lookup | Auth Session JWT | Voter, Auth Service | Identity verification; prevents unauthorized registration |
| **2. Token Blinding** | Secret token $T$, blinding factor $r$ | $T' = T \cdot r^e \pmod N$ | Blinded token $T'$ | Voter client only | Blinds token content from the issuing authority |
| **3. Blind Signing** | Auth Token, Blinded Token $T'$ | Verify auth, check duplicate token request, sign $T'$ | $\sigma(T') = (T')^d \pmod N$ | Voter, Issuer | Issuer certifies eligibility without knowing $T$ |
| **4. Token Unblinding** | $\sigma(T')$, blinding factor $r$ | $\sigma(T) = \sigma(T') \cdot r^{-1} \pmod N$; $Null = H(T)$ | Valid token $(T, \sigma(T))$, $Null$ | Voter client only | Obtains valid anonymous bearer token |
| **5. Ballot Encryption** | Candidate choice $m$, Election Public Key $h$ | ElGamal encryption $C = (g^r, h^r g^m)$, NIZK proof $\Pi$ | Encrypted ballot $C$, Proof $\Pi$ | Voter client only | Confidentiality (choice is hidden); Well-formedness guaranteed |
| **6. Submission** | $C, \Pi, T, \sigma(T), Null$ | Strip IP/headers, verify signature, verify proof, check nullifier uniqueness | Ledger inclusion request | Voting Ingestion Service | Unlinkability to voter identity; duplicate prevention |
| **7. Ledger Append** | Ballot tuple | Atomic insert to Merkle tree, update state root | Merkle Receipt, Leaf Index | Public Bulletin Board | Tamper-evident, non-repudiable record |
| **8. Verification** | Tracking Code | Fetch Merkle audit path from leaf to published root | Valid / Invalid Status | Voter, Any Auditor | Recorded-as-Cast individual verifiability |
| **9. Tallying & Decryption** | All $C_j$ on ledger | Homomorphic product, threshold partial decryptions + ZKPs | Final candidate vote counts + ZKP proofs | All Trustees, Public | Tallied-as-Recorded universal verifiability; zero individual decryption |

---

## 6. Architectural Principle: Blockchain Is Not a Security Requirement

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

## 7. Ledger & Verifiable Bulletin Board Analysis

### 7.1 Problem Solved
In electronic voting, the publication layer must guarantee that:
1. No submitted ballot can be deleted, replaced, or reordered after receipt.
2. The tally includes every recorded ballot and no phantom ballots.
3. Every participant sees the identical election state (prevention of split-view attacks).

### 7.2 Why a Conventional Database is Insufficient
A conventional relational database (e.g., standard PostgreSQL/MySQL instance) possesses fundamental limitations in an untrusted election model:
- **Admin Privilege Mutation:** A database administrator (DBA) or an attacker who obtains database credentials can silently update rows (`UPDATE ballots SET ciphertext = ...`), drop rows, or insert retroactive ballots without leaving a verifiable mathematical trail.
- **No Non-Repudiation:** Database records do not natively provide non-interactive mathematical inclusion proofs to third parties without trusting the DB server's signature.
- **Split-View Vulnerability:** A centralized server can serve one set of records to an individual voter and a different set of records to the public tally auditor.

### 7.3 What is Stored on the Ledger (Public)
- Election metadata, start/end timestamps, candidate cryptographic rosters.
- Trustee public keys, Feldman VSS commitments, and election aggregate public key.
- Ballot submission entries: `(LeafIndex, NullifierHash, CiphertextVector, NIZKProof, Timestamp, Block/BatchSignature)`.
- Batch Merkle Tree Roots and signed state checkpoints.
- Trustee partial decryption shares and Chaum-Pedersen ZK proofs.
- Final election tally certificate.

### 7.4 What Must NEVER be Stored on the Ledger (Strictly Excluded)
- Plaintext voter names, mock IDs, email addresses, phone numbers.
- IP addresses, geolocation metadata, browser fingerprints, or transport headers.
- Correlation identifiers linking an authentication session to a ballot submission.
- Unencrypted plaintext votes.
- Blinding secrets or trustee private key shares.

### 7.5 Security Properties Provided by the Ledger
- **Append-Only Immutability:** Merkle tree state transitions are one-way; past leaves cannot be altered without changing the cryptographic root.
- **Public Auditability:** Independent observers can mirror the ledger and verify state transitions locally.
- **Cryptographic Inclusion Non-Repudiation:** A voter holding a signed Merkle path can prove ballot inclusion mathematically.

---

## 8. Data Separation Architecture (Identity vs. Ballot)

```mermaid
flowchart LR
    subgraph IdentityRealm ["IDENTITY REALM (Auth / Eligibility Service)"]
        direction TB
        ID_REC["Voter Record:
        - Mock Voter ID: MOCK-IND-98421
        - Name: Demo Citizen
        - Constituency: ND-01
        - Password Hash: Argon2id(...)
        - Has Received Token: TRUE"]
    end

    subgraph CryptographicBarrier ["CRYPTOGRAPHIC BARRIER (Chaum Blind Protocol)"]
        direction TB
        BLIND_OP["Blinded Token:
        T' = T * r^e mod N
        (Mathematical Blinding Factor r is
        held strictly on Voter's local device)"]
    end

    subgraph BallotRealm ["BALLOT REALM (Public Bulletin Board & Ledger)"]
        direction TB
        BALLOT_REC["Ledger Leaf #4081:
        - Nullifier: 0x8f4b...39a1
        - Token Sig: Verified sigma(T)
        - Ciphertext: (alpha, beta)
        - NIZK Proof: Verified
        - Merkle Index: 4081"]
    end

    IdentityRealm -->|Signs blinded message without knowing content| CryptographicBarrier
    CryptographicBarrier -->|Voter unblinds locally & submits anonymously| BallotRealm
```

---

## 9. Trust Boundaries & Security Enclaves

```mermaid
flowchart TD
    subgraph UntrustedZone ["Untrusted Network / Client Device"]
        Browser["Voter Browser / Client SDK"]
    end

    subgraph IngressEnclave ["Public Ingress Enclave"]
        WAF["WAF & Anti-DDoS Layer"]
        Proxy["Privacy Anonymizing Ingress Proxy"]
    end

    subgraph AuthEnclave ["Identity Enclave (Isolated VPC)"]
        AuthSvc["Auth & Eligibility Service"]
        AuthDB[("Mock Identity DB (Encrypted at Rest)")]
    end

    subgraph VotingEnclave ["Voting & Ledger Enclave (Isolated VPC)"]
        IngestSvc["Ballot Ingestion Service"]
        NullDB[("Nullifier DB")]
        MerkleEngine["Merkle Bulletin Board"]
        LedgerStore[("Immutable Ledger Storage")]
    end

    subgraph TrusteeEnclave ["Trustee Isolated Key Enclaves (Multi-Party)"]
        Trustee1["Trustee Node 1 (HSM/KMS Share)"]
        Trustee2["Trustee Node 2 (HSM/KMS Share)"]
        TrusteeN["Trustee Node N (HSM/KMS Share)"]
    end

    Browser -->|Encrypted HTTPS / TLS 1.3| WAF
    WAF --> AuthSvc
    WAF --> Proxy
    Proxy --> IngestSvc
    AuthSvc <--> AuthDB

    IngestSvc <--> NullDB
    IngestSvc <--> MerkleEngine
    MerkleEngine <--> LedgerStore

    LedgerStore -.-> Trustee1
    LedgerStore -.-> Trustee2
    LedgerStore -.-> TrusteeN
```
