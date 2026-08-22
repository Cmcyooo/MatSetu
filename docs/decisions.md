# ChainVote: Architecture Decision Records (ADRs)

> **Document Version:** 1.0.0-PROTOTYPE  
> **Status:** Approved Architectural Decisions  
> **Format:** Standard MADR (Markdown Architecture Decision Records)

---

## Index of Decisions

- [ADR-001: Anonymous Credential Mechanism — Chaumian Blind Signatures vs. zk-SNARKs](#adr-001-anonymous-credential-mechanism--chaumian-blind-signatures-vs-zk-snarks)
- [ADR-002: Ballot Privacy & Tallying Strategy — Additive Homomorphic ElGamal vs. Verifiable Mix-Nets](#adr-002-ballot-privacy--tallying-strategy--additive-homomorphic-elgamal-vs-verifiable-mix-nets)
- [ADR-003: Public Verifiable Storage — Append-Only Merkle Tree Bulletin Board vs. Public Blockchain](#adr-003-public-verifiable-storage--append-only-merkle-tree-bulletin-board-vs-public-blockchain)
- [ADR-004: Key Governance & Decryption Authority — Threshold Secret Sharing (k-of-n) with DLEQ Proofs](#adr-004-key-governance--decryption-authority--threshold-secret-sharing-k-of-n-with-dleq-proofs)
- [ADR-005: Architectural Domain Isolation — Complete Separation of Identity and Ballot Databases](#adr-005-architectural-domain-isolation--complete-separation-of-identity-and-ballot-databases)
- [ADR-006: Client Integrity Verification — Benaloh Interactive Challenge for Cast-as-Intended](#adr-006-client-integrity-verification--benaloh-interactive-challenge-for-cast-as-intended)
- [ADR-007: Recommended Technology Stack for Prototype Implementation](#adr-007-recommended-technology-stack-for-prototype-implementation)
- [ADR-008: Mock Identity Architecture — Strict Isolation from Real Government Systems](#adr-008-mock-identity-architecture--strict-isolation-from-real-government-systems)
- [ADR-009: Anonymous Credential Protocol — RFC 9474 RSABSSA & Deterministic Nullifier Specification](#adr-009-anonymous-credential-protocol--rfc-9474-rsabssa--deterministic-nullifier-specification)

---

### ADR-001: Anonymous Credential Mechanism — Chaumian Blind Signatures vs. zk-SNARKs

* **Status:** Accepted
* **Context:** The system requires a mechanism to issue voting credentials to authenticated voters such that the voting service can verify validity without linking the credential to the voter's identity.
* **Decision:** Implement **Chaumian Blind Signatures** (RSA-4096 / Blind Schnorr) for the Phase 1 & 2 prototype.
* **Rationale:**
  - Chaumian blind signatures have over 40 years of peer-reviewed mathematical analysis and standard implementations.
  - Computational overhead is minimal on client browsers and server nodes ($\le 5\text{ ms}$ signing/verification).
  - Provides cryptographic unlinkability for the token payload under the standard RSA blind signature scheme and the documented endpoint/transport trust assumptions.
  - While zk-SNARK anonymous credentials (e.g. Semaphore / BBS+ proofs) offer advanced multi-attribute scoping, they require trusted setups or heavy proving circuits on client devices that increase prototype complexity without enhancing the core one-person-one-vote guarantee.

---

### ADR-002: Ballot Privacy & Tallying Strategy — Additive Homomorphic ElGamal vs. Verifiable Mix-Nets

* **Status:** Accepted
* **Context:** Ballots must remain encrypted during transmission and storage. Counting must occur without decrypting individual ballots.
* **Decision:** Implement **Additive Homomorphic ElGamal Encryption** over standard prime-order groups (e.g. Ristretto255 / Secp256k1) with Fiat-Shamir NIZK proofs of 0/1 validity.
* **Rationale:**
  - In additive homomorphic encryption, the aggregate tally is computed simply by multiplying ciphertexts: $\prod C_i = (\prod g^{r_i}, \prod h^{r_i} g^{m_i})$.
  - Decryption is performed *only once* per candidate on the aggregate product, mathematically preventing individual ballot decryption.
  - Computationally much lighter and more transparent for third-party auditors than verifiable mix-nets (e.g. Bayer-Groth / Verificatum), which require expensive verifiable shuffle proofs and re-encryption matrices.

---

### ADR-003: Public Verifiable Storage — Append-Only Merkle Tree Bulletin Board vs. Public Blockchain

* **Status:** Accepted
* **Context:** The system requires a transparent, tamper-evident log for ballot submissions and tally certificates.
* **Decision:** Implement an **Append-Only Merkle Tree Bulletin Board** (similar to Certificate Transparency / Trillian architecture) with signed state roots, designed with an interface that can optionally anchor state roots to a public/consortium ledger.
* **Rationale:**
  - **Blockchain Is Not a Security Requirement:** ChainVote does not employ blockchain simply due to project nomenclature. The core verifiability and integrity requirements—tamper evidence, append-only records, public auditability, cryptographic inclusion proofs, and verifiable state commitments—are fully achieved via a cryptographic Merkle tree bulletin board.
  - Public EVM/Solidity blockchains suffer from prohibitive gas transaction costs, public network latency, strict payload constraints, and public gas-funder address linkage risks.
  - A cryptographic Merkle log provides direct $\mathcal{O}(\log N)$ inclusion proofs and $\mathcal{O}(1)$ root verification natively in standard web browsers.
  - **When a Distributed Blockchain/Consensus Layer is Justified:** A multi-party distributed blockchain/BFT consensus network is justified strictly in multi-stakeholder adversarial environments where multiple mutually distrusting sovereign authorities (e.g. competing political parties, election monitors, the judiciary, and independent civil society observers) run consensus validator nodes to eliminate single-operator split-view, censorship, or availability risks. For the prototype, an append-only Merkle bulletin board with signed checkpoints achieves all required mathematical integrity properties.

---

### ADR-004: Key Governance & Decryption Authority — Threshold Secret Sharing (k-of-n) with DLEQ Proofs

* **Status:** Accepted
* **Context:** If a single central server holds the election private key, an insider or compromised server could decrypt individual ballots prior to aggregation.
* **Decision:** Adopt a **$k$-of-$n$ Threshold Cryptosystem** (Feldman Verifiable Secret Sharing / Shamir Secret Sharing) with Chaum-Pedersen Discrete Logarithm Equality (DLEQ) Zero-Knowledge Proofs.
* **Rationale:**
  - Distributes the election decryption capability across $n$ independent entities (e.g., representatives of different political parties, judiciary, independent election observers).
  - Any $k$ trustees can collaborate to decrypt the aggregate tally, but fewer than $k$ trustees learn zero information about the votes.
  - Trustees submit partial decryption factors accompanied by Chaum-Pedersen ZKPs, allowing anyone to verify mathematically that the decryption was computed faithfully without revealing the private key shares.

---

### ADR-005: Architectural Domain Isolation — Complete Separation of Identity and Ballot Databases

* **Status:** Accepted
* **Context:** Accidental joining of identity tables and ballot tables would destroy voter privacy.
* **Decision:** Enforce **hard architectural domain isolation**: The Authentication Service and Ballot Ingestion Service run as distinct services with dedicated, non-shared database instances and separate network credentials.
* **Rationale:**
  - Eliminates the possibility of SQL joins (`SELECT * FROM voters JOIN ballots ON ...`).
  - Restricts access to the Identity Database strictly to the Auth Service.
  - The Ballot Ingestion Service operates in a zero-identity context, receiving only unblinded tokens and ciphertexts.

---

### ADR-006: Client Integrity Verification — Benaloh Interactive Challenge for Cast-as-Intended

* **Status:** Accepted
* **Context:** A compromised client browser could theoretically encrypt a candidate different from the voter's selection.
* **Decision:** Provide a **Benaloh Interactive Challenge** protocol ("Audit or Cast") in the client application.
* **Rationale:**
  - Allows a voter to challenge the client software: before casting, the voter can choose to audit the ciphertext, revealing the ephemeral randomness $r$ to verify the encryption on an independent tool/device.
  - Detects cheating client software with high statistical confidence if the device attempts systematic vote manipulation.

---

### ADR-007: Recommended Technology Stack for Prototype Implementation

* **Status:** Accepted
* **Context:** The prototype requires a reliable, transparent, modular, and high-performance technology stack with robust cryptographic library support.
* **Decision:**
  - **Backend & Cryptographic Engine:** Python 3.11+ with **FastAPI**, **Pydantic v2**, and standard cryptographic libraries (`cryptography`, `pycryptodome`, `petlib` / `gmpy2` / curve primitives).
  - **Frontend / Client Portal:** **React / TypeScript** (modern, responsive UI with Web Crypto and client-side arithmetic).
  - **Ledger / Bulletin Board:** Native Python Merkle Tree engine backed by SQLite / PostgreSQL with JSON-RPC/REST export.
  - **Testing & Verification:** Pytest suite with property-based cryptographic testing (`hypothesis`).
* **Rationale:**
  - Python FastAPI provides clear, readable code essential for academic evaluation, peer review, and verifiable mathematical scripting.
  - React/TypeScript allows rich client-side encryption flows and interactive verification dashboards without server-side plaintext leakage.

---

### ADR-008: Mock Identity Architecture — Strict Isolation from Real Government Systems

* **Status:** Accepted
* **Context:** Live national election and identity systems (Aadhaar, ECI NVSP) require strict statutory authority, certified hardware, and legal frameworks that are out of scope for an academic prototype.
* **Decision:** ChainVote will strictly operate on **synthetic mock voter datasets** generated locally for research scenarios (e.g. simulated Non-Resident Indian voters across diverse constituencies).
* **Rationale:**
  - Protects real citizen privacy and eliminates compliance/legal risks.
  - Allows full reproducible testing of edge cases (e.g. high-concurrency token issuance, simulated voter fraud, trustee collusion).

---

### ADR-009: Anonymous Credential Protocol — RFC 9474 RSABSSA & Deterministic Nullifier Specification

* **Status:** Accepted (Phase 3A Final Cryptographic Decision)
* **Context:** The system requires an anonymous voting credential issuance mechanism bridging the Identity Realm and Ballot Realm while enforcing strict one-person-one-credential constraints and mathematical unlinkability.
* **Decision:**
  1. **Standardized Blind Signature Scheme:** Implement **RFC 9474 RSABSSA** (specifically official ciphersuite **`RSABSSA-SHA384-PSSZERO-Deterministic`** with 4096-bit RSA keys).
     - Key parameters: RSA-4096 ($|N| = 4096\text{ bits}$, $e = 65537$, $emBits = 4095$).
     - Hash function: SHA-384 with MGF1-SHA384.
     - PSS Salt Length: $sLen = 0$ (`PSSZERO`, deterministic EMSA-PSS encoding per RFC 8017 Section 9.1.1).
     - Message Preparation: `PrepareIdentity` (`Deterministic`), validated because the canonical token $T$ embeds 512 bits of fresh CSPRNG entropy ($TokenID \parallel NullifierSeed$), exceeding the required threshold.
     - Verification: The unblinded signature $s$ is directly verified using standard off-the-shelf library RSASSA-PSS verifiers (`RSASSA-PSS-VERIFY` with `MGF1(SHA-384)` and `salt_length = 0`).
  2. **Credential Structure ($T$):** Packed using deterministic length-prefixed binary encoding containing `version` (uint8), `election_id` (length-prefixed UTF-8), `constituency_code` (length-prefixed UTF-8), `token_id` (256-bit CSPRNG), and `nullifier_seed` (256-bit CSPRNG).
  3. **Nullifier Formula:** Derived deterministically without central server key escrow:
     $$Nullifier = \text{SHA-256}(\text{"ChainVote-Nullifier-v1:"} \parallel \text{uint16\_be}(\text{len}(\text{election\_id})) \parallel \text{election\_id} \parallel \text{nullifier\_seed})$$
  4. **Concurrency & Double-Issuance Control:**
     - *SQLite Prototype:* Enforce single credential issuance per voter per election using SQLite `BEGIN IMMEDIATE` transaction locking combined with an RDBMS `UNIQUE(voter_id, election_id)` constraint.
     - *PostgreSQL Production:* Enforce row-level `SELECT ... FOR UPDATE` locks within `SERIALIZABLE` transactions.
     - *Idempotency:* Safe retransmission returns cached $s'$ if and only if `blinded_token_hash == SHA256(m')`.
  5. **Cryptographic Realism & Library Demarcation:**
     - Key generation, loading, SHA-384 hashing, and RSASSA-PSS verification are provided directly by standard `cryptography` libraries.
     - Protocol-layer blinding ($m \cdot r^e \pmod N$), blind signing ($(m')^d \pmod N$), unblinding ($s' \cdot r^{-1} \pmod N$), and EMSA-PSS formatting are protocol-layer components and classified as **HIGH RISK** requiring strict property-based testing.
     - RFC 9474 is an IRTF/CFRG Informational RFC, not an Internet Standards Track RFC. Adherence to RFC 9474 provides state-of-the-art cryptographic alignment (used in Privacy Pass) but does not alone constitute production readiness.
* **Alternatives Evaluated and Rejected:**
  - *Custom RSA-FDH (Ad-hoc):* Rejected in favor of RFC 9474 because custom Full Domain Hash rejection loops require bespoke non-standard verifiers, whereas RFC 9474 produces signatures verifiable by standard, audited RSASSA-PSS library APIs.
  - *Blind Schnorr Signatures:* Rejected due to severe unforgeability vulnerabilities under concurrent asynchronous network execution (Wagner's ROS polynomial-time attack), lack of standardized high-level Python library support, and multi-round stateful communication requirements.
  - *Centralized Server HMAC Nullifier ($Nullifier = \text{HMAC}(K_{\text{server}}, T)$):* Rejected because it introduces a single point of failure and centralized secret key dependency that prevents independent public verification of nullifier derivations by third-party auditors.
  - *zk-SNARK Anonymous Credentials (Semaphore / BBS+):* Deferred to future advanced research phases due to trusted setup requirements and heavy client-side proof generation circuits.
* **Rationale:**
  - RFC 9474 RSABSSA provides clean 2-message round complexity, provable one-more unforgeability under standard RSA hardness, and direct interoperability with standard RSA-PSS verification implementations.



