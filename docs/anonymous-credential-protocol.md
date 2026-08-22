# ChainVote: Anonymous Voting Credential Protocol Specification (Phase 3A)

> **Document Version:** 2.0.0-PROTOCOL-SPEC-RFC9474-ALIGNED  
> **Phase Status:** Phase 1 & Phase 2 Locked | Phase 3A Final Cryptographic Specification  
> **Security Classification:** Cryptographic Protocol Specification  
> **Target Subsystem:** Anonymous Voting Credential Subsystem (RFC 9474 RSABSSA & Deterministic Nullifiers)  
> **Standardization Status:** Aligned with **RFC 9474** (IRTF/CFRG Informational RFC) and **RFC 8017** (PKCS#1 v2.2)  
> **Notice:** *Academic research prototype protocol specification. Strictly operates on synthetic mock identities without live government infrastructure.*

---

## 1. Purpose

This document establishes the official cryptographic protocol specification for ChainVote's **Anonymous Voting Credential Subsystem**.

The protocol provides the cryptographic bridge between the **Identity Realm** (which authenticates voters and verifies eligibility) and the **Ballot Realm** (which ingests encrypted votes and verifies credential authenticity without learning voter identity). Under explicit, documented cryptographic, endpoint, and transport trust assumptions, this mechanism prevents double voting while eliminating any direct link between voter identities and their ballots.

---

## 2. Scope & Status

### 2.1 Standardization Framework
- **RFC 8017 (PKCS#1 v2.2):** Internet Standards Track RFC defining raw RSA primitives, RSA-OAEP, and the **RSASSA-PSS** signature scheme.
- **RFC 9474 (RSA Blind Signatures with Appendix - RSABSSA):** **IRTF / CFRG Informational RFC** (published February 2024 by C. A. Wood, D. Benjamin, and C. Patton). RFC 9474 standardizes a blind-signature protocol utilizing RSA-PSS encoding.
- **Academic Research Scope:** While RFC 9474 is a peer-reviewed CFRG Informational specification, adherence to RFC 9474 does **not** make ChainVote production-ready. Substantial formal verification, Hardware Security Module (HSM) integration, and nation-scale electoral oversight remain mandatory prior to any production consideration.

### 2.2 Scope Boundaries
- **In Scope for Phase 3A:**
  - Comprehensive comparison of custom RSA-FDH vs. RFC 9474 RSABSSA across 13 security and engineering dimensions.
  - Evaluation of the four official RFC 9474 ciphersuite variants (`RSABSSA-SHA384-PSS-Randomized`, `RSABSSA-SHA384-PSSZERO-Randomized`, `RSABSSA-SHA384-PSS-Deterministic`, `RSABSSA-SHA384-PSSZERO-Deterministic`).
  - Selection and formal parameterization of **`RSABSSA-SHA384-PSSZERO-Deterministic`** (with 4096-bit RSA key modulus).
  - High-entropy input message validation for deterministic preparation ($512\text{ bits}$ client entropy in $T$).
  - Canonical binary serialization for credential token $T$ and nullifier inputs.
  - Mathematical blinding, blind signing, unblinding, and standard RSASSA-PSS verification protocols.
  - Identity Realm vs. Ballot Realm visibility matrix.
  - Concurrency models (SQLite `BEGIN IMMEDIATE` prototype vs. PostgreSQL `SERIALIZABLE` production).
  - Deterministic domain-separated nullifier derivation formula.
  - Precise demarcation of library-provided primitives vs. custom protocol-layer code (**HIGH RISK**).
  - Implementation Contract for Phase 3B.
- **Strictly Out of Scope:**
  - Application implementation code (reserved for Phase 3B).
  - Modifying Phase 2 Identity Realm code.
  - Client-side ballot preparation and Homomorphic ElGamal encryption (Phase 4).
  - Merkle Bulletin Board ledger ingestion (Phase 5).
  - Threshold decryption key ceremony (Phase 6).

---

## 3. Cryptographic Scheme Evaluation & RFC 9474 Variant Selection

### 3.1 Custom RSA-FDH vs. RFC 9474 RSABSSA Evaluation

The table below evaluates the custom RSA Full Domain Hash (RSA-FDH) blind-signature construction against **RFC 9474 RSABSSA**:

```
+-------------------------------------------------------------------------------------------------------------------------+
|                                    BLIND SIGNATURE SCHEME EVALUATION MATRIX                                             |
+----+-----------------------------+------------------------------------+-------------------------------------------------+
| #  | Evaluation Dimension        | Custom RSA-FDH Construction        | RFC 9474 RSABSSA (CFRG Informational)           |
+----+-----------------------------+------------------------------------+-------------------------------------------------+
| 1  | **Security Model**          | Random Oracle Model (ROM) on raw   | Random Oracle Model (ROM) on EMSA-PSS           |
|    |                             | big-integer representatives.       | encoding with formal reductions to RSA.         |
+----+-----------------------------+------------------------------------+-------------------------------------------------+
| 2  | **Mathematical Blindness**  | Information-theoretic in Z_N* for  | Information-theoretic in Z_N* for uniformly     |
|    |                             | uniformly sampled r in Z_N*.       | sampled r in Z_N*.                              |
+----+-----------------------------+------------------------------------+-------------------------------------------------+
| 3  | **Unforgeability**          | Provable one-more unforgeability   | Provable one-more unforgeability under standard |
|    |                             | (Bellare & Rogaway, Coron).        | RSA assumption (Bellare et al., CFRG analysis). |
+----+-----------------------------+------------------------------------+-------------------------------------------------+
| 4  | **Standardization Status**  | Ad-hoc / Non-standardized custom   | **IRTF / CFRG Informational RFC (RFC 9474)**    |
|    |                             | protocol specification.            | published Feb 2024 with public test vectors.    |
+----+-----------------------------+------------------------------------+-------------------------------------------------+
| 5  | **RSA-PSS Compatibility**   | **Zero Compatibility:** Standard   | **Full Compatibility:** Resulting unblinded     |
|    |                             | PSS verifiers reject FDH digests.  | signature is a valid standard RSA-PSS signature.|
+----+-----------------------------+------------------------------------+-------------------------------------------------+
| 6  | **Implementation Complexity**| High: Requires custom MGF1 full-   | Lower: Leverages standard EMSA-PSS encoding and |
|    |                             | domain hash and rejection loop.    | standard high-level library verifiers.          |
+----+-----------------------------+------------------------------------+-------------------------------------------------+
| 7  | **Custom Crypto Required**  | ~150-200 lines of custom integer   | ~30-50 lines of modular math; message encoding  |
|    |                             | hashing, padding, and math.        | and verification use standard primitives.       |
+----+-----------------------------+------------------------------------+-------------------------------------------------+
| 8  | **Testing & Test Vectors**  | High complexity: Requires building | **Low Complexity:** Official RFC 9474 test      |
|    |                             | custom test vector harness.        | vectors can be verified directly.               |
+----+-----------------------------+------------------------------------+-------------------------------------------------+
| 9  | **Auditability**            | Poor: Auditors must inspect custom | **High:** Auditors inspect conformance to       |
|    |                             | hash-to-range logic.               | standardized RFC 9474 algorithm definitions.    |
+----+-----------------------------+------------------------------------+-------------------------------------------------+
| 10 | **Academic Prototype Fit**  | Moderate: Functional but bespoke.  | **EXCELLENT:** Demonstrates alignment with      |
|    |                             |                                    | modern CFRG privacy standards (Privacy Pass).   |
+----+-----------------------------+------------------------------------+-------------------------------------------------+
| 11 | **Production Research Fit** | Low: Cannot interoperate with      | **High:** Compatible with modern IETF Privacy   |
|    |                             | standard PKI or HSM envelopes.     | Pass (RFC 9576/9577) infrastructure.            |
+----+-----------------------------+------------------------------------+-------------------------------------------------+
| 12 | **Interoperability**        | ChainVote-proprietary only.        | Standardized across Python, Rust, Go, and Web.  |
+----+-----------------------------+------------------------------------+-------------------------------------------------+
| 13 | **Risk of Implementation    | **HIGH:** Modulo reduction bias,   | **Significantly Reduced:** Standard PSS framing |
|    |    Mistakes**               | counter overflows, non-coprimality.| eliminates custom hash-to-range flaws.          |
+----+-----------------------------+------------------------------------+-------------------------------------------------+
```

### 3.2 Evaluation of Official RFC 9474 Ciphersuite Variants

RFC 9474 specifies four standard parameter suites for SHA-384 based on two design dimensions:
1. **Salt Length ($sLen$):** `PSS` ($sLen = hLen = 48\text{ bytes}$) vs. `PSSZERO` ($sLen = 0\text{ bytes}$).
2. **Message Preparation Function:** `Randomized` (`PrepareRandomize` with 32-byte CSPRNG prefix) vs. `Deterministic` (`PrepareIdentity` with raw input).

```
+-------------------------------------------------------------------------------------------------------------------------+
|                                    RFC 9474 VARIANT COMPARISON & SELECTION                                              |
+------------------------------------------+-----------+--------------------+---------------------------------------------+
| RFC 9474 Official Ciphersuite Name       | Salt Len  | Message Prep       | Evaluation for ChainVote Anonymous Voting   |
+------------------------------------------+-----------+--------------------+---------------------------------------------+
| `RSABSSA-SHA384-PSS-Randomized`          | 48 bytes  | 32-byte Prefix     | Redundant salt and prefix overhead.         |
+------------------------------------------+-----------+--------------------+---------------------------------------------+
| `RSABSSA-SHA384-PSSZERO-Randomized`      | 0 bytes   | 32-byte Prefix     | Unnecessary random prefix for high-entropy T|
+------------------------------------------+-----------+--------------------+---------------------------------------------+
| `RSABSSA-SHA384-PSS-Deterministic`       | 48 bytes  | Identity (Raw msg) | Requires client to store/transport PSS salt.|
+------------------------------------------+-----------+--------------------+---------------------------------------------+
| **`RSABSSA-SHA384-PSSZERO-Deterministic`**| **0 bytes**| **Identity (Raw)**| **SELECTED:** Optimal determinism, zero     |
| *(RFC 9474 Section 4)*                   |           |                    | auxiliary salt, standard PSS verification.  |
+------------------------------------------+-----------+--------------------+---------------------------------------------+
```

### 3.3 Entropy Validation for Deterministic Preparation (`PrepareIdentity`)

RFC 9474 specifies that deterministic message preparation (`PrepareIdentity`) is mathematically safe and recommended if and only if the input message $msg$ provides high entropy ($\ge 128\text{ bits}$).

**ChainVote Token Entropy Analysis:**
The canonical credential message $B_T = \text{CanonicalSerialize}(T)$ contains:
- `token_id`: Exactly 32 bytes ($256\text{ bits}$) of fresh CSPRNG random scalar $s_{\text{token}}$.
- `nullifier_seed`: Exactly 32 bytes ($256\text{ bits}$) of fresh CSPRNG random scalar $s_{\text{null}}$.
- `election_id`, `constituency_code`, `version`.

**Total Fresh Entropy Generated Per Token:**
$$\text{Entropy}(B_T) = 256\text{ bits } (s_{\text{token}}) + 256\text{ bits } (s_{\text{null}}) = \mathbf{512\text{ bits of fresh CSPRNG entropy}}$$

Because $512\text{ bits} \gg 128\text{ bits}$, the input message space contains $2^{512}$ possibilities. This guarantees that an adversarial signer cannot mount dictionary or precomputation attacks against $B_T$. Injecting an auxiliary `PrepareRandomize` 32-byte prefix would add zero security benefit while complicating presentation payloads.

### 3.4 Selected Ciphersuite Specification

**OFFICIAL RFC 9474 CIPHERSUITE: `RSABSSA-SHA384-PSSZERO-Deterministic` (with RSA-4096)**

1. **Modulus Size ($|N|$):** 4096 bits ($k = 512\text{ bytes}$).
2. **Public Exponent ($e$):** $65537 = 2^{16} + 1$.
3. **Hash Function:** SHA-384 ($hLen = 48\text{ bytes}$).
4. **Mask Generation Function:** MGF1 with SHA-384 (RFC 8017 Section B.2.1).
5. **PSS Salt Length ($sLen$):** $sLen = 0$ (`PSSZERO`, deterministic EMSA-PSS encoding per RFC 8017 Section 9.1.1).
6. **Encoded Message Bit Length ($emBits$):** $emBits = |N| - 1 = 4095\text{ bits}$ ($emLen = \lceil emBits / 8 \rceil = 512\text{ bytes}$).
7. **Message Preparation:** `PrepareIdentity` ($msg = B_T$).
8. **Verification Interoperability:** Standard RFC 8017 verification:
   $$\text{RSASSA-PSS-VERIFY}(PK, msg = B_T, signature = s_{\text{bytes}}, \text{Hash} = \text{SHA-384}, sLen = 0)$$

---

## 4. Anonymous Credential Structure ($T$)

The secret credential token $T$ is generated exclusively in volatile memory on the voter's client device:

```
+---------------------------------------------------------------------------------------------------------+
|                                  ANONYMOUS CREDENTIAL STRUCTURE (T)                                     |
+-------------------+---------------+------------------+--------------------------------------------------+
| Field Name        | Logical Type  | Representation   | Description & Invariant                          |
+-------------------+---------------+------------------+--------------------------------------------------+
| `version`         | Integer       | uint8 (1 byte)   | Protocol version tag (fixed at `0x01`).          |
+-------------------+---------------+------------------+--------------------------------------------------+
| `election_id`     | String        | UTF-8 string     | Scopes credential to target election.            |
+-------------------+---------------+------------------+--------------------------------------------------+
| `constituency_code`| String       | UTF-8 string     | Scopes credential to parliamentary constituency. |
+-------------------+---------------+------------------+--------------------------------------------------+
| `token_id`        | Bytes         | 32 bytes (256 b) | CSPRNG nonce (s_token) ensuring global token ID. |
+-------------------+---------------+------------------+--------------------------------------------------+
| `nullifier_seed`  | Bytes         | 32 bytes (256 b) | Secret scalar (s_null) for nullifier derivation. |
+-------------------+---------------+------------------+--------------------------------------------------+
```

### 4.1 Canonical Length-Prefixed Binary Serialization

To prevent any canonical serialization ambiguity, $T$ is packed into a deterministic byte array:

$$\mathbf{B_T} = \text{CanonicalSerialize}(T) = \text{0x01} \parallel \text{uint16\_be}(\text{len}(E)) \parallel E \parallel \text{uint16\_be}(\text{len}(C)) \parallel C \parallel \text{TokenID} \parallel \text{NullifierSeed}$$

Where:
- `0x01` is the 1-byte version tag.
- $\text{uint16\_be}(\text{len}(E))$ is the 2-byte big-endian byte length of `election_id`.
- $E$ is the raw UTF-8 byte sequence of `election_id` ($\le 64\text{ bytes}$).
- $\text{uint16\_be}(\text{len}(C))$ is the 2-byte big-endian byte length of `constituency_code`.
- $C$ is the raw UTF-8 byte sequence of `constituency_code` ($\le 32\text{ bytes}$).
- $\text{TokenID}$ is exactly 32 bytes ($s_{\text{token}}$).
- $\text{NullifierSeed}$ is exactly 32 bytes ($s_{\text{null}}$).

---

## 5. Deterministic Nullifier Construction

$$\mathbf{Nullifier} = \mathbf{SHA\text{-}256}(\mathbf{\text{CanonicalEncodeNullifier}}(\mathbf{election\_id}, \mathbf{nullifier\_seed}))$$

$$\text{CanonicalEncodeNullifier}(E, S) = \text{"ChainVote-Nullifier-v1:"} \parallel \text{uint16\_be}(\text{len}(E)) \parallel E \parallel S$$

Where:
- $\text{"ChainVote-Nullifier-v1:"}$ is the explicit 23-byte ASCII domain separator.
- $\text{uint16\_be}(\text{len}(E))$ is the 2-byte big-endian length of $E$.
- $E$ is the UTF-8 bytes of `election_id`.
- $S$ is the 32-byte secret nullifier seed ($s_{\text{null}}$).

### 5.1 Properties:
1. **Deterministic:** Exactly one 256-bit hexadecimal nullifier corresponds to a valid credential in a given election.
2. **Zero Central Key Escrow:** No server-side private key is needed; auditors independently verify that $Nullifier == \text{SHA-256}(\text{CanonicalEncodeNullifier}(T.\text{election\_id}, T.\text{nullifier\_seed}))$.
3. **Cross-Election Independence:** Length-prefixed `election_id` binding prevents cross-election nullifier correlation.

---

## 6. RFC 9474 RSABSSA Blinding & Issuance Protocol

```mermaid
sequenceDiagram
    autonumber
    actor Voter as Voter Client Device
    participant Auth as Identity Service
    participant Issuer as Credential Issuer Enclave
    participant Ballot as Ballot Ingestion Service (Future)

    Note over Voter,Issuer: PHASE A: Credential Issuance Protocol (RFC 9474 RSABSSA)
    
    Voter->>Voter: 1. Generate T = (v1, elec_id, const_code, token_id, null_seed)
    Voter->>Voter: 2. Compute canonical message bytes: msg = CanonicalSerialize(T)
    Voter->>Voter: 3. Compute EMSA-PSS encoding: encoded_msg = EMSA_PSS_ENCODE(msg, emBits=4095, sLen=0)
    Voter->>Voter: 4. Convert to integer: m = OS2IP(encoded_msg)
    Voter->>Voter: 5. Sample blinding factor r in Z_N* (Assert gcd(r, N) == 1)
    Voter->>Voter: 6. Compute blinded message: m_prime = (m * r^e) mod N

    Voter->>Auth: 7. POST /credentials/issue { elec_id, const_code, blinded_message: m_prime } [Bearer Auth]
    
    critical Atomic DB Transaction (SQLite: BEGIN IMMEDIATE / Postgres: SERIALIZABLE)
        Auth->>Auth: 8. Validate Bearer Session & Voter Eligibility
        Auth->>Auth: 9. Query CredentialIssuanceRecord(voter_id, elec_id)
        Auth->>Auth: 10. Assert has_received_credential == false
        Auth->>Auth: 11. Lock / Insert Record (status="ISSUED", hash=SHA256(m_prime))
    end

    Auth->>Issuer: 12. Request Blind Signature on m_prime for elec_id
    Issuer->>Issuer: 13. Assert 1 < m_prime < N and gcd(m_prime, N) == 1
    Issuer->>Issuer: 14. Compute blind signature: s_prime = (m_prime)^d mod N
    Issuer-->>Auth: 15. Return s_prime
    Auth-->>Voter: 16. HTTP 201 Created { blind_signature: s_prime, issuer_key_id }

    Note over Voter: PHASE B: Client Unblinding & Standard Verification
    Voter->>Voter: 17. Compute modular inverse: r_inv = r^(-1) mod N
    Voter->>Voter: 18. Compute unblinded signature: s_int = (s_prime * r_inv) mod N
    Voter->>Voter: 19. Convert to bytes: s_bytes = I2OSP(s_int, 512)
    Voter->>Voter: 20. Verify signature via standard RSASSA-PSS-VERIFY(PK_issuer, msg, s_bytes, sLen=0)
    Voter->>Voter: 21. Derive Nullifier = SHA256(CanonicalEncodeNullifier(elec_id, null_seed))
    Voter->>Voter: 22. Securely zeroize r and r_inv from client RAM

    Note over Voter,Ballot: PHASE C: Anonymous Ballot Presentation (Standard Verification)
    Voter->>Ballot: 23. POST /ballot/submit { T, signature: s_bytes, nullifier: Nullifier, C, PI } [Via Privacy Proxy]
    
    critical Atomic Ballot Ingestion
        Ballot->>Ballot: 24. Standard Verify: RSASSA_PSS_VERIFY(PK_issuer, CanonicalSerialize(T), s_bytes, sLen=0)
        Ballot->>Ballot: 25. Assert T.elec_id == ActiveElection.id && T.const_code == Ballot.const_code
        Ballot->>Ballot: 26. Assert Nullifier == SHA256(CanonicalEncodeNullifier(T.elec_id, T.null_seed))
        Ballot->>Ballot: 27. Assert Nullifier NOT IN SpentNullifiersSet
        Ballot->>Ballot: 28. Insert Nullifier into SpentNullifiersSet
        Ballot->>Ballot: 29. Append (Nullifier, C, PI) to Merkle Bulletin Board
    end

    Ballot-->>Voter: 30. Return Cryptographic Merkle Inclusion Receipt
```

### 6.1 Step-by-Step Mathematical Algorithms

#### Step 1: `RSABSSA-Blind(PK, msg)` (Client)
1. Let $PK = (N, e)$ with $k = 512\text{ bytes}$ ($4096\text{ bits}$).
2. Compute $emBits = 4095$ ($emLen = 512\text{ bytes}$).
3. Compute encoded message using standard RFC 8017 EMSA-PSS:
   $$encoded\_msg = \text{EMSA-PSS-ENCODE}(msg = B_T, emBits = 4095, \text{Hash} = \text{SHA-384}, sLen = 0)$$
4. Convert to big integer: $m = \text{OS2IP}(encoded\_msg)$.
5. Sample random blinding factor $r \xleftarrow{\$} \mathbb{Z}_N^*$ such that $\gcd(r, N) == 1$ and $1 < r < N$.
6. Compute blinded message representative:
   $$m' = (m \cdot r^e) \pmod N$$
7. Output: Blinded request $m'$.

#### Step 2: `RSABSSA-BlindSign(SK, m')` (Credential Issuer)
1. Let $SK = (N, d)$.
2. Verify input bounds: Assert $1 < m' < N$ and $\gcd(m', N) == 1$.
3. Compute blind signature representative:
   $$s' = (m')^d \pmod N$$
4. Output: Blind signature $s'$.

#### Step 3: `RSABSSA-Unblind(PK, s', r)` (Client)
1. Compute modular inverse: $r^{-1} \equiv r^{-1} \pmod N$ using Extended Euclidean Algorithm.
2. Compute unblinded signature representative:
   $$s = (s' \cdot r^{-1}) \pmod N$$
3. Convert to 512-byte string: $s_{\text{bytes}} = \text{I2OSP}(s, k = 512)$.
4. Output: Unblinded signature $s_{\text{bytes}}$.

#### Step 4: `RSABSSA-Verify(PK, msg, s_bytes)` (Ballot Service & Client)
1. Execute standard RFC 8017 RSASSA-PSS verification:
   $$\text{result} = \text{RSASSA-PSS-VERIFY}(PK, msg = B_T, signature = s_{\text{bytes}}, \text{Hash} = \text{SHA-384}, sLen = 0)$$
2. Output: `VALID` or `INVALID`.

---

## 7. Identity Realm vs. Ballot Realm Visibility Matrix

```
+---------------------------------------------------------------------------------------------------------+
|                                        DATA VISIBILITY MATRIX                                           |
+-----------------------------------+------------------+-------------------+-----------------+------------+
| Data Element                      | Identity Service | Credential Issuer | Ballot Service  | Voter      |
|                                   | (Auth Subsystem) | (Signing Module)  | (Future Ledger) | Client     |
+-----------------------------------+------------------+-------------------+-----------------+------------+
| Voter Identity (ID, Name, EPIC)   | **FULL**         | NONE              | **STRICT ZERO** | **FULL**   |
+-----------------------------------+------------------+-------------------+-----------------+------------+
| Voter Eligibility Status          | **FULL**         | Verified Flag     | **STRICT ZERO** | **FULL**   |
+-----------------------------------+------------------+-------------------+-----------------+------------+
| Auth Session Token                | **FULL**         | NONE              | **STRICT ZERO** | **FULL**   |
+-----------------------------------+------------------+-------------------+-----------------+------------+
| Blinding Factor ($r$)             | **STRICT ZERO**  | **STRICT ZERO**   | **STRICT ZERO** | **FULL**   |
+-----------------------------------+------------------+-------------------+-----------------+------------+
| Blinded Message ($m'$)            | **FULL**         | **FULL**          | **STRICT ZERO** | **FULL**   |
+-----------------------------------+------------------+-------------------+-----------------+------------+
| Blind Signature ($s'$)            | **FULL**         | **FULL**          | **STRICT ZERO** | **FULL**   |
+-----------------------------------+------------------+-------------------+-----------------+------------+
| Unblinded Token ($T$)             | **STRICT ZERO**  | **STRICT ZERO**   | **FULL**        | **FULL**   |
+-----------------------------------+------------------+-------------------+-----------------+------------+
| Unblinded Signature ($s$)         | **STRICT ZERO**  | **STRICT ZERO**   | **FULL**        | **FULL**   |
+-----------------------------------+------------------+-------------------+-----------------+------------+
| Nullifier Seed ($s_{\text{null}}$)| **STRICT ZERO**  | **STRICT ZERO**   | Embedded in T   | **FULL**   |
+-----------------------------------+------------------+-------------------+-----------------+------------+
| Derived Nullifier                 | **STRICT ZERO**  | **STRICT ZERO**   | **FULL**        | **FULL**   |
+-----------------------------------+------------------+-------------------+-----------------+------------+
| Encrypted Ballot Ciphertext       | **STRICT ZERO**  | **STRICT ZERO**   | **FULL**        | **FULL**   |
+-----------------------------------+------------------+-------------------+-----------------+------------+
| Candidate Selection (Plaintext)   | **STRICT ZERO**  | **STRICT ZERO**   | **STRICT ZERO** | **FULL**   |
+-----------------------------------+------------------+-------------------+-----------------+------------+
```

---

## 8. Concurrency & Locking Specification

### 8.1 SQLite Prototype Concurrency Model (Current Workspace)
1. **Transaction Mode:** Issuance routes execute inside a `BEGIN IMMEDIATE` transaction.
2. **Locking Semantics:** `BEGIN IMMEDIATE` acquires a reserved database lock prior to read/write operations, blocking concurrent threads.
3. **Database Invariant:** Compound unique index `UNIQUE(voter_id, election_id)` on table `credential_issuances`.
4. **Idempotency & Collision Behavior:**
   - If a record exists for `(voter_id, election_id)` and `blinded_token_hash == SHA256(m')`, the route returns the cached `blind_signature` (safe retransmission).
   - If a record exists and `blinded_token_hash != SHA256(m')`, the route aborts with HTTP `409 Conflict (CREDENTIAL_ALREADY_ISSUED)`.

### 8.2 PostgreSQL Production Concurrency Model (Future Production Design)
1. **Isolation Level:** `READ COMMITTED` or `REPEATABLE READ`.
2. **Row Lock Query:** `SELECT id, status, blind_signature, blinded_token_hash FROM credential_issuances WHERE voter_id = :vid AND election_id = :eid FOR UPDATE;`

---

## 9. Cryptographic Library Reality & High-Risk Components

```
+---------------------------------------------------------------------------------------------------------+
|                                    CRYPTOGRAPHIC LIBRARY COMPONENT AUDIT                                 |
+------------------------------+-------------------------------------+------------------------------------+
| Protocol Component           | Library / Module Providing Feature  | Implementation Status & Risk Level |
+------------------------------+-------------------------------------+------------------------------------+
| RSA-4096 Keypair Generation  | `cryptography.hazmat.primitives...` | **Standard Library Provided:**     |
| and Serialization (PKCS#8)   |                                     | Mature, OpenSSL backend.           |
+------------------------------+-------------------------------------+------------------------------------+
| CSPRNG Entropy Generation    | Python `secrets` / OS `/dev/urandom`| **Standard Library Provided:**     |
| (TokenID, NullifierSeed, r)  |                                     | Cryptographically secure random.   |
+------------------------------+-------------------------------------+------------------------------------+
| SHA-384 / SHA-256 Hashing    | `cryptography.hazmat.primitives...` | **Standard Library Provided:**     |
|                              | or Python `hashlib`                 | FIPS standard implementation.      |
+------------------------------+-------------------------------------+------------------------------------+
| RSASSA-PSS Verification      | `cryptography.hazmat.primitives...` | **Standard Library Provided:**     |
| (Ballot Ingestion Service)   | `rsa.RSAPublicKey.verify(..., PSS)` | Audited standard library verifier. |
+------------------------------+-------------------------------------+------------------------------------+
| EMSA-PSS Encoding (Client)   | Protocol-Layer / Library Bridge     | ⚠️ **MEDIUM RISK:** Client-side    |
| (RFC 8017 Section 9.1.1)     |                                     | formatting with sLen=0.            |
+------------------------------+-------------------------------------+------------------------------------+
| Blinding Transformation      | **Protocol-Layer Implementation**   | ⚠️ **HIGH RISK:** Modular math     |
| (m' = m * r^e mod N)         | (Python C-runtime `pow()`)          | must enforce gcd(r, N) == 1.       |
+------------------------------+-------------------------------------+------------------------------------+
| Raw Blind Signing            | **Protocol-Layer Implementation**   | ⚠️ **HIGH RISK:** Signing over     |
| (s' = (m')^d mod N)          | (Python C-runtime `pow()`)          | raw integer representatives.       |
+------------------------------+-------------------------------------+------------------------------------+
| Unblinding Operation         | **Protocol-Layer Implementation**   | ⚠️ **HIGH RISK:** Modular inverse  |
| (s = s' * r^(-1) mod N)      | (`pow(r, -1, N)`)                   | must be verified mathematically.   |
+------------------------------+-------------------------------------+------------------------------------+
```

---

## 10. Phase 3B Implementation Contract

Phase 3B will implement the RFC 9474 RSABSSA protocol specified in this document:

```
+---------------------------------------------------------------------------------------------------------+
|                                    PHASE 3B IMPLEMENTATION CONTRACT                                     |
+---------------------------------------------------------------------------------------------------------+

1. CRYPTOGRAPHIC SCHEME:
   - Variant: `RSABSSA-SHA384-PSSZERO-Deterministic` (RFC 9474).
   - Parameters: |N| = 4096 bits, e = 65537, Hash = SHA-384, sLen = 0, Prep = PrepareIdentity.
   - Nullifier: SHA-256(CanonicalEncodeNullifier(election_id, nullifier_seed)).

2. PROTOCOL MODULES TO IMPLEMENT:
   - `src/crypto/rsabssa.py`:
     * `generate_issuer_keypair(key_size=4096) -> (RSAPrivateKey, RSAPublicKey)`
     * `emsa_pss_encode(msg: bytes, em_bits: int = 4095, hash_algo=SHA384, s_len: int = 0) -> bytes`
     * `blind_message(m_int: int, public_key: RSAPublicKey) -> Tuple[int, int]` [m' = m * r^e mod N]
     * `blind_sign(m_prime: int, private_key: RSAPrivateKey) -> int`            [s' = (m')^d mod N]
     * `unblind_signature(s_prime: int, r: int, public_key: RSAPublicKey) -> bytes` [s = (s'*r^-1) mod N]
     * `verify_credential_signature(public_key: RSAPublicKey, msg: bytes, sig_bytes: bytes) -> bool`
        [Uses standard cryptography.hazmat RSASSA-PSS verifier with sLen=0]
   - `src/crypto/credential.py`:
     * `AnonymousCredential` schema & `canonical_serialize(T) -> bytes`
     * `derive_nullifier(election_id: str, nullifier_seed: bytes) -> str`

3. IDENTITY REALM DATABASE ADDITIONS:
   - Create table `credential_issuances`:
     * `id` (INTEGER, PK, Autoincrement)
     * `voter_id` (VARCHAR(64), Index, Not Null)
     * `election_id` (VARCHAR(64), Index, Not Null)
     * `constituency_code` (VARCHAR(32), Not Null)
     * `blinded_token_hash` (VARCHAR(64), Not Null)
     * `blind_signature` (TEXT, Not Null)
     * `status` (VARCHAR(16), Default "ISSUED")
     * `issued_at` (DATETIME, Default UTC)
     * `UNIQUE(voter_id, election_id)`

4. API ENDPOINTS:
   - `GET  /api/v1/credentials/issuer-key`  -> Expose PK_issuer (N, e) & SHA-256 fingerprint.
   - `POST /api/v1/credentials/issue`       -> Authenticated route: validates voter eligibility, executes
                                               BEGIN IMMEDIATE SQLite transaction, checks 1-per-election,
                                               and returns blind signature s'.

5. MANDATORY TEST SUITE:
   - RFC 9474 Official Test Vectors: Validate against CFRG published test vectors.
   - Mathematical Correctness: Blind -> Sign -> Unblind -> Standard PSS Verify == True across 50 trials.
   - Standard Library Verifier Interoperability: Verify unblinded signature using pyca/cryptography rsa.verify().
   - Concurrency & Double Issuance: Multi-threaded parallel requests result in exactly 1 issuance.
   - Safe Idempotency: Retransmitting identical m_prime safely returns cached s'.
   - Cross-Election Isolation: Credential signed for Election A fails verification in Election B.
   - Privacy Boundary Reflection: Credential issuance records contain zero unblinded tokens or nullifiers.
+---------------------------------------------------------------------------------------------------------+
```

---

**END OF PHASE 3A PROTOCOL SPECIFICATION.**
