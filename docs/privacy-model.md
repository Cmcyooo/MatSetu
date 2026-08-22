# ChainVote: Privacy Architecture & Ballot Secrecy Model

> **Document Version:** 1.0.0-PROTOTYPE  
> **Status:** Research / Privacy Specification  
> **Core Guarantee:** Mathematical Unlinkability between Voter Identity and Ballot Selection (Guaranteed strictly under the documented cryptographic, infrastructure, trustee, and endpoint trust assumptions)

---

## 1. The Core Privacy Axiom: Unlinkability

In electronic voting systems, privacy cannot be guaranteed by access control policies, encryption keys held by system administrators, or promises of database confidentiality. A database containing records of the form:

$$\text{voter\_id} \longrightarrow \text{candidate\_choice}$$

or even:

$$\text{voter\_id} \longrightarrow \text{ballot\_tracking\_id} \longrightarrow \text{encrypted\_choice}$$

represents an immediate catastrophic vulnerability to insider subpoena, database dumps, rogue administrators, and post-election coercion.

### The ChainVote Architectural Invariant
**At no point in the lifecycle of an election does any database, log file, server memory, or network packet contain a simultaneous binding between a voter's real/mock identity and their unblinded voting credential, nullifier, tracking code, or candidate selection.**

> [!IMPORTANT]
> **Trust-Bounded Unlinkability Statement:**  
> Unlinkability between an identified voter and their ballot choice is **not** unconditional. It holds **only** under the joint satisfaction of the following documented trust assumptions:
> 1. **Cryptographic Hardness:** The underlying cryptographic hardness assumptions (DDH, DLP, RSA-FDH) remain unbroken by adversaries.
> 2. **Endpoint Integrity:** The voter's client device correctly executes blinding and encryption routines and uses an uncompromised CSPRNG.
> 3. **Threshold Non-Collusion:** Fewer than $k$ out of $n$ distributed decryption trustees collude to inspect unaggregated ciphertexts.
> 4. **Transport Metadata Sanitization:** Network-level side channels (IP addresses, precise timestamps, TLS fingerprints) are decoupled via privacy proxies and temporal jitter.

```
+----------------------------------------------------------------------------------------------------+
|                                    STRICT DATA UNLINKABILITY BARRIER                                |
+---------------------------------------------------+------------------------------------------------+
|              IDENTITY REALM (Auth Service)        |       BALLOT REALM (Bulletin Board / Ledger)   |
+---------------------------------------------------+------------------------------------------------+
| - Mock Voter ID / EPIC Number                     | - Anonymous Nullifier (0x9a3f...)              |
| - Citizen Full Name & Constituency Code           | - Unblinded Credential Token                   |
| - Password Hash (Argon2id) & MFA Secret           | - ElGamal Encrypted Ballot Ciphertext          |
| - Credential Issuance Flag (has_received_token)   | - Non-Interactive Zero-Knowledge Proof (NIZK)  |
| - Blinded Token Request (m')                      | - Merkle Leaf Index & Inclusion Audit Path     |
|                                                   | - Public Tracking Code Hash                    |
+---------------------------------------------------+------------------------------------------------+
|               NEVER SEES:                         |                 NEVER SEES:                    |
| - Unblinded Token (m)                             | - Voter ID / Name                              |
| - Derived Nullifier                               | - Authentication Credentials                   |
| - Encrypted Ballot Ciphertext                     | - Session Identifiers                          |
| - Candidate Selection                             | - IP Addresses / User Agents                   |
+---------------------------------------------------+------------------------------------------------+
```

---

## 2. Cryptographic Separation: The Chaum Blind Signature Protocol

To bridge the gap between verifying eligibility (which requires identity) and casting a ballot (which requires anonymity), ChainVote implements the **Chaum Blind Signature Protocol**.

```mermaid
sequenceDiagram
    autonumber
    actor Voter as Voter Client Device
    participant Auth as Auth & Blind Issuer Service
    participant Ingest as Ballot Ingestion Service

    Note over Voter,Auth: Step A: Blinding & Issuance (Identity Known, Token Secret)
    Voter->>Voter: 1. Generate random 256-bit secret token: T
    Voter->>Voter: 2. Sample random blinding factor: r in Z*_N
    Voter->>Voter: 3. Compute blinded message: T_prime = T * r^e mod N
    Voter->>Auth: 4. Authenticate & send blinded message T_prime
    Auth->>Auth: 5. Verify eligibility & check has_received_token == false
    Auth->>Auth: 6. Sign blinded token: s_prime = (T_prime)^d mod N
    Auth->>Auth: 7. Mark has_received_token = true
    Auth-->>Voter: 8. Return blind signature s_prime

    Note over Voter: Step B: Client Unblinding (Local Device Only)
    Voter->>Voter: 9. Compute unblinded signature: s = s_prime * r^-1 mod N
    Voter->>Voter: 10. Note: s^e = T mod N (Valid signature on original T!)
    Voter->>Voter: 11. Derive Nullifier = H(T || ElectionID)

    Note over Voter,Ingest: Step C: Anonymous Submission (Token Known, Identity Secret)
    Voter->>Ingest: 12. Submit { EncryptedBallot C, NIZK Proof PI, Token T, Signature s, Nullifier }
    Ingest->>Ingest: 13. Verify: s^e == T mod N
    Ingest->>Ingest: 14. Verify: Nullifier not in SpentNullifiersSet
    Ingest->>Ingest: 15. Record Nullifier & commit C to Merkle Bulletin Board
```

### Mathematical Proof of Unlinkability (Under Stated Assumptions)
- The Blind Issuer observes only $T' = T \cdot r^e \pmod N$.
- Because $r$ is chosen uniformly at random from $\mathbb{Z}_N^*$, $T'$ is statistically independent of $T$.
- For any observed unblinded token $T$ and any prior signing transaction $T'$, there exists a unique blinding factor $r = (T'/T)^{1/e} \pmod N$.
- Under the assumption that the blinding factor $r$ remains secret on the client and transport metadata is decoupled, even a colluding Authentication and Voting Service cannot link the unblinded token $(T, s)$ to the session where $T'$ was signed with probability better than random guessing ($1/N_{\text{voters}}$).

---

## 3. Verifiability vs. Coercion Resistance

A critical distinction in cryptographic voting systems is the difference between:

### A. Proving that a ballot was included ("Recorded-as-Cast")
- **Mechanism:** The voter receives a cryptographic tracking code:
  $$\text{Tracker} = H(\text{Ciphertext} \parallel \text{Nullifier} \parallel \text{LeafIndex})$$
- **Verification:** The voter queries the public Merkle tree. If the hash matches the leaf at `LeafIndex` and the Merkle proof connects to the published state root, the voter has non-interactive proof that their ballot is committed.
- **Privacy Property:** The tracker contains only the *ciphertext* and *nullifier*. An external observer inspecting the tracker cannot learn the candidate choice because ElGamal ciphertexts are semantically secure under the DDH assumption.

### B. Proving who voted for which candidate ("Vote Selling / Coercion")
- **The Threat:** A coercer or vote buyer demands that the voter prove they voted for Candidate $X$.
- **Protection in ChainVote:**
  1. The tracking code does not display candidate names.
  2. Because the voter's randomness $r$ is ephemeral and deleted after casting, the voter cannot prove to a third party after the fact how they voted without having retained $r$.
  3. While an active coercer who demands $r$ in advance can verify the ciphertext, the system prevents passive post-election receipts from proving the vote choice.

---

## 4. Defenses Against Traffic Analysis & Side-Channel Linkage

Even with cryptographic token blinding, side-channels at the transport layer could theoretically allow an adversary to correlate an authentication session with a ballot submission. ChainVote specifies four layers of defense:

```
+---------------------------------------------------------------------------------------------------------+
|                                    TRANSPORT PRIVACY DEFENSE LAYERS                                     |
+--------------------+---------------------------------------+--------------------------------------------+
| Defense Layer      | Threat Vector                         | Concrete Mitigation                        |
+--------------------+---------------------------------------+--------------------------------------------+
| 1. Session         | Correlating HTTP session cookies or   | Complete disconnection of HTTP client      |
|    Decoupling      | auth headers with ballot submissions. | contexts; vote submission uses a clean,    |
|                    |                                       | unauthenticated fetch request with no auth |
|                    |                                       | headers or cookies.                        |
+--------------------+---------------------------------------+--------------------------------------------+
| 2. Network IP      | Correlating voter IP address at auth  | Ingress Privacy Proxy strips client IP,    |
|    Stripping       | time with voter IP at ballot time.    | User-Agent, and client headers before      |
|                    |                                       | forwarding payload to Voting Service.      |
+--------------------+---------------------------------------+--------------------------------------------+
| 3. Temporal Jitter | Correlating timestamp $t_1$ (auth)    | Client introduces randomized delay         |
|    & Batching      | with timestamp $t_2$ (ballot submit). | ($\Delta t \in [5\text{s}, 60\text{s}]$)   |
|                    |                                       | between credential acquisition and cast.   |
+--------------------+---------------------------------------+--------------------------------------------+
| 4. Uniform Payload | Distinguishing ballot choices by      | All ElGamal ciphertexts are fixed-size     |
|    Sizing          | ciphertext byte length.               | byte arrays regardless of candidate ID.    |
+--------------------+---------------------------------------+--------------------------------------------+
```

---

## 5. Forward Secrecy & Data Minimization

1. **Client Ephemeral Storage:** The voter's client browser stores the blinding factor $r$ and secret token $T$ strictly in volatile RAM. Upon receiving the Merkle inclusion receipt, all intermediate plaintext choices and randomness values are overwritten with zeros.
2. **Server Zero-Persistence Policy:** The Voting Ingestion Service never logs incoming TCP metadata or payloads to plaintext debug files. Only the cryptographic tuple `(Nullifier, Ciphertext, Proof, Timestamp)` is persisted directly to the Merkle log.
