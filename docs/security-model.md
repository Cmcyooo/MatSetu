# ChainVote: Cryptographic Security Model

> **Document Version:** 1.0.0-PROTOTYPE  
> **Status:** Research / Cryptographic Specification  
> **Mathematical Foundations:** Discrete Logarithm Problem (DLP), Decisional Diffie-Hellman (DDH), Random Oracle Model (ROM)

---

## 1. Cryptographic Foundations & Computational Assumptions

ChainVote grounds its security guarantees in standard, well-studied cryptographic assumptions:

### 1.1 Computational Assumptions
1. **Decisional Diffie-Hellman (DDH) Assumption:** Given a cyclic group $\mathbb{G}$ of prime order $q$ with generator $g$, and elements $(g^a, g^b, g^c)$, it is computationally infeasible for a probabilistic polynomial-time (PPT) adversary to distinguish $(g^a, g^b, g^{ab})$ from $(g^a, g^b, g^c)$ where $a, b, c \xleftarrow{\$} \mathbb{Z}_q$.
   * *Application:* Guarantees semantic security (IND-CPA) of Exponential ElGamal encrypted ballots.
2. **Discrete Logarithm Problem (DLP):** Given $g, y \in \mathbb{G}$, computing $x \in \mathbb{Z}_q$ such that $g^x = y$ is computationally intractable.
   * *Application:* Guarantees the secrecy of private threshold key shares and digital signature security.
3. **Collision Resistance of Hash Functions:** For $H: \{0,1\}^* \rightarrow \{0,1\}^{256}$ (SHA-256), finding $x \neq y$ such that $H(x) = H(y)$ is computationally intractable.
   * *Application:* Guarantees the immutability of the Merkle Bulletin Board and deterministic nullifier derivation.
4. **Random Oracle Model (ROM):** Fiat-Shamir heuristic transforms interactive zero-knowledge proofs into non-interactive zero-knowledge proofs (NIZK) with provable soundness in the ROM.

---

## 2. Key Hierarchy & Lifecycle Management

```
+---------------------------------------------------------------------------------------------------------+
|                                        CHAINVOTE KEY HIERARCHY                                          |
+------------------------------+--------------------+-----------------------+-----------------------------+
| Key Type                     | Algorithm / Size   | Custodian             | Lifecycle & Storage         |
+------------------------------+--------------------+-----------------------+-----------------------------+
| System Service Identity Keys | Ed25519 (RFC 8032) | Individual Micro-     | Ephemeral per deployment;   |
|                              |                    | services (Auth, Vote) | Stored in secure env/KMS    |
+------------------------------+--------------------+-----------------------+-----------------------------+
| Blind Signature Authority Key| RSA-PSS-4096 /     | Blind Token Issuer    | Generated per election;     |
|                              | Ed25519 Blind      | Service               | Rotated and archived        |
+------------------------------+--------------------+-----------------------+-----------------------------+
| Election Master Public Key   | Group G (e.g.      | Public Bulletin Board | Generated during pre-       |
|                              | Ristretto255)      | (Publicly broadcast)  | election Key Ceremony       |
+------------------------------+--------------------+-----------------------+-----------------------------+
| Trustee Threshold Key Shares | Shamir Shares over | $n$ Independent       | Isolated in Trustee Nodes;  |
|                              | $\mathbb{Z}_q$     | Trustees (k-of-n)     | Deleted post-tally proof    |
+------------------------------+--------------------+-----------------------+-----------------------------+
| Client Ephemeral Randomness  | CSPRNG 256-bit     | Voter Client Browser  | Ephemeral per ballot;       |
|                              |                    | (Local Memory)        | Zeroed immediately post-cast|
+------------------------------+--------------------+-----------------------+-----------------------------+
| Ledger State Signer Key      | Ed25519            | Merkle Bulletin Board | Dedicated HSM/KMS key for   |
|                              |                    | Engine                | signing state checkpoints   |
+------------------------------+--------------------+-----------------------+-----------------------------+
```

### 2.1 Threshold Key Generation (DKG) Ceremony
1. Before an election starts, $n$ trustees execute a Verifiable Secret Sharing (Feldman VSS) protocol or Distributed Key Generation (DKG).
2. Each trustee $i$ selects secret polynomial $f_i(x) = a_{i,0} + a_{i,1}x + \dots + a_{i,k-1}x^{k-1} \pmod q$.
3. Public commitments $A_{i,j} = g^{a_{i,j}}$ are published to the Bulletin Board.
4. The election master public key is established as $h = \prod_{i=1}^n g^{a_{i,0}} = g^s$, where $s = \sum a_{i,0}$ is never assembled in any single location.
5. Each trustee receives their verifiable secret share $s_i = \sum_{j=1}^n f_j(i) \pmod q$.

---

## 3. End-to-End Verifiability (E2E-V) Architecture

ChainVote fulfills the three classical requirements of End-to-End Verifiable elections:

```mermaid
flowchart LR
    subgraph E2E ["End-to-End Verifiability Triad"]
        direction TB
        CAI["1. Cast-as-Intended
        (Benaloh Challenge / Audit Ballot)
        Voter confirms ciphertext accurately
        contains their selected candidate."]
        
        RAC["2. Recorded-as-Cast
        (Merkle Tree Inclusion Receipt)
        Voter confirms their exact ballot
        leaf is committed to the public ledger."]
        
        TAR["3. Tallied-as-Recorded
        (Homomorphic Sum + Decryption ZKP)
        Auditor confirms final tally mathematically
        matches all recorded ciphertexts."]
    end

    CAI --> RAC --> TAR
```

### 3.1 Cast-as-Intended: Benaloh Challenge Protocol
To guarantee that a compromised client device does not substitute candidate choices before encryption:
1. Client encrypts choice $m$ with randomness $r$, creating ciphertext $C = (g^r, h^r g^m)$ and proof $\Pi$.
2. UI prompts the voter: **[Cast Ballot]** or **[Audit / Challenge Ballot]**.
3. If **Audit** is selected:
   - Client reveals $r$ and $m$ on the screen and generates a QR code.
   - Voter scans QR code with a secondary independent device (e.g. smartphone or auditor app).
   - Independent device recomputes $C' = (g^r, h^r g^m)$ and confirms it matches $C$.
   - The audited ciphertext is discarded and cannot be cast.
4. If **Cast** is selected, client submits $C$ to the Voting Service.

### 3.2 Recorded-as-Cast: Merkle Tree Inclusion Proofs
1. The Bulletin Board maintains a binary Merkle Tree over all submitted ballot hashes:
   $$\text{Leaf}_i = H(\text{Nullifier}_i \parallel C_i \parallel \Pi_i \parallel \text{Timestamp}_i)$$
2. When a ballot is accepted, the service issues an inclusion path:
   $$\text{AuditPath}_i = \{ (H_1, \text{left}), (H_2, \text{right}), \dots, (H_d, \text{left}) \}$$
3. The voter's client or public explorer hashes iteratively up to the published root $R$:
   $$\text{Root} = H(H(\dots H(\text{Leaf}_i \parallel H_1) \dots) \parallel H_d)$$
4. If $\text{Root} == \text{PublishedSignedRoot}$, the ballot is provably recorded.

### 3.3 Tallied-as-Recorded: Chaum-Pedersen Proof of Decryption
1. After homomorphic aggregation, aggregate ciphertext is $C_{\text{total}} = (\alpha, \beta) = (g^{\sum r_j}, h^{\sum r_j} g^{\sum m_j})$.
2. Each trustee $i$ publishes partial decryption factor $D_i = \alpha^{s_i}$ and proves in zero-knowledge that:
   $$\log_g(h_i) = \log_\alpha(D_i) = s_i$$
3. Trustee selects random $w \xleftarrow{\$} \mathbb{Z}_q$, computes commitments $a = g^w$, $b = \alpha^w$.
4. Challenge $c = H(g \parallel h_i \parallel \alpha \parallel D_i \parallel a \parallel b)$.
5. Response $z = w + c \cdot s_i \pmod q$.
6. Any observer verifies:
   $$g^z \stackrel{?}{=} a \cdot h_i^c \quad \text{and} \quad \alpha^z \stackrel{?}{=} b \cdot D_i^c$$

---

## 4. Nullifier Mechanism & Double-Vote Prevention

To enforce one-person-one-vote without compromising privacy:
1. Each voter receives an unblinded token $T$.
2. The nullifier is computed deterministically as:
   $$Nullifier = \text{HMAC-SHA256}(T, \text{"ChainVote-Nullifier:"} \parallel \text{ElectionID})$$
3. Properties:
   - **Deterministic:** The same token $T$ presented twice for the same election generates the exact same nullifier.
   - **One-Way:** The nullifier reveals no information about $T$, the blind signature, or the voter's identity.
   - **Cross-Election Unlinkable:** Because ElectionID is mixed into the derivation, a voter's nullifier in Election A cannot be correlated with their nullifier in Election B.

---

## 5. Security Event Auditing & Anomaly Thresholds

```
+---------------------------------------------------------------------------------------------------------+
|                                    SECURITY MONITORING & EVENT TAXONOMY                                 |
+--------------------+-----------------------------+--------------------+---------------------------------+
| Event Code         | Trigger Condition           | Severity           | Automated Response              |
+--------------------+-----------------------------+--------------------+---------------------------------+
| SEC-AUTH-BRUTE     | > 5 failed logins / 60s     | Medium             | Exponential backoff + IP jail   |
+--------------------+-----------------------------+--------------------+---------------------------------+
| SEC-NUL-REPLAY     | Duplicate nullifier submit  | High               | Reject transaction + Log alert  |
+--------------------+-----------------------------+--------------------+---------------------------------+
| SEC-ZKP-FAIL       | Invalid NIZK proof in ballot| High               | Immediate drop + Bad peer score |
+--------------------+-----------------------------+--------------------+---------------------------------+
| SEC-ROOT-MISMATCH  | Local root != Published root| Critical           | Alert all auditors; pause tally |
+--------------------+-----------------------------+--------------------+---------------------------------+
| SEC-TRUSTEE-FAIL   | Invalid Chaum-Pedersen DLEQ | Critical           | Reject trustee share; trigger   |
|                    |                             |                    | threshold quorum recalculation  |
+--------------------+-----------------------------+--------------------+---------------------------------+
```

---

## 6. Implementation Risk Register Reference

All cryptographic implementations in ChainVote carry critical implementation risks (e.g. padding oracle vulnerabilities, Fiat-Shamir transcript binding omissions, threshold ceremony failure, and side-channel timing leaks). Detailed risk mitigations, complexity factors, and verification requirements are formally cataloged in the [Implementation Risk Register (docs/threat-model.md)](threat-model.md#5-implementation-risk-register).
