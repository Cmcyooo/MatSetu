# ChainVote: Data Model & Data Classification

> **Document Version:** 1.0.0-PROTOTYPE  
> **Status:** Research / Data Specification  
> **Core Principle:** Strict Tiered Data Classification & Schema Separation

---

## 1. Data Classification Scheme

Every data element within ChainVote is categorized into one of four sensitivity tiers:

```
+--------------------------------------------------------------------------------------------------------------------+
|                                            DATA CLASSIFICATION MATRIX                                              |
+----------------------+------------------------------------------+-----------------------+--------------------------+
| Classification Tier  | Representative Data Elements             | Primary Storage       | Access Control           |
+----------------------+------------------------------------------+-----------------------+--------------------------+
| 1. PUBLIC            | - Election metadata & Candidate rosters  | Public Merkle Ledger  | Unrestricted read access |
|                      | - Election Master Public Key             | Bulletin Board & CDN  | for all citizens,        |
|                      | - Encrypted Ballots (alpha, beta)        |                       | observers, and auditors. |
|                      | - NIZK Validity Proofs & DLEQ Proofs     |                       |                          |
|                      | - Merkle Roots, Paths, State Checkpoints |                       |                          |
|                      | - Final Decrypted Tallies & Certificates |                       |                          |
+----------------------+------------------------------------------+-----------------------+--------------------------+
| 2. SENSITIVE         | - Mock Voter Profile & EPIC IDs          | Identity Database     | Restricted to Auth       |
|                      | - Constituency & Jurisdiction mapping    | (Isolated Private     | Service via mTLS;        |
|                      | - Credential issuance audit timestamps   | VPC)                  | Encrypted at rest.       |
|                      | - Rate-limiting counters & IP telemetry  |                       |                          |
+----------------------+------------------------------------------+-----------------------+--------------------------+
| 3. CONFIDENTIAL      | - Password hashes (Argon2id)             | Identity DB &         | Internal Auth Service    |
|                      | - Mock MFA / TOTP Shared Secrets         | Session Cache (Redis) | memory only; Expired     |
|                      | - Short-lived Auth Session Tokens (JWT)  |                       | and purged automatically.|
+----------------------+------------------------------------------+-----------------------+--------------------------+
| 4. CRYPTOGRAPHIC     | - Trustee Private Key Shares ($s_i$)     | Trustee Key Enclaves  | Isolated in memory /     |
|    SECRET            | - Blind Signature Authority Private Key  | / Hardware KMS        | KMS; Strict threshold    |
|                      | - Client Blinding Factor ($r$)           | & Client Ephemeral    | quorum activation;       |
|                      | - Client Secret Token ($T$)              | RAM                   | Zeroed immediately.      |
+----------------------+------------------------------------------+-----------------------+--------------------------+
```

---

## 2. Logical Data Schemas

### 2.1 Identity Domain Schema (Isolated Identity Database)

```json
// Entity: MockVoter (Confidential / Sensitive)
{
  "voter_id": "MOCK-IND-KA-094182",
  "full_name": "Rohan Sharma (Mock)",
  "constituency_code": "KA-PC-26",
  "state_code": "KA",
  "email": "rohan.mock@example.org",
  "password_hash": "$argon2id$v=19$m=65536,t=3,p=4$...",
  "mfa_secret_encrypted": "enc:aes256gcm:...",
  "status": "ACTIVE",
  "registered_at": "2026-03-01T10:00:00Z"
}

// Entity: CredentialIssuanceRecord (Sensitive)
{
  "issuance_id": "iss-88129031",
  "voter_id": "MOCK-IND-KA-094182",
  "election_id": "elec-lok-sabha-2026-demo",
  "constituency_code": "KA-PC-26",
  "token_issued_at": "2026-04-10T14:22:15Z",
  "blinded_token_hash": "sha256:4a8b...19f2",
  "has_received_token": true
}
```

> **Notice:** The Identity Domain contains no information regarding the unblinded token, the nullifier, or the cast ballot.

---

### 2.2 Election & Governance Schema (Public)

```json
// Entity: Election (Public)
{
  "election_id": "elec-lok-sabha-2026-demo",
  "title": "General Parliamentary Election (Prototype Demo)",
  "status": "ACTIVE", // DRAFT | KEY_CEREMONY | ACTIVE | CLOSED | TALLYING | PUBLISHED
  "start_time": "2026-04-10T00:00:00Z",
  "end_time": "2026-04-12T23:59:59Z",
  "cryptographic_parameters": {
    "group": "Ristretto255",
    "generator": "0xe2f2ae69c6e61fed03fc31b9e822b28e9d91a3080ec330380f32271e375df672",
    "election_public_key": "0x3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29",
    "threshold_k": 3,
    "total_trustees_n": 5
  },
  "constituencies": [
    {
      "constituency_code": "KA-PC-26",
      "name": "Bangalore South (Mock)",
      "candidates": [
        { "candidate_id": "CAND-01", "name": "Aarav Patel", "party": "Democratic Vision (Demo)", "crypto_index": 0 },
        { "candidate_id": "CAND-02", "name": "Priya Sundaram", "party": "National Progress (Demo)", "crypto_index": 1 },
        { "candidate_id": "CAND-NOTA", "name": "None of the Above (NOTA)", "party": "NOTA", "crypto_index": 2 }
      ]
    }
  ]
}
```

---

### 2.3 Ballot & Public Ledger Schema (Public Bulletin Board)

```json
// Entity: BallotSubmissionPayload (Submitted anonymously by Voter Client)
{
  "election_id": "elec-lok-sabha-2026-demo",
  "constituency_code": "KA-PC-26",
  "nullifier": "0x8f4b63e176c4983a537f71b9c7e7b51b2289f381c8188185c7a5223cb25413a9",
  "unblinded_token": {
    "token_value": "0x44c18f2...",
    "signature": "0x9812ba3..."
  },
  "encrypted_ballot": {
    "ciphertexts": [
      { "alpha": "0x11a3...", "beta": "0x55d2..." }, // Candidate 0
      { "alpha": "0x77e1...", "beta": "0x88c9..." }, // Candidate 1
      { "alpha": "0x99f4...", "beta": "0x33b8..." }  // Candidate 2 (NOTA)
    ],
    "nizk_validity_proof": {
      "commitments": ["0xaa1...", "0xbb2..."],
      "challenges": ["0xcc3...", "0xdd4..."],
      "responses": ["0xee5...", "0xff6..."]
    }
  }
}

// Entity: MerkleLeafRecord (Immutable Append-Only Record on Ledger)
{
  "leaf_index": 1042,
  "leaf_hash": "sha256:d6b2c7e0...",
  "election_id": "elec-lok-sabha-2026-demo",
  "constituency_code": "KA-PC-26",
  "nullifier": "0x8f4b63e176c4983a537f71b9c7e7b51b2289f381c8188185c7a5223cb25413a9",
  "encrypted_ballot_hash": "sha256:fa23419...",
  "timestamp": "2026-04-10T14:35:02.128Z",
  "block_height": 105,
  "merkle_root_at_insert": "0x9871abf0..."
}

// Entity: VoterInclusionReceipt (Returned to Voter for Local Verification)
{
  "tracking_code": "TRK-KA26-1042-9A8F",
  "election_id": "elec-lok-sabha-2026-demo",
  "leaf_index": 1042,
  "leaf_hash": "sha256:d6b2c7e0...",
  "merkle_root": "0x9871abf0...",
  "audit_path": [
    { "position": "right", "hash": "sha256:112233..." },
    { "position": "left", "hash": "sha256:445566..." },
    { "position": "left", "hash": "sha256:778899..." }
  ],
  "server_signature": "0xed25519:5b81..."
}
```

---

### 2.4 Tallying & Decryption Schema (Public)

```json
// Entity: TallyCertificate (Public Bulletin Board)
{
  "election_id": "elec-lok-sabha-2026-demo",
  "constituency_code": "KA-PC-26",
  "total_ballots_tallied": 50000,
  "homomorphic_aggregate": [
    { "candidate_id": "CAND-01", "alpha_sum": "0xaa...", "beta_sum": "0xbb..." },
    { "candidate_id": "CAND-02", "alpha_sum": "0xcc...", "beta_sum": "0xdd..." },
    { "candidate_id": "CAND-NOTA", "alpha_sum": "0xee...", "beta_sum": "0xff..." }
  ],
  "trustee_partial_decryptions": [
    {
      "trustee_id": "TRUSTEE-01",
      "partial_shares": ["0xd1...", "0xd2...", "0xd3..."],
      "chaum_pedersen_proofs": [
        { "a": "0x1...", "b": "0x2...", "challenge": "0x3...", "response": "0x4..." }
      ]
    },
    {
      "trustee_id": "TRUSTEE-02",
      "partial_shares": ["0xd4...", "0xd5...", "0xd6..."],
      "chaum_pedersen_proofs": [...]
    },
    {
      "trustee_id": "TRUSTEE-03",
      "partial_shares": ["0xd7...", "0xd8...", "0xd9..."],
      "chaum_pedersen_proofs": [...]
    }
  ],
  "final_results": [
    { "candidate_id": "CAND-01", "candidate_name": "Aarav Patel", "votes": 26500 },
    { "candidate_id": "CAND-02", "candidate_name": "Priya Sundaram", "votes": 22100 },
    { "candidate_id": "CAND-NOTA", "candidate_name": "NOTA", "votes": 1400 }
  ],
  "certified_at": "2026-04-13T02:00:00Z"
}
```

---

### 2.5 Security Telemetry Schema (Confidential / Sensitive)

```json
// Entity: SecurityLogEntry
{
  "log_id": "log-904128",
  "timestamp": "2026-04-10T14:35:02.130Z",
  "event_code": "SEC-NUL-REPLAY",
  "severity": "HIGH",
  "service_source": "ballot-ingestion-svc",
  "redacted_metadata": {
    "election_id": "elec-lok-sabha-2026-demo",
    "nullifier_prefix": "0x8f4b...",
    "error_message": "Attempted reuse of spent nullifier"
  }
}
```
