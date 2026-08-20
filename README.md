# 🗳️ MatSetu

### Privacy-Preserving & Verifiable Remote Voting — SIH 2026 Prototype

> **MatSetu** is a research-oriented prototype exploring how eligible Indian voters could participate in elections remotely while preserving ballot secrecy, preventing double voting, and enabling independent verification of ballot inclusion.

**Tagline:** *Vote From Anywhere. Verify Everything.*

---

## 🚨 Problem

Eligible voters may be physically away from their registered constituency during an election because of education, employment, military deployment, temporary relocation, accessibility challenges, or overseas residence.

Remote voting introduces a difficult security challenge:

* How do we verify that a voter is eligible?
* How do we ensure that an eligible voter can vote only once?
* How do we keep the voter's identity separate from their vote?
* How do we protect ballots from unauthorized modification?
* How can voters verify that their ballot was recorded and included in the tally?
* How can election stakeholders maintain an auditable election record?

The core challenge is achieving these properties **without creating a direct link between a voter's identity and their vote choice.**

---

## 💡 Our Approach

MatSetu explores a combination of cryptography and permissioned distributed infrastructure:

```text
Election Authority Credential
            ↓
    Zero-Knowledge Proof
            ↓
 Election-Specific Nullifier
            ↓
      Encrypted Ballot
            ↓
   Permissioned Blockchain
            ↓
   Verifiable Ballot Receipt
            ↓
       Auditable Tally
```

### 🔐 1. Privacy-Preserving Eligibility

An authorized election authority is assumed to establish voter eligibility.

MatSetu uses cryptographic proofs to demonstrate eligibility to the voting layer while minimizing disclosure of the voter's underlying identity.

### 1️⃣ 2. One-Person-One-Vote

An election-specific cryptographic **nullifier** is used to prevent the same eligibility credential from being used to cast multiple ballots in the same election.

The system should be able to determine:

> **“This eligibility has already been used.”**

without exposing:

> **“This voter voted for Candidate X.”**

### 🔒 3. Encrypted Ballots

The selected vote is converted into a protected ballot before being submitted to the election ledger.

The voting record should not directly contain:

```text
Voter Identity → Candidate Choice
```

### ⛓️ 4. Permissioned Audit Ledger

Accepted encrypted ballots and relevant cryptographic metadata are recorded on a **permissioned blockchain using Hyperledger Fabric**.

The ledger provides a shared, tamper-evident audit trail for authorized election stakeholders.

> Blockchain is one layer of the security architecture; it does not by itself guarantee election security.

### 🧾 5. Voter-Verifiable Receipt

After casting a ballot, the voter receives a cryptographic receipt.

The receipt allows the voter to verify that their ballot was:

* accepted,
* recorded,
* and included in the election tally,

while keeping the candidate choice private.

---

## 🌍 NRI Use Case

A key use case for MatSetu is an eligible Indian overseas elector who is physically outside India while remaining registered with an Indian constituency.

For example:

```text
Registered Constituency → Bagalkote
Current Location       → Dubai

                    ↓

             MatSetu

                    ↓

        Vote for registered
        constituency remotely
```

The voter's physical location does **not** determine their electoral constituency.

The eligibility information is assumed to come from the appropriate election authority.

---

## 🏗️ System Architecture

```text
                    ┌─────────────────────┐
                    │   Election Authority │
                    │                     │
                    │ Electoral Eligibility│
                    └──────────┬──────────┘
                               │
                    Signed Eligibility
                         Credential
                               │
                               ▼
                    ┌─────────────────────┐
                    │    Voter Device     │
                    │                     │
                    │ Credential + ZKP     │
                    └──────────┬──────────┘
                               │
                        Anonymous Proof
                               │
                               ▼
                    ┌─────────────────────┐
                    │   MatSetu Backend   │
                    │                     │
                    │ Verify ZKP           │
                    │ Check Nullifier      │
                    └──────────┬──────────┘
                               │
                         Encrypted Ballot
                               │
                               ▼
                    ┌─────────────────────┐
                    │ Hyperledger Fabric  │
                    │                     │
                    │ Ballot              │
                    │ Nullifier            │
                    │ Proof Metadata       │
                    └──────────┬──────────┘
                               │
                         Verifiable Tally
                               │
                    ┌──────────┴──────────┐
                    ▼                     ▼
             Voter Verification      Public Audit
                  Portal                  Portal
```

---

## 🔄 Voting Flow

```text
1. Election authority establishes voter eligibility
2. Voter receives an election-specific credential
3. Voter generates a zero-knowledge proof
4. MatSetu verifies the proof
5. Election-specific nullifier is checked
6. Voter selects a candidate
7. Ballot is encrypted
8. Encrypted ballot is submitted to Hyperledger Fabric
9. Cryptographic receipt is generated
10. Voter verifies ballot inclusion
11. Election tally is generated and published
```

---

## 🛡️ Security Model

MatSetu is designed around separation of responsibilities:

| Layer                  | Primary Responsibility               |
| ---------------------- | ------------------------------------ |
| **Election Authority** | Electoral eligibility                |
| **ZKP Layer**          | Privacy-preserving eligibility proof |
| **Nullifier Layer**    | Double-vote prevention               |
| **Encryption Layer**   | Ballot confidentiality               |
| **Blockchain Layer**   | Shared audit trail                   |
| **Verification Layer** | Ballot inclusion verification        |
| **Tally Layer**        | Election result computation          |

The intended privacy property is:

```text
Election Authority
        ↓
Knows who is eligible

MatSetu
        ↓
Knows a valid eligible voter submitted a ballot

But the voting record should not reveal:

Voter Identity → Candidate Choice
```

---

## 🧪 Example Attack Scenarios

MatSetu should reject:

### Double voting

```text
Vote #1
   ↓
✅ Accepted

Vote #2
   ↓
❌ Nullifier already used
```

### Invalid eligibility proof

```text
Fake / invalid credential
        ↓
      ZKP
        ↓
❌ Verification failed
```

### Invalid receipt

```text
Modified receipt
      ↓
Verification
      ↓
❌ Invalid
```

### Unauthorized ballot submission

```text
Missing / invalid authorization
             ↓
         Transaction
             ↓
        ❌ Rejected
```

---

## 🛠️ Technology Stack

The technology stack may evolve during development.

### Current planned stack

* **Frontend:** React / Next.js
* **Backend:** Node.js or Python
* **Zero-Knowledge Proofs:** Circom + snarkJS
* **Blockchain:** Hyperledger Fabric
* **Smart Contracts:** Fabric Chaincode
* **Cryptography:** Established cryptographic libraries
* **Database:** To be determined based on prototype requirements
* **Containerization:** Docker

> Technologies listed here will be finalized as implementation progresses.

---

## 📂 Project Structure

```text
matsetu/
│
├── frontend/
│
├── backend/
│
├── zkp/
│
├── blockchain/
│   └── chaincode/
│
├── crypto/
│
├── verifier/
│
├── tests/
│
├── demo/
│
├── docs/
│   ├── architecture/
│   ├── security/
│   ├── research/
│   └── api/
│
├── .gitignore
├── README.md
└── LICENSE
```

---

## 🎯 Prototype Goals

The primary goal of the SIH 2026 prototype is to demonstrate one complete remote-voting flow:

```text
Eligible
   ↓
Prove Eligibility
   ↓
Vote Once
   ↓
Encrypt Ballot
   ↓
Record Ballot
   ↓
Verify Inclusion
```

### Core demonstrations

* ✅ Privacy-preserving eligibility verification
* ✅ Election-specific double-vote prevention
* ✅ Encrypted ballot submission
* ✅ Permissioned blockchain recording
* ✅ Cryptographic voter receipt
* ✅ Ballot inclusion verification
* ✅ Basic verifiable tally

---

## ⚠️ Prototype Limitations

MatSetu is an **academic/hackathon prototype**, not a production election system.

The current prototype does **not** claim to provide:

* Real ECI integration
* Real Aadhaar/UIDAI integration
* Real passport verification
* Production electoral-roll synchronization
* Production-scale election infrastructure
* Complete remote coercion resistance
* Complete protection against compromised voter devices
* Final real-world election key-management architecture

### Identity Integration

The prototype will use **mock election-authority-issued credentials** rather than real citizen identity data.

Real deployment would require appropriate legal, electoral, cybersecurity, privacy, accessibility, governance, and operational evaluation.

---

## 🔐 Security Principles

MatSetu follows these principles:

1. **Never store unnecessary voter identity information in the voting layer.**
2. **Never directly associate voter identity with candidate choice.**
3. **Use established cryptographic primitives instead of inventing new algorithms.**
4. **Use election-specific nullifiers to prevent duplicate voting.**
5. **Treat blockchain as an audit mechanism, not as the entire security model.**
6. **Keep cryptographic keys and credentials out of source control.**
7. **Use synthetic/mock voter data throughout the prototype.**

---

## 📊 Threat Model

| Threat                      | Intended Defense                              |
| --------------------------- | --------------------------------------------- |
| Fake voter                  | Eligibility credential + ZKP                  |
| Double voting               | Election-specific nullifier                   |
| Ballot modification         | Encryption + integrity protection             |
| Unauthorized transaction    | Authentication + authorization                |
| Ledger alteration           | Permissioned blockchain consensus             |
| Receipt forgery             | Cryptographic verification                    |
| Identity-ballot correlation | Architectural separation                      |
| Compromised voter device    | Identified limitation / future work           |
| Remote coercion             | Identified research challenge                 |
| Key compromise              | Future threshold/distributed key architecture |

---

## 🚀 Future Scope

Future versions could explore:

* Threshold cryptography
* Verifiable cryptographic tallying
* Cast-as-intended verification
* Stronger remote-coercion resistance
* Credential revocation/status mechanisms
* Election-wide remote + physical voting synchronization
* Hardware-backed device security
* Large-scale performance testing
* Integration with authorized electoral infrastructure
* Accessibility improvements and multilingual support

---

## 👥 Team

**Project:** MatSetu
**Event:** Smart India Hackathon 2026

| Member     | Responsibility                        |
| ---------- | ------------------------------------- |
| **[Name]** | System Architecture & Integration     |
| **[Name]** | ZKP & Cryptography                    |
| **[Name]** | Hyperledger Fabric & Chaincode        |
| **[Name]** | Frontend                              |
| **[Name]** | Backend & API                         |
| **[Name]** | Verification, Testing & Documentation |

---

## 📌 Development Status

```text
🚧 Under Development

Stage:
SIH 2026 Prototype

Current Focus:
Architecture → ZKP → Blockchain → Integration → Security Testing
```

---

## 📜 Disclaimer

> **MatSetu is an academic and hackathon prototype exploring technical approaches to privacy-preserving remote voting. It is not an official Election Commission of India system and does not represent a production-ready election platform.**

---

## ⭐ Vision

> **Build a bridge between the eligible voter and their constituency — without building a bridge between the voter's identity and their vote.**

### MatSetu

**Vote From Anywhere. Verify Everything.**
