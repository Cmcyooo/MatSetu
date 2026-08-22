# ChainVote — Authentication Model & Credential Security Spec (Phase 2)

**Version:** 0.2.0-prototype  
**Status:** IMPLEMENTED & VERIFIED (Phase 2)  
**Scope:** Password Hashing, Multi-Factor Authentication, Session Management, Brute-Force Controls

---

## 1. Password Hashing Specification

ChainVote implements modern, memory-hard password hashing using the **Argon2id** algorithm, compliant with OWASP and RFC 9106 standards.

### 1.1 Cryptographic Parameters

| Parameter | Configuration Value | Rationale |
| :--- | :--- | :--- |
| **Algorithm Variant** | `Argon2id` (v=19) | Hybrid mode resistant to both side-channel and GPU/ASIC attacks |
| **Memory Cost ($m$)** | $65,536\text{ KiB}$ ($64\text{ MB}$) | Enforces high RAM consumption to thwart parallelized hardware cracking |
| **Time Cost ($t$)** | $3\text{ iterations}$ | Balances authentication latency (~50-100ms) with brute-force defense |
| **Parallelism ($p$)** | $4\text{ threads}$ | Utilizes modern multi-core server processors |
| **Salt Length** | $16\text{ bytes}$ ($128\text{ bits}$) | Cryptographically random CSPRNG salt generated per password |
| **Hash Length** | $32\text{ bytes}$ ($256\text{ bits}$) | Output digest size |

### 1.2 Password Complexity Policy
All passwords submitted during mock voter registration must satisfy:
- Minimum length: 8 characters (maximum 128 characters)
- At least 1 uppercase letter (`[A-Z]`)
- At least 1 lowercase letter (`[a-z]`)
- At least 1 numerical digit (`[0-9]`)
- At least 1 special character (`[!@#$%^&*(),.?":{}|<>]`)

---

## 2. Multi-Factor Authentication (MFA / TOTP)

ChainVote provides a standards-compliant Time-based One-Time Password (TOTP) subsystem conforming to RFC 6238.

```
                    MFA ENROLLMENT & VERIFICATION FLOW
                    
    Voter Client                        Identity Service
         |                                     |
         |  POST /auth/mfa/setup (Bearer Token)|
         |------------------------------------>|
         |                                     |  1. Generate 32-char Base32 secret
         |  {secret, provisioning_uri}         |  2. Store unverified in voter record
         |<------------------------------------|
         |                                     |
         |  POST /auth/mfa/verify-setup        |
         |  {totp_code: "123456"}              |
         |------------------------------------>|
         |                                     |  1. Verify code within +/-30s window
         |  {mfa_enabled: true}                |  2. Set voter.mfa_enabled = True
         |<------------------------------------|
```

### 2.1 MFA Login Challenge Flow

When an MFA-enrolled voter submits valid primary credentials:
1. The service does **not** issue a full session token immediately.
2. The service issues an HMAC-SHA256 signed, short-lived **MFA Challenge Token** (valid for 300 seconds) and returns status `"MFA_REQUIRED"`.
3. The voter client presents the challenge token along with a 6-digit TOTP code to `/auth/mfa/verify-login`.
4. Upon successful validation, the final Bearer session token is created and returned.

---

## 3. Session Management & Token Security

### 3.1 Token Generation & Hashing
- **Bearer Token Format:** 256-bit entropy generated using cryptographically secure pseudorandom numbers (`secrets.token_urlsafe(32)`).
- **At-Rest Protection:** The plaintext bearer token is transmitted to the client strictly once. The database stores only `SHA-256(session_token)`.
- **Compromise Resilience:** In the event of a read-only database leak, an adversary cannot reconstruct valid bearer tokens from the database hashes.

### 3.2 Session Lifecycle & Invalidation
- **Session Lifetime:** Configured to 3600 seconds (1 hour) with sliding activity tracking.
- **Revocation:** Explicit logout endpoint (`POST /auth/logout`) marks the session `is_revoked = True` in the database immediately, invalidating subsequent requests.

---

## 4. Brute-Force & Rate Limiting Controls

### 4.1 Account Lockout
- **Lockout Threshold:** 5 consecutive failed login attempts on a voter identifier.
- **Lockout Duration:** 300 seconds (5 minutes).
- **Response:** HTTP 423 Locked with `Retry-After: 300` header and security audit log entry.
- **Lockout Counter Reset:** Successfully completing authentication immediately resets the failed attempts counter to 0.

### 4.2 Timing Attack Neutralization
To prevent username enumeration via timing side-channels:
- When a non-existent voter identifier is queried, the service executes a constant-time dummy Argon2id verification with identical computational parameters before returning 401 Unauthorized.

### 4.3 IP-Based Sliding Window Rate Limiting
- Configured default threshold: 30 requests per 60-second sliding window per client IP/path.
- Exceeding the threshold triggers HTTP 429 Too Many Requests.
