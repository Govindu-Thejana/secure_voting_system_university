# SecureVote Security Analysis

This project is an educational university voting prototype. It is not claiming to be a perfect production election system. Its purpose is to demonstrate strong information-security thinking using the CIA triad.

---

## Threat model

The system focuses on reducing these risks:

- fake student registration
- double voting
- plaintext vote exposure
- database vote tampering
- CSRF attacks
- brute-force login attempts
- unauthorized admin access
- candidate manipulation after voting starts

---

## Confidentiality

### Implemented controls

1. **Client-side vote encryption**
   The selected candidate ID is encrypted in the browser using the election public key before it is sent to the server.

2. **Encrypted vote storage**
   The database stores only `encrypted_vote`, not the plaintext candidate selection.

3. **Password hashing**
   Voter and admin passwords are hashed using bcrypt.

4. **Private key encryption at rest**
   The election private key is stored encrypted using `ELECTION_PRIVATE_KEY_PASSWORD`.

5. **HTTP security headers**
   The app sets headers such as `X-Frame-Options`, `X-Content-Type-Options`, and a basic Content Security Policy.

### Limitation

The system is not true zero-knowledge. During tally, the server decrypts the encrypted votes. For a stronger real-world design, the private key should be split between multiple election officers using threshold cryptography or kept offline until tallying.

---

## Integrity

### Implemented controls

1. **Hash each encrypted vote**

```text
vote_hash = SHA256(encrypted_vote)
```

2. **Hash-chain every vote**

```text
chain_hash = SHA256(vote_hash : previous_chain_hash)
```

3. **Full chain verification**

The verifier now recalculates the vote hash from the encrypted vote and then recalculates the chain hash. This detects direct ciphertext modification and chain modification.

4. **Election-close anchor**

When the election is closed, the system stores the final chain head and total vote count. Tallying is blocked if those values change.

5. **Candidate freeze**

Candidate add/delete is blocked after the first vote is cast or after the election is closed.

6. **Admin audit log**

Sensitive admin actions such as closing, tallying, resetting, and candidate modification are stored in an audit log.

7. **CSRF protection**

Flask-WTF CSRF protection is enabled for state-changing forms.

---

## Availability

### Implemented controls

- Rate limiting on login, registration, registration OTP, admin login, and admin OTP.
- Election phases prevent invalid actions after closure.
- The demo is simple to run locally.

### Limitation

SQLite is acceptable for a classroom demo. For a real university election with many students, PostgreSQL or MySQL is more suitable.

---

## Student eligibility model

The system includes an `eligible_students` whitelist.

A student can register only when:

```text
student_index matches EG/2021/1234 style
email ends with @engug.ruh.ac.lk
student_index + email pair exists in eligible_students
OTP is verified
student has not registered before
```

This prevents open public self-registration and reduces fake-voter attacks.

---

## Remaining vulnerabilities and honest limitations

| Area | Remaining risk | Recommended production fix |
|---|---|---|
| Private key | Server can still decrypt during tally | Use offline trustee-controlled key or threshold cryptography |
| OTP delivery | Demo prints OTP in terminal | Send through university SMTP/email provider |
| JavaScript dependency | JSEncrypt is loaded from CDN | Self-host the file or add SRI |
| CSP | Allows inline scripts because current templates use inline JS | Move JS to separate files and use strict nonce-based CSP |
| Database | SQLite is not ideal for high concurrency | Use PostgreSQL |
| Coercion resistance | Voter cannot prove inclusion without receipt design | Add privacy-preserving receipt/ledger verification carefully |
| Admin power | One admin can reset election | Require two-admin approval or disable reset after voting starts |

---

## Best evaluation statement

> SecureVote demonstrates confidentiality using client-side encryption and bcrypt, integrity using vote hashing, hash chaining, close-time chain anchoring, CSRF protection, and audit logs, and availability using rate limiting and controlled election phases. It is a strong educational prototype, while real production use would still require trustee-controlled private keys, real email delivery, a production database, and stricter deployment hardening.
