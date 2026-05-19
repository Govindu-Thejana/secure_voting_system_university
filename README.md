# SecureVote — CIA-Focused University Voting Prototype

SecureVote is a Flask-based secure voting demo for university students. It is designed for an Information Security evaluation and demonstrates practical use of the **CIA triad**: Confidentiality, Integrity, and Availability.

This version is improved for a university election scenario where students have an index such as:

```text
EG/2021/1234
```
thejana_bpgl_e23@engug.ruh.ac.lk
f314c151a15069c6df20383238ce5ecdb62c2f4072e780270dedd90744a42963
and an official Engineering university email such as:

```text
abcde23@engug.ruh.ac.lk
```

---

## What was fixed/improved

### 1. Student eligibility verification

Public registration is no longer fully open. A voter can register only if:

- the student index matches the format `EG/2021/1234`
- the email belongs to `@engug.ruh.ac.lk`
- the exact student index and email pair exists in the eligible-student whitelist
- the student verifies a 6-digit OTP
- the student has not already registered

Demo eligible student:

```text
Student Index: EG/2021/1234
Email: abcde23@engug.ruh.ac.lk
```

Additional seeded demo students:

```text
EG/2021/1001  kasun21@engug.ruh.ac.lk
EG/2021/1002  nimesha21@engug.ruh.ac.lk
EG/2021/1003  thejan21@engug.ruh.ac.lk
EG/2021/1004  dilini21@engug.ruh.ac.lk
EG/2021/1005  sajith21@engug.ruh.ac.lk
EG/2021/1006  pavithra21@engug.ruh.ac.lk
EG/2021/1007  ramesh21@engug.ruh.ac.lk
EG/2021/1008  ishara21@engug.ruh.ac.lk
EG/2021/1009  tharushi21@engug.ruh.ac.lk
EG/2021/1010  minura21@engug.ruh.ac.lk
```

During demo, the OTP is printed in the Flask terminal. In production, this should be sent through university SMTP/email.

### 2. Better vote integrity

The hash-chain verification now checks both:

```text
stored vote_hash == SHA256(encrypted_vote)
stored chain_hash == SHA256(vote_hash : previous_chain_hash)
```

This fixes the previous weakness where someone could modify `encrypted_vote` while keeping the old hash values.

### 3. Election-close chain anchoring

When the admin closes the election, the system stores:

- final chain head
- total vote count at close
- close timestamp

During tally, the app verifies that the vote count and chain head are still the same. This makes post-close tampering easier to detect.

### 4. Admin OTP improved

Admin OTP now uses cryptographically secure random generation through `secrets`, has expiry, has limited attempts, and is rate-limited.

### 5. Candidate freeze

Candidates can no longer be added or deleted after the first vote is cast or after the election is closed. This prevents unfair changes during the election.

### 6. Safer defaults

- Flask debug mode is disabled by default.
- No hard-coded admin password is used.
- A temporary secret key is generated if `SECRET_KEY` is missing.
- Security headers are added.
- Private key is encrypted at rest using `ELECTION_PRIVATE_KEY_PASSWORD`.
- Admin actions are audit logged.

---

## Setup

### 1. Create virtual environment

```bash
python -m venv venv
```

Windows:

```bash
venv\Scripts\activate
```

Linux/macOS:

```bash
source venv/bin/activate
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Set demo environment variables

Windows PowerShell:

```powershell
$env:SECRET_KEY="change-this-long-random-secret"
$env:ELECTION_PRIVATE_KEY_PASSWORD="change-this-election-key-password"
$env:SECUREVOTE_ADMIN_PASSWORD="AdminPass123!"
$env:SECUREVOTE_ADMIN_EMAIL="admin@engug.ruh.ac.lk"
$env:ELIGIBLE_STUDENTS_DATABASE_URL="sqlite:///eligible_students.db"
```

Linux/macOS:

```bash
export SECRET_KEY="change-this-long-random-secret"
export ELECTION_PRIVATE_KEY_PASSWORD="change-this-election-key-password"
export SECUREVOTE_ADMIN_PASSWORD="AdminPass123!"
export SECUREVOTE_ADMIN_EMAIL="admin@engug.ruh.ac.lk"
```

### 4. Initialize admin

```bash
python seed_admin.py
```

### 5. Run the app

```bash
python run.py
```

Open:

```text
http://127.0.0.1:5000
```

---

## Demo workflow

### Student registration

1. Open `/auth/register`.
2. Use:

```text
Student Index: EG/2021/1234
Email: abcde23@engug.ruh.ac.lk
Username: student1
Password: Student123!
```

You can also use any of the other seeded eligible students listed above with a unique username.

3. Check the Flask terminal for the OTP.
4. Enter the OTP to complete registration.
5. Log in as the student and cast a vote.

### Admin workflow

1. Open `/auth/admin_login`.
2. Use:

```text
Username: admin
Password: AdminPass123!
```

3. Check the Flask terminal for the admin OTP.
4. Log into the dashboard.
5. Close election.
6. Run final tally.
7. Show the final chain head and tally results.

---

## How this demonstrates CIA

### Confidentiality

- Voter password is stored using bcrypt.
- The selected candidate ID is encrypted in the browser using the election public key before submission.
- The database stores encrypted votes, not plaintext candidate choices.
- The election private key is encrypted at rest.

Important limitation: this is still a server-tallied prototype. The server can decrypt votes during tally. For a real national-level election, the private key should be split among multiple election trustees or kept offline.

### Integrity

- Every encrypted vote is hashed.
- Every vote hash is chained to the previous vote hash.
- The chain is verified before close and tally.
- The final chain head is anchored when the election closes.
- Candidate changes are blocked after voting starts.
- Admin actions are audit logged.
- CSRF protection is enabled for forms.

### Availability

- Login, registration, and OTP routes are rate-limited.
- Election phases prevent voting after close.
- The app has a simple local demo setup.

Production limitation: SQLite is acceptable for a demo but not ideal for high-concurrency real elections. Use PostgreSQL for a stronger deployment.

---

## Resetting the demo

From the admin dashboard, type:

```text
RESET
```

Then click reset. This clears votes, unlocks voters, and generates a new encrypted election keypair.

If you changed the database schema or want a completely fresh demo, delete:

```text
instance/votes.db
```

Then run:

```bash
python seed_admin.py
python run.py
```
