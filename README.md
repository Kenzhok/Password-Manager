# Team15 Password Manager and Secure Vault with Cloud Backup

A security-focused web password manager built with Flask, SQLite 3, Argon2id, AES-256-GCM, TOTP 2FA with single-use recovery codes, and encrypted Nextcloud WebDAV cloud backups.

## Features

- **Zero-Plaintext-at-Rest Vault**: Each user gets a random 256-bit vault key wrapped with an Argon2id-derived KEK (`memory_cost=65536` KiB, `time_cost=3`, `parallelism=4`, separate 16-byte salts for auth and KEK).
- **AES-256-GCM Authenticated Encryption**: Every credential record (`{name, username, password}`) is encrypted with a fresh 96-bit random nonce on creation and every edit.
- **In-Memory Key Store**: Unwrapped vault keys live exclusively in a server-side Python dictionary keyed by `session_id` and are discarded on lock, inactivity timeout, or logout.
- **2FA & Recovery**: Mandatory TOTP enrollment with QR code, `last_used_step` replay protection, 5-attempt lockout for 5 minutes, and 10 single-use Argon2id-hashed recovery codes that force immediate 2FA re-setup.
- **Nextcloud WebDAV Encrypted Backups**: Versioned `.vault` bundles verified by SHA-256 and AES-256-GCM tags, stored in per-user random hex folders with strict filename validation.

## Setup

1. Create and activate a virtual environment:
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .\.venv\Scripts\Activate.ps1
   # Linux/macOS:
   source .venv/bin/activate
   ```
2. Install pinned dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Configure environment variables:
   ```bash
   cp .env.example .env
   ```
   Edit `.env` with your `SECRET_KEY` and Nextcloud WebDAV credentials.
4. Run the application:
   ```bash
   python run.py
   ```

## Running Tests

```bash
pytest -v
```
