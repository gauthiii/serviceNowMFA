# ServiceNow Backed MFA API

FastAPI backend-owned TOTP MFA for ServiceNow users. ServiceNow remains the user/password source, while this API owns MFA QR generation, TOTP verification, encrypted factor storage, and JWT issuance for a future React app.

## ServiceNow Setup

Create a custom table named `u_fastapi_mfa_factor` with web-service access enabled. Give the integration/admin user ACL access to create, read, update, and delete records.

Required fields:

- `u_user`: Reference to `sys_user`, required, unique per user
- `u_secret_ciphertext`: String, length 512+, required
- `u_confirmed`: True/False, default `false`
- `u_created_at`: Date/Time
- `u_confirmed_at`: Date/Time
- `u_last_verified_at`: Date/Time
- `u_reset_at`: Date/Time

The raw TOTP secret is never stored in ServiceNow. The backend encrypts it with `MFA_SECRET_KEY` and stores only `u_secret_ciphertext`.

## Local Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Create `.env`:

```bash
SN_INSTANCE=https://dev12345.service-now.com
SN_ADMIN_USER=admin
SN_ADMIN_PASS=yourAdminPassword
MFA_TABLE=u_fastapi_mfa_factor
MFA_SECRET_KEY=<fernet-key>
JWT_SECRET=<long-random-string>
JWT_EXPIRE_MINUTES=60
```

Generate `MFA_SECRET_KEY`:

```bash
python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Run the API:

```bash
uvicorn main:app --reload --port 8000
```

Open FastAPI docs:

```text
http://127.0.0.1:8000/docs
```

## FastAPI Docs Test Flow

1. `GET /health`
   Confirms ServiceNow connectivity and required env config.

2. `POST /auth/register`
   Creates a ServiceNow user.

3. `POST /auth/login`
   Validates username/password and tells you whether MFA setup or TOTP login is next.

4. `POST /mfa/setup`
   Requires `username` and `password`. Returns `secret`, `totp_uri`, and `qr_code_data_uri`.

5. Scan the QR code or manually enter the `secret` into Google Authenticator, Microsoft Authenticator, Authy, etc.

6. `POST /mfa/verify-setup`
   Submit `username` and current `totp_code`. This marks the ServiceNow custom factor confirmed.

7. `POST /mfa/login`
   Submit `username`, `password`, and current `totp_code`. Returns `authenticated: true` and a bearer JWT.

8. `GET /mfa/status/{username}`
   Confirms the factor exists and is confirmed. It never returns the encrypted or raw secret.

9. `POST /mfa/reset/{username}`
   Deletes the custom MFA factor so the user can re-enroll.

## Notes

- `/mfa/current-code/{username}` returns `410 Gone` by design.
- The JWT is for your app/React frontend. It is not a ServiceNow session token.
- Keep `MFA_SECRET_KEY` stable. Changing it makes existing encrypted MFA secrets unreadable.
