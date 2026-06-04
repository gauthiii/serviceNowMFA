"""
main.py  —  ServiceNow Native TOTP MFA  —  FastAPI local test server

Endpoints:
  GET  /health                  —  ping ServiceNow + confirm admin creds work
  POST /auth/register           —  create a new user in ServiceNow
  POST /auth/login              —  verify username + password (step 1 of MFA login)
  POST /mfa/setup               —  generate TOTP secret, write to SN, return QR code
  POST /mfa/verify-setup        —  confirm setup by validating first TOTP code
  POST /mfa/login               —  full MFA login: credentials + TOTP code
  GET  /mfa/status/{username}   —  check MFA enrollment state for a user
  POST /mfa/reset/{username}    —  admin: clear TOTP factor (force re-enroll)
  GET  /mfa/current-code/{username}  —  DEV ONLY: get current valid TOTP code
"""

from fastapi import FastAPI, HTTPException, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, EmailStr
from typing import Optional
import os
from dotenv import load_dotenv

import sn_client as sn
import totp_utils as totp

load_dotenv()

app = FastAPI(
    title="ServiceNow Native TOTP MFA API",
    description=(
        "Local FastAPI test harness for ServiceNow's native TOTP MFA lifecycle.\n\n"
        "Flow: register → login (step 1) → mfa/setup → mfa/verify-setup → mfa/login\n\n"
        "All TOTP operations use the same RFC 6238 secret stored in ServiceNow's "
        "sys_totp_factor table — identical to what ServiceNow validates on browser login."
    ),
    version="1.0.0",
)

SN_INSTANCE = os.getenv("SN_INSTANCE", "").rstrip("/")


# ── Pydantic models ───────────────────────────────────────────────────────────

class RegisterRequest(BaseModel):
    username: str
    email: EmailStr
    first_name: str
    last_name: str
    password: str


class LoginRequest(BaseModel):
    username: str
    password: str


class MFASetupRequest(BaseModel):
    username: str


class MFAVerifySetupRequest(BaseModel):
    username: str
    totp_code: str


class MFALoginRequest(BaseModel):
    username: str
    password: str
    totp_code: str


# ── Health ────────────────────────────────────────────────────────────────────

@app.get("/health", tags=["System"])
def health_check():
    """
    Ping ServiceNow and confirm admin credentials are valid.
    Run this first to confirm your .env is correct.
    """
    info = sn.get_instance_info()
    if info["status"] != "connected":
        raise HTTPException(status_code=503, detail=info)
    return {
        "status": "ok",
        "servicenow_instance": SN_INSTANCE,
        "admin_user": os.getenv("SN_ADMIN_USER"),
        "message": "Admin credentials valid. ServiceNow reachable.",
    }


# ── Registration ──────────────────────────────────────────────────────────────

@app.post("/auth/register", tags=["Authentication"], status_code=201)
def register_user(req: RegisterRequest):
    """
    Create a new user in ServiceNow's sys_user table.
    MFA is disabled at this point — user must call /mfa/setup after registering.

    Steps internally:
    1. Check if username already exists
    2. Check if email already exists
    3. Create the user record (enable_multifactor_authn = false)
    """
    # Check username collision
    existing = sn.get_user_by_username(req.username)
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Username '{req.username}' already exists in ServiceNow.",
        )

    # Check email collision
    existing_email = sn.get_user_by_email(req.email)
    if existing_email:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Email '{req.email}' is already registered.",
        )

    try:
        user = sn.create_user(
            username=req.username,
            email=req.email,
            first_name=req.first_name,
            last_name=req.last_name,
            password=req.password,
        )
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))

    return {
        "message": "User created successfully in ServiceNow.",
        "user": {
            "sys_id": user["sys_id"],
            "username": user.get("user_name"),
            "email": user.get("email"),
            "mfa_enabled": False,
        },
        "next_step": "Call POST /mfa/setup with this username to generate TOTP QR code.",
    }


# ── Login (step 1 — credentials only, no MFA yet) ────────────────────────────

@app.post("/auth/login", tags=["Authentication"])
def login_step1(req: LoginRequest):
    """
    Step 1 of MFA login — verify username and password only.
    Does NOT complete authentication if MFA is enabled.
    Returns MFA status so the client knows whether to prompt for TOTP code.

    Use /mfa/login for the full combined credentials + TOTP flow.
    """
    user = sn.get_user_by_username(req.username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    # Verify credentials by calling SN with the user's own creds
    valid = sn.verify_user_credentials(req.username, req.password)
    if not valid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials.",
        )

    mfa_enabled = str(user.get("enable_multifactor_authn", "false")).lower() == "true"

    # Check if TOTP factor is set up and confirmed
    totp_factor = sn.get_totp_factor(user["sys_id"])
    totp_confirmed = False
    if totp_factor:
        totp_confirmed = str(totp_factor.get("confirmed", "false")).lower() == "true"

    return {
        "message": "Credentials valid.",
        "username": req.username,
        "mfa_enabled": mfa_enabled,
        "totp_enrolled": totp_confirmed,
        "next_step": (
            "Call POST /mfa/login with credentials + totp_code to complete authentication."
            if mfa_enabled and totp_confirmed
            else "MFA not set up. Call POST /mfa/setup to enroll TOTP."
            if not totp_confirmed
            else "Credentials accepted. No MFA configured."
        ),
    }


# ── MFA Setup ─────────────────────────────────────────────────────────────────

@app.post("/mfa/setup", tags=["MFA"])
def mfa_setup(req: MFASetupRequest):
    """
    Generate a TOTP secret for the user, write it to ServiceNow's
    sys_totp_factor table, enable MFA on the user record, and return
    a base64-encoded QR code PNG for the user to scan with their authenticator app.

    Steps internally:
    1. Look up user in ServiceNow
    2. Clear any existing unconfirmed TOTP factor
    3. Generate a new base32 secret
    4. Write secret to sys_totp_factor (confirmed=false)
    5. Enable MFA on the user (enable_multifactor_authn=true)
    6. Build otpauth:// URI
    7. Generate QR code as base64 PNG
    8. Return secret + QR code to client

    After this, user scans the QR code and calls /mfa/verify-setup with the 6-digit code.
    """
    user = sn.get_user_by_username(req.username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    user_sys_id = user["sys_id"]

    # Clear any existing unconfirmed TOTP factor (allow re-setup)
    existing_factor = sn.get_totp_factor(user_sys_id)
    if existing_factor:
        confirmed = str(existing_factor.get("confirmed", "false")).lower() == "true"
        if confirmed:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"User '{req.username}' already has a confirmed TOTP factor. "
                    "Call POST /mfa/reset/{username} first to re-enroll."
                ),
            )
        # Delete unconfirmed factor so we can create a fresh one
        sn.delete_totp_factor(existing_factor["sys_id"])

    # Generate new TOTP secret
    secret = totp.generate_secret()

    # Write to ServiceNow sys_totp_factor
    try:
        factor_record = sn.create_totp_factor(user_sys_id, secret)
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=f"Failed to write TOTP factor to ServiceNow: {e}")

    # Enable MFA on the user record
    try:
        sn.enable_mfa_on_user(user_sys_id)
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=f"Failed to enable MFA on user: {e}")

    # Build QR code
    totp_uri = totp.build_totp_uri(secret, req.username, SN_INSTANCE)
    qr_base64 = totp.generate_qr_base64(totp_uri)

    return {
        "message": "TOTP factor created in ServiceNow. Scan the QR code with your authenticator app.",
        "username": req.username,
        "totp_factor_sys_id": factor_record["sys_id"],
        "secret": secret,
        "totp_uri": totp_uri,
        "qr_code_base64": qr_base64,
        "qr_code_data_uri": f"data:image/png;base64,{qr_base64}",
        "next_step": "Scan QR code in Google/MS Authenticator, then call POST /mfa/verify-setup with the 6-digit code.",
        "instructions": {
            "google_authenticator": "Open app > tap + > Scan QR code",
            "ms_authenticator": "Open app > + > Work or School account > Scan QR code",
            "authy": "Open app > + > Scan QR code",
        },
    }


# ── MFA Verify Setup ──────────────────────────────────────────────────────────

@app.post("/mfa/verify-setup", tags=["MFA"])
def mfa_verify_setup(req: MFAVerifySetupRequest):
    """
    Confirm TOTP enrollment by verifying the first 6-digit code from the authenticator app.
    On success, marks confirmed=true in ServiceNow's sys_totp_factor table.
    This mirrors exactly what ServiceNow does when a user completes the browser enrollment flow.

    Steps:
    1. Look up user
    2. Get TOTP factor record (must exist and be unconfirmed)
    3. Validate the code against the stored secret
    4. On success: mark confirmed=true in ServiceNow
    """
    user = sn.get_user_by_username(req.username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    factor = sn.get_totp_factor(user["sys_id"])
    if not factor:
        raise HTTPException(
            status_code=404,
            detail="No TOTP factor found. Call POST /mfa/setup first.",
        )

    already_confirmed = str(factor.get("confirmed", "false")).lower() == "true"
    if already_confirmed:
        raise HTTPException(
            status_code=409,
            detail="TOTP factor is already confirmed. Use /mfa/login to authenticate.",
        )

    secret = factor.get("secret", "")
    if not secret:
        raise HTTPException(status_code=500, detail="TOTP secret is empty in ServiceNow — re-run /mfa/setup.")

    # Verify the code
    code_valid = totp.verify_totp_code(secret, req.totp_code)
    if not code_valid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid TOTP code. Check your authenticator app time sync and try again.",
        )

    # Mark confirmed in ServiceNow
    try:
        sn.confirm_totp_factor(factor["sys_id"])
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=f"Failed to confirm TOTP factor in ServiceNow: {e}")

    return {
        "message": "TOTP enrollment confirmed successfully.",
        "username": req.username,
        "mfa_status": "enrolled_and_confirmed",
        "next_step": "MFA is now fully active. Use POST /mfa/login for all future logins.",
    }


# ── MFA Login (full: credentials + TOTP) ─────────────────────────────────────

@app.post("/mfa/login", tags=["MFA"])
def mfa_login(req: MFALoginRequest):
    """
    Full MFA-gated login: validates username + password AND the TOTP code.
    Both must succeed for authentication to be granted.

    This is the endpoint your app calls on every login after MFA is enrolled.

    Steps:
    1. Look up user in ServiceNow
    2. Verify password (credentials check against SN)
    3. Verify MFA is enabled and TOTP factor is confirmed
    4. Validate the 6-digit TOTP code against the stored secret
    5. Return authenticated session info
    """
    user = sn.get_user_by_username(req.username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    # Step 2: verify password
    valid = sn.verify_user_credentials(req.username, req.password)
    if not valid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials.",
        )

    # Step 3: check MFA state
    mfa_enabled = str(user.get("enable_multifactor_authn", "false")).lower() == "true"
    if not mfa_enabled:
        raise HTTPException(
            status_code=400,
            detail="MFA is not enabled for this user. Call /mfa/setup first.",
        )

    factor = sn.get_totp_factor(user["sys_id"])
    if not factor:
        raise HTTPException(
            status_code=400,
            detail="No TOTP factor found. Call /mfa/setup to enroll.",
        )

    confirmed = str(factor.get("confirmed", "false")).lower() == "true"
    if not confirmed:
        raise HTTPException(
            status_code=400,
            detail="TOTP factor not yet confirmed. Complete /mfa/verify-setup first.",
        )

    # Step 4: validate TOTP code
    secret = factor.get("secret", "")
    code_valid = totp.verify_totp_code(secret, req.totp_code)
    if not code_valid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid TOTP code. Codes are valid for 30 seconds — check your authenticator app.",
        )

    return {
        "message": "Authentication successful.",
        "authenticated": True,
        "user": {
            "sys_id": user["sys_id"],
            "username": user.get("user_name"),
            "email": user.get("email"),
            "first_name": user.get("first_name"),
            "last_name": user.get("last_name"),
        },
        "mfa": {
            "method": "TOTP",
            "provider": "ServiceNow Native",
            "factor_confirmed": True,
        },
        "note": "In production: issue a JWT or session token here.",
    }


# ── MFA Status ────────────────────────────────────────────────────────────────

@app.get("/mfa/status/{username}", tags=["MFA"])
def mfa_status(username: str):
    """
    Check the MFA enrollment state for a user.
    Returns: mfa_enabled, totp_factor_exists, totp_confirmed.
    """
    user = sn.get_user_by_username(username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    factor = sn.get_totp_factor(user["sys_id"])
    mfa_enabled = str(user.get("enable_multifactor_authn", "false")).lower() == "true"

    return {
        "username": username,
        "sys_id": user["sys_id"],
        "mfa_enabled_on_user": mfa_enabled,
        "totp_factor_exists": factor is not None,
        "totp_confirmed": (
            str(factor.get("confirmed", "false")).lower() == "true"
            if factor else False
        ),
        "totp_factor_sys_id": factor["sys_id"] if factor else None,
    }


# ── MFA Reset (admin) ─────────────────────────────────────────────────────────

@app.post("/mfa/reset/{username}", tags=["MFA"])
def mfa_reset(username: str):
    """
    Admin endpoint: clears TOTP factor for a user and disables MFA.
    Use when a user loses their device or needs to re-enroll.
    After this, call /mfa/setup to re-enroll.
    """
    user = sn.get_user_by_username(username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    factor = sn.get_totp_factor(user["sys_id"])
    if factor:
        sn.delete_totp_factor(factor["sys_id"])

    sn.disable_mfa_on_user(user["sys_id"])

    return {
        "message": f"MFA reset for user '{username}'. TOTP factor deleted, MFA disabled.",
        "next_step": "Call POST /mfa/setup to re-enroll.",
    }


# ── Dev helper: current TOTP code ─────────────────────────────────────────────

@app.get("/mfa/current-code/{username}", tags=["Dev Only"])
def current_totp_code(username: str):
    """
    DEV / TESTING ONLY — returns the current valid TOTP code for a user.
    This reads the secret from ServiceNow and computes the current 30s window code.
    NEVER expose this in production.
    """
    user = sn.get_user_by_username(username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    factor = sn.get_totp_factor(user["sys_id"])
    if not factor:
        raise HTTPException(status_code=404, detail="No TOTP factor found.")

    secret = factor.get("secret", "")
    if not secret:
        raise HTTPException(status_code=500, detail="Secret is empty.")

    current_code = totp.get_current_code(secret)
    return {
        "warning": "DEV ONLY — never expose this endpoint in production.",
        "username": username,
        "current_totp_code": current_code,
        "valid_for_seconds": "~30 (RFC 6238 30-second window)",
    }
