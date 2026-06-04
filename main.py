"""
main.py — backend-owned TOTP MFA using ServiceNow users + custom MFA table

Endpoints:
  GET  /health                  — ping ServiceNow + check env config
  POST /auth/register           — create a new ServiceNow user
  POST /auth/login              — verify credentials and report MFA state
  POST /mfa/setup               — generate encrypted TOTP factor + QR
  POST /mfa/verify-setup        — verify first TOTP code and confirm setup
  POST /mfa/login               — credentials + TOTP -> app JWT
  GET  /mfa/status/{username}   — inspect MFA enrollment state
  POST /mfa/reset/{username}    — delete custom MFA factor for re-enrollment
  GET  /mfa/current-code/{username}  — disabled by design
"""
import os

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, EmailStr

import sn_client as sn
import totp_utils as totp

load_dotenv()

SN_INSTANCE = os.getenv("SN_INSTANCE", "").rstrip("/")
MFA_TABLE = os.getenv("MFA_TABLE", "u_fastapi_mfa_factor")
JWT_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "60"))

app = FastAPI(
    title="ServiceNow Backed MFA API",
    description=(
        "FastAPI backend-owned TOTP MFA for ServiceNow users.\n\n"
        "ServiceNow validates username/password and stores encrypted MFA factors "
        f"in `{MFA_TABLE}`. This API owns QR generation, TOTP verification, and app JWT issuance."
    ),
    version="2.0.0",
)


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
    password: str


class MFAVerifySetupRequest(BaseModel):
    username: str
    totp_code: str


class MFALoginRequest(BaseModel):
    username: str
    password: str
    totp_code: str


# ── helpers ───────────────────────────────────────────────────────────────────

def _bool(value) -> bool:
    return str(value).lower() == "true"


def _issuer() -> str:
    return SN_INSTANCE.replace("https://", "").replace("http://", "").split("/")[0] or "ServiceNow MFA"


def _safe_factor_status(factor: dict | None) -> dict:
    if not factor:
        return {
            "exists": False,
            "confirmed": False,
            "created_at": None,
            "confirmed_at": None,
            "last_verified_at": None,
            "reset_at": None,
            "factor_sys_id": None,
        }
    return {
        "exists": True,
        "confirmed": _bool(factor.get("u_confirmed", "false")),
        "created_at": factor.get("u_created_at"),
        "confirmed_at": factor.get("u_confirmed_at"),
        "last_verified_at": factor.get("u_last_verified_at"),
        "reset_at": factor.get("u_reset_at"),
        "factor_sys_id": factor.get("sys_id"),
    }


def _get_user_or_404(username: str) -> dict:
    user = sn.get_user_by_username(username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    return user


def _verify_credentials_or_401(username: str, password: str) -> None:
    if not sn.verify_user_credentials(username, password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials.",
        )


def _get_factor_or_404(user_sys_id: str) -> dict:
    factor = sn.get_mfa_factor(user_sys_id)
    if not factor:
        raise HTTPException(status_code=404, detail="No MFA factor found. Call POST /mfa/setup first.")
    return factor


def _decrypt_factor_secret(factor: dict) -> str:
    ciphertext = factor.get("u_secret_ciphertext", "")
    if not ciphertext:
        raise HTTPException(status_code=400, detail="MFA factor has no stored secret. Reset MFA and set it up again.")
    try:
        return totp.decrypt_secret(ciphertext)
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))


def _status_for_user(user: dict) -> dict:
    return _safe_factor_status(sn.get_mfa_factor(user["sys_id"]))


def _create_app_token(user: dict) -> str:
    payload = {
        "sub": user["sys_id"],
        "username": user.get("user_name"),
        "email": user.get("email"),
    }
    return totp.create_jwt(payload, os.getenv("JWT_SECRET", ""), JWT_EXPIRE_MINUTES)


# ── Health ────────────────────────────────────────────────────────────────────

@app.get("/health", tags=["System"])
def health_check():
    info = sn.get_instance_info()
    env = {
        "sn_instance_configured": bool(SN_INSTANCE),
        "mfa_table": MFA_TABLE,
        "mfa_secret_key_configured": bool(os.getenv("MFA_SECRET_KEY")),
        "jwt_secret_configured": bool(os.getenv("JWT_SECRET")),
        "jwt_expire_minutes": JWT_EXPIRE_MINUTES,
    }
    if info["status"] != "connected":
        raise HTTPException(status_code=503, detail={"servicenow": info, "env": env})
    return {
        "status": "ok",
        "servicenow": info,
        "env": env,
    }


# ── Registration ──────────────────────────────────────────────────────────────

@app.post("/auth/register", tags=["Authentication"], status_code=201)
def register_user(req: RegisterRequest):
    existing = sn.get_user_by_username(req.username)
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Username '{req.username}' already exists in ServiceNow.",
        )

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
        },
        "mfa": _safe_factor_status(None),
        "next_step": "Call POST /mfa/setup with username and password.",
    }


@app.post("/auth/login", tags=["Authentication"])
def login_step1(req: LoginRequest):
    user = _get_user_or_404(req.username)
    _verify_credentials_or_401(req.username, req.password)

    mfa = _status_for_user(user)
    return {
        "message": "Credentials valid.",
        "username": req.username,
        "mfa": mfa,
        "next_step": "Call POST /mfa/login with totp_code." if mfa["confirmed"] else "Call POST /mfa/setup to enroll MFA.",
    }


# ── MFA Setup ─────────────────────────────────────────────────────────────────

@app.post("/mfa/setup", tags=["MFA"])
def mfa_setup(req: MFASetupRequest):
    user = _get_user_or_404(req.username)
    _verify_credentials_or_401(req.username, req.password)

    existing_factor = sn.get_mfa_factor(user["sys_id"])
    if existing_factor and _bool(existing_factor.get("u_confirmed", "false")):
        raise HTTPException(
            status_code=409,
            detail="MFA is already confirmed for this user. Call POST /mfa/reset/{username} before re-enrolling.",
        )

    secret = totp.generate_secret()
    try:
        secret_ciphertext = totp.encrypt_secret(secret)
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))

    try:
        if existing_factor:
            factor = sn.replace_unconfirmed_mfa_factor(existing_factor["sys_id"], secret_ciphertext)
        else:
            factor = sn.create_mfa_factor(user["sys_id"], secret_ciphertext)
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=f"Failed to store MFA factor in ServiceNow: {e}")

    totp_uri = totp.build_totp_uri(secret, req.username, _issuer())
    qr_base64 = totp.generate_qr_base64(totp_uri)

    return {
        "message": "MFA setup created. Scan the QR code, then call POST /mfa/verify-setup.",
        "username": req.username,
        "mfa": _safe_factor_status(factor),
        "secret": secret,
        "totp_uri": totp_uri,
        "qr_code_base64": qr_base64,
        "qr_code_data_uri": f"data:image/png;base64,{qr_base64}",
        "next_step": "Enter the current authenticator code in POST /mfa/verify-setup.",
    }


@app.post("/mfa/verify-setup", tags=["MFA"])
def mfa_verify_setup(req: MFAVerifySetupRequest):
    user = _get_user_or_404(req.username)
    factor = _get_factor_or_404(user["sys_id"])

    if _bool(factor.get("u_confirmed", "false")):
        raise HTTPException(status_code=409, detail="MFA is already confirmed. Use POST /mfa/login.")

    secret = _decrypt_factor_secret(factor)
    if not totp.verify_totp_code(secret, req.totp_code):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid TOTP code. Check authenticator time sync and try again.",
        )

    try:
        confirmed_factor = sn.confirm_mfa_factor(factor["sys_id"])
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=f"Failed to confirm MFA factor in ServiceNow: {e}")

    return {
        "message": "MFA enrollment confirmed.",
        "username": req.username,
        "mfa": _safe_factor_status(confirmed_factor),
        "next_step": "Call POST /mfa/login with username, password, and totp_code.",
    }


@app.post("/mfa/login", tags=["MFA"])
def mfa_login(req: MFALoginRequest):
    user = _get_user_or_404(req.username)
    _verify_credentials_or_401(req.username, req.password)

    factor = _get_factor_or_404(user["sys_id"])
    if not _bool(factor.get("u_confirmed", "false")):
        raise HTTPException(status_code=400, detail="MFA setup is not confirmed. Call POST /mfa/verify-setup first.")

    secret = _decrypt_factor_secret(factor)
    if not totp.verify_totp_code(secret, req.totp_code):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid TOTP code.",
        )

    try:
        updated_factor = sn.mark_mfa_factor_verified(factor["sys_id"])
        token = _create_app_token(user)
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))

    return {
        "message": "Authentication successful.",
        "authenticated": True,
        "token_type": "bearer",
        "access_token": token,
        "expires_in_minutes": JWT_EXPIRE_MINUTES,
        "user": {
            "sys_id": user["sys_id"],
            "username": user.get("user_name"),
            "email": user.get("email"),
            "first_name": user.get("first_name"),
            "last_name": user.get("last_name"),
        },
        "mfa": _safe_factor_status(updated_factor),
    }


@app.get("/mfa/status/{username}", tags=["MFA"])
def mfa_status(username: str):
    user = _get_user_or_404(username)
    return {
        "username": username,
        "sys_id": user["sys_id"],
        "mfa": _status_for_user(user),
    }


@app.post("/mfa/reset/{username}", tags=["MFA"])
def mfa_reset(username: str):
    user = _get_user_or_404(username)
    factor = sn.get_mfa_factor(user["sys_id"])
    if not factor:
        return {
            "message": f"No MFA factor exists for user '{username}'.",
            "username": username,
            "mfa": _safe_factor_status(None),
        }

    try:
        sn.delete_mfa_factor(factor["sys_id"])
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=f"Failed to reset MFA factor in ServiceNow: {e}")

    return {
        "message": f"MFA reset for user '{username}'. The custom MFA factor was deleted.",
        "username": username,
        "mfa": _safe_factor_status(None),
        "next_step": "Call POST /mfa/setup to re-enroll.",
    }


@app.get("/mfa/current-code/{username}", tags=["Dev Only"])
def current_totp_code(username: str):
    _get_user_or_404(username)
    raise HTTPException(
        status_code=410,
        detail={
            "message": "Current TOTP codes are intentionally not exposed.",
            "next_step": "Use the authenticator app that scanned /mfa/setup's QR code.",
        },
    )
