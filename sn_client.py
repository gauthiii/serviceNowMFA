"""
sn_client.py — thin wrapper around ServiceNow Table API
"""
import os
from datetime import datetime, timezone

import requests
from dotenv import load_dotenv
from requests.auth import HTTPBasicAuth

load_dotenv()

SN_INSTANCE = os.getenv("SN_INSTANCE", "").rstrip("/")
SN_ADMIN_USER = os.getenv("SN_ADMIN_USER", "")
SN_ADMIN_PASS = os.getenv("SN_ADMIN_PASS", "")
MFA_TABLE = os.getenv("MFA_TABLE", "u_fastapi_mfa_factor")


def _auth():
    return HTTPBasicAuth(SN_ADMIN_USER, SN_ADMIN_PASS)


def _headers():
    return {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _raise(resp):
    if not resp.ok:
        try:
            detail = resp.json()
        except Exception:
            detail = resp.text
        raise RuntimeError(f"SN API {resp.status_code}: {detail}")
    if resp.status_code == 204:
        return {}
    return resp.json()


def _query_first(resp) -> dict | None:
    """
    For query lookups where "no match" is a valid, non-fatal outcome.
    """
    if resp.status_code == 404:
        return None
    result = _raise(resp).get("result", [])
    return result[0] if result else None


# ── sys_user helpers ──────────────────────────────────────────────────────────

def get_user_by_username(username: str) -> dict | None:
    url = f"{SN_INSTANCE}/api/now/v1/table/sys_user"
    params = {
        "sysparm_query": f"user_name={username}",
        "sysparm_fields": "sys_id,user_name,email,first_name,last_name,active",
        "sysparm_limit": 1,
    }
    return _query_first(requests.get(url, params=params, headers=_headers(), auth=_auth()))


def get_user_by_email(email: str) -> dict | None:
    url = f"{SN_INSTANCE}/api/now/v1/table/sys_user"
    params = {
        "sysparm_query": f"email={email}",
        "sysparm_fields": "sys_id,user_name,email,first_name,last_name,active",
        "sysparm_limit": 1,
    }
    return _query_first(requests.get(url, params=params, headers=_headers(), auth=_auth()))


def create_user(username: str, email: str, first_name: str, last_name: str, password: str) -> dict:
    url = f"{SN_INSTANCE}/api/now/v1/table/sys_user"
    payload = {
        "user_name": username,
        "email": email,
        "first_name": first_name,
        "last_name": last_name,
        "user_password": password,
        "active": "true",
    }
    data = _raise(requests.post(url, json=payload, headers=_headers(), auth=_auth()))
    return data["result"]


def verify_user_credentials(username: str, password: str) -> bool:
    """
    Call a lightweight ServiceNow endpoint using the user's own credentials.
    """
    url = f"{SN_INSTANCE}/api/now/v1/table/sys_user"
    params = {"sysparm_query": f"user_name={username}", "sysparm_limit": 1}
    resp = requests.get(url, params=params, headers=_headers(), auth=HTTPBasicAuth(username, password))
    return resp.status_code == 200


# ── app-owned MFA factor helpers ──────────────────────────────────────────────

MFA_FIELDS = ",".join(
    [
        "sys_id",
        "u_user",
        "u_secret_ciphertext",
        "u_confirmed",
        "u_created_at",
        "u_confirmed_at",
        "u_last_verified_at",
        "u_reset_at",
    ]
)


def get_mfa_factor(user_sys_id: str) -> dict | None:
    url = f"{SN_INSTANCE}/api/now/v1/table/{MFA_TABLE}"
    params = {
        "sysparm_query": f"u_user={user_sys_id}",
        "sysparm_fields": MFA_FIELDS,
        "sysparm_limit": 1,
    }
    return _query_first(requests.get(url, params=params, headers=_headers(), auth=_auth()))


def create_mfa_factor(user_sys_id: str, secret_ciphertext: str) -> dict:
    url = f"{SN_INSTANCE}/api/now/v1/table/{MFA_TABLE}"
    payload = {
        "u_user": user_sys_id,
        "u_secret_ciphertext": secret_ciphertext,
        "u_confirmed": "false",
        "u_created_at": now_iso(),
    }
    data = _raise(requests.post(url, json=payload, headers=_headers(), auth=_auth()))
    return data["result"]


def update_mfa_factor(factor_sys_id: str, payload: dict) -> dict:
    url = f"{SN_INSTANCE}/api/now/v1/table/{MFA_TABLE}/{factor_sys_id}"
    data = _raise(requests.patch(url, json=payload, headers=_headers(), auth=_auth()))
    return data["result"]


def replace_unconfirmed_mfa_factor(factor_sys_id: str, secret_ciphertext: str) -> dict:
    payload = {
        "u_secret_ciphertext": secret_ciphertext,
        "u_confirmed": "false",
        "u_created_at": now_iso(),
    }
    return update_mfa_factor(factor_sys_id, payload)


def confirm_mfa_factor(factor_sys_id: str) -> dict:
    payload = {
        "u_confirmed": "true",
        "u_confirmed_at": now_iso(),
    }
    return update_mfa_factor(factor_sys_id, payload)


def mark_mfa_factor_verified(factor_sys_id: str) -> dict:
    return update_mfa_factor(factor_sys_id, {"u_last_verified_at": now_iso()})


def reset_mfa_factor(factor_sys_id: str) -> dict:
    return update_mfa_factor(
        factor_sys_id,
        {
            "u_confirmed": "false",
            "u_secret_ciphertext": "",
            "u_reset_at": now_iso(),
        },
    )


def delete_mfa_factor(factor_sys_id: str) -> None:
    url = f"{SN_INSTANCE}/api/now/v1/table/{MFA_TABLE}/{factor_sys_id}"
    resp = requests.delete(url, headers=_headers(), auth=_auth())
    if resp.status_code not in (200, 204):
        raise RuntimeError(f"Delete failed: {resp.status_code} {resp.text}")


def get_instance_info() -> dict:
    url = f"{SN_INSTANCE}/api/now/v1/table/sys_properties"
    params = {
        "sysparm_query": "name=instance_name",
        "sysparm_fields": "name,value",
        "sysparm_limit": 1,
    }
    try:
        data = _raise(requests.get(url, params=params, headers=_headers(), auth=_auth()))
        return {"status": "connected", "instance": SN_INSTANCE, "result": data.get("result")}
    except Exception as e:
        return {"status": "error", "detail": str(e)}
