"""
sn_client.py  —  thin wrapper around ServiceNow Table API
"""
import os
import requests
from requests.auth import HTTPBasicAuth
from dotenv import load_dotenv

load_dotenv()

SN_INSTANCE  = os.getenv("SN_INSTANCE", "").rstrip("/")
SN_ADMIN_USER = os.getenv("SN_ADMIN_USER", "")
SN_ADMIN_PASS = os.getenv("SN_ADMIN_PASS", "")


def _auth():
    return HTTPBasicAuth(SN_ADMIN_USER, SN_ADMIN_PASS)


def _headers():
    return {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }


def _raise(resp):
    if not resp.ok:
        try:
            detail = resp.json()
        except Exception:
            detail = resp.text
        raise RuntimeError(f"SN API {resp.status_code}: {detail}")
    return resp.json()


def _query_first(resp) -> dict | None:
    """
    For query lookups where "no match" is a valid, non-fatal outcome.

    Most ServiceNow instances return 200 + empty result for a query that
    matches nothing, but some return 404 with a "No Record found" error.
    Both mean the same thing here: there is no such record — return None.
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
        "sysparm_fields": "sys_id,user_name,email,first_name,last_name,enable_multifactor_authn",
        "sysparm_limit": 1,
    }
    return _query_first(requests.get(url, params=params, headers=_headers(), auth=_auth()))


def get_user_by_email(email: str) -> dict | None:
    url = f"{SN_INSTANCE}/api/now/v1/table/sys_user"
    params = {
        "sysparm_query": f"email={email}",
        "sysparm_fields": "sys_id,user_name,email,first_name,last_name,enable_multifactor_authn",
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
        "enable_multifactor_authn": "false",
        "active": "true",
    }
    data = _raise(requests.post(url, json=payload, headers=_headers(), auth=_auth()))
    return data["result"]


def enable_mfa_on_user(sys_id: str) -> dict:
    url = f"{SN_INSTANCE}/api/now/v1/table/sys_user/{sys_id}"
    payload = {"enable_multifactor_authn": "true"}
    data = _raise(requests.patch(url, json=payload, headers=_headers(), auth=_auth()))
    return data["result"]


def disable_mfa_on_user(sys_id: str) -> dict:
    url = f"{SN_INSTANCE}/api/now/v1/table/sys_user/{sys_id}"
    payload = {"enable_multifactor_authn": "false"}
    data = _raise(requests.patch(url, json=payload, headers=_headers(), auth=_auth()))
    return data["result"]


def verify_user_credentials(username: str, password: str) -> bool:
    """
    Tries to call a lightweight SN endpoint using the user's own credentials.
    Returns True if 200/401 pattern indicates valid credentials.
    """
    url = f"{SN_INSTANCE}/api/now/v1/table/sys_user"
    params = {"sysparm_query": f"user_name={username}", "sysparm_limit": 1}
    resp = requests.get(url, params=params, headers=_headers(), auth=HTTPBasicAuth(username, password))
    return resp.status_code == 200


# ── sys_totp_factor helpers ───────────────────────────────────────────────────

def get_totp_factor(user_sys_id: str) -> dict | None:
    """
    ServiceNow stores TOTP secrets in sys_totp_factor table.
    One record per user — contains the base32 secret.
    """
    url = f"{SN_INSTANCE}/api/now/v1/table/sys_totp_factor"
    params = {
        "sysparm_query": f"user={user_sys_id}",
        "sysparm_fields": "sys_id,user,secret,confirmed",
        "sysparm_limit": 1,
    }
    return _query_first(requests.get(url, params=params, headers=_headers(), auth=_auth()))


def create_totp_factor(user_sys_id: str, secret: str) -> dict:
    """
    Write a TOTP secret into ServiceNow's sys_totp_factor table.
    After writing, SN uses this secret to validate codes on browser login.
    confirmed=false means the user hasn't verified the code yet.
    """
    url = f"{SN_INSTANCE}/api/now/v1/table/sys_totp_factor"
    payload = {
        "user": user_sys_id,
        "secret": secret,
        "confirmed": "false",
    }
    data = _raise(requests.post(url, json=payload, headers=_headers(), auth=_auth()))
    return data["result"]


def confirm_totp_factor(totp_sys_id: str) -> dict:
    """
    Mark the TOTP factor as confirmed after user verifies with a valid code.
    """
    url = f"{SN_INSTANCE}/api/now/v1/table/sys_totp_factor/{totp_sys_id}"
    payload = {"confirmed": "true"}
    data = _raise(requests.patch(url, json=payload, headers=_headers(), auth=_auth()))
    return data["result"]


def delete_totp_factor(totp_sys_id: str):
    url = f"{SN_INSTANCE}/api/now/v1/table/sys_totp_factor/{totp_sys_id}"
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
