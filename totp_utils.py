"""
totp_utils.py  —  TOTP secret generation, QR code, and verification
Uses pyotp (RFC 6238 compliant — same algorithm as ServiceNow)
"""
import io
import base64
import pyotp
import qrcode
from qrcode.image.pure import PyPNGImage


def generate_secret() -> str:
    """Generate a new random base32 TOTP secret."""
    return pyotp.random_base32()


def build_totp_uri(secret: str, username: str, instance_url: str) -> str:
    """
    Build the otpauth:// URI that encodes into a QR code.
    Format: otpauth://totp/issuer:account?secret=...&issuer=...
    """
    issuer = instance_url.replace("https://", "").replace("http://", "").split("/")[0]
    totp = pyotp.TOTP(secret)
    return totp.provisioning_uri(name=username, issuer_name=issuer)


def generate_qr_base64(totp_uri: str) -> str:
    """
    Generate a QR code PNG from the otpauth URI and return as base64 string.
    This is what you render in the frontend as: <img src="data:image/png;base64,..."/>
    """
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=8,
        border=4,
    )
    qr.add_data(totp_uri)
    qr.make(fit=True)

    img = qr.make_image(fill_color="black", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    return base64.b64encode(buf.read()).decode("utf-8")


def verify_totp_code(secret: str, code: str) -> bool:
    """
    Verify a 6-digit TOTP code against the stored secret.
    valid_window=1 allows ±30 seconds clock drift (same tolerance ServiceNow uses).
    """
    totp = pyotp.TOTP(secret)
    return totp.verify(code.strip(), valid_window=1)


def get_current_code(secret: str) -> str:
    """Return the current valid TOTP code (for testing purposes only)."""
    return pyotp.TOTP(secret).now()
