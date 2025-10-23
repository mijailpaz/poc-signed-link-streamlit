# poc_signed_link_streamlit.py
"""
Simple Streamlit PoC — Signed links (no history, generic)

- Two modes: Generate (issuer) and Validate (partner)
- Secrets are input fields inside each tab for easy testing
- Uses HMAC-SHA256 over "account_id" + "timestamp"
- No replay protection (link reusable within TTL) — suitable for quick demos
"""
import os
import time
import hmac
import hashlib
from datetime import datetime
from urllib.parse import urlencode, urlparse, parse_qs
import streamlit as st

# -------- CONFIG ----------
ENV_DEFAULT_SECRET = os.environ.get("ISSUER_SECRET", "test_secret")
DEFAULT_TTL = 300  # seconds (adjust for POC)
DEFAULT_PARTNER_BASE = "https://example.com/landing"
# --------------------------

def base_string(account_id: str, timestamp: int) -> str:
    return f"account_id={account_id}&timestamp={timestamp}"

def sign(account_id: str, timestamp: int, secret: str) -> str:
    raw = base_string(account_id, timestamp).encode("utf-8")
    key = (secret or "").encode("utf-8")
    return hmac.new(key, raw, hashlib.sha256).hexdigest()

def build_signed_url(account_id: str, secret: str, partner_base: str = DEFAULT_PARTNER_BASE, timestamp: int = None) -> str:
    if timestamp is None:
        timestamp = int(time.time())
    h = sign(account_id, timestamp, secret)
    params = {"account_id": account_id, "timestamp": str(timestamp), "hash": h}
    return f"{partner_base}?{urlencode(params)}"

def parse_params_from_url(url: str):
    try:
        p = urlparse(url)
        q = parse_qs(p.query)
        return {k: v[0] for k, v in q.items()}
    except Exception:
        return {}

def validate_params(params: dict, secret: str, ttl: int):
    account_id = params.get("account_id")
    timestamp = params.get("timestamp")
    hashv = params.get("hash")
    if not (account_id and timestamp and hashv):
        return False, "missing_param"

    try:
        ts = int(timestamp)
    except ValueError:
        return False, "invalid_timestamp"

    now = int(time.time())
    if abs(now - ts) > ttl:
        return False, "expired"

    expected = sign(account_id, ts, secret)
    if not hmac.compare_digest(expected, hashv):
        return False, "invalid_signature"

    # Passed all checks (no replay protection in this PoC)
    return True, "ok"


def format_ttl(seconds: int) -> str:
    if seconds < 60:
        return f"{seconds}s"
    minutes, sec = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m {sec}s" if sec else f"{minutes}m"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        base = f"{hours}h"
        return f"{base} {minutes}m" if minutes else base
    days, hours = divmod(hours, 24)
    base = f"{days}d"
    return f"{base} {hours}h" if hours else base

# -------------- Streamlit UI -------------
st.set_page_config(page_title="Signed Link PoC", layout="centered")
st.title("Signed Link PoC")
st.caption(
    "Issuer flows craft HMAC-signed URLs; partner flows validate signatures and TTL before unlocking access."
)

with st.sidebar:
    st.header("Global settings")
    ttl = st.number_input("TTL (seconds)", min_value=5, max_value=86400, value=DEFAULT_TTL, step=5)
    st.caption(f"Links stay valid for roughly {format_ttl(int(ttl))}.")
    partner_base = st.text_input("Partner / Landing page base URL", value=DEFAULT_PARTNER_BASE)
    st.caption("This base URL is used when generating new signed links.")

st.markdown(
    """Use the **Generate (Issuer)** tab to simulate the issuer responsibilities (collect identifiers, sign, and redirect).
    Switch to **Validate (Partner)** to mirror the partner workflow (parse, recompute HMAC, and decide whether to grant access).
    Secrets defaults to `ISSUER_SECRET` when set; override per action as needed."""
)

generate_tab, validate_tab = st.tabs(["Generate (Issuer)", "Validate (Partner)"])

with generate_tab:
    st.subheader("Generate signed link")
    with st.form("generate_form"):
        secret_gen = st.text_input("Secret used by issuer", value=ENV_DEFAULT_SECRET, type="password", key="secret_gen")
        account_id = st.text_input("Account ID", placeholder="promo_abc123", key="acct_gen")
        manual_ts = st.checkbox("Provide custom timestamp", value=False, key="ts_gen")
        custom_ts = None
        if manual_ts:
            custom_ts = st.number_input("Timestamp (unix seconds)", value=int(time.time()), key="custom_ts_gen")
        submitted_generate = st.form_submit_button("Generate signed URL")

    if submitted_generate:
        if not account_id:
            st.error("Please provide account_id")
        else:
            ts = int(custom_ts) if custom_ts else int(time.time())
            url = build_signed_url(account_id, secret_gen, partner_base=partner_base, timestamp=ts)
            expires_at = datetime.fromtimestamp(ts + int(ttl))
            st.success("Signed URL ready — share with your partner:")
            st.code(url)
            st.markdown(f"[Open generated link]({url})")
            st.caption(
                f"Issued at {datetime.fromtimestamp(ts).isoformat()} — expires around {expires_at.isoformat()} "
                f"({format_ttl(int(ttl))} of validity)."
            )
            with st.expander("Signature details"):
                st.write("Base string", base_string(account_id, ts))
                st.write("Hash", sign(account_id, ts, secret_gen))
                st.write("Timestamp", ts)
                st.write("TTL (s)", ttl)
            st.info("POC note: No replay protection. The link can be reused during the TTL window.")

with validate_tab:
    st.subheader("Validate signed link")
    with st.form("validate_form"):
        secret_val = st.text_input("Secret expected by partner", value=ENV_DEFAULT_SECRET, type="password", key="secret_val")
        input_mode = st.radio("Input format", ["Paste full URL", "Paste query params"], horizontal=True, key="input_mode")
        params = {}
        url = ""
        raw = ""
        if input_mode == "Paste full URL":
            url = st.text_area("Signed URL", placeholder="https://...", key="url_val")
        else:
            raw = st.text_area(
                "Query string",
                placeholder="account_id=promo_abc123&timestamp=...&hash=...",
                key="raw_val",
            )
        submitted_validate = st.form_submit_button("Validate link")

    if submitted_validate:
        if input_mode == "Paste full URL" and url:
            params = parse_params_from_url(url)
        elif input_mode == "Paste query params" and raw:
            try:
                params = dict(x.split("=", 1) for x in raw.strip().split("&") if "=" in x)
            except Exception as e:
                st.error("Failed to parse params: " + str(e))
                params = {}

        if not params:
            st.error("No parameters detected. Paste a full URL or query string first.")
        else:
            st.write("Detected params:", params)
            ok, reason = validate_params(params, secret_val, int(ttl))
            if ok:
                st.success("VALID — signature and TTL check passed.")
                ts = int(params.get("timestamp", 0))
                expires_at = datetime.fromtimestamp(ts + int(ttl))
                st.caption(
                    f"Issued at {datetime.fromtimestamp(ts).isoformat()} — expires around {expires_at.isoformat()} "
                    f"({format_ttl(int(ttl))} of validity)."
                )
                st.write("Partner may proceed: show offer, collect additional data if needed.")
            else:
                st.error(f"INVALID — reason: {reason}")
                if reason == "expired":
                    st.warning("Link expired. Consider re-issuing a new link.")
                if reason == "invalid_signature":
                    st.warning("Signature mismatch — possible tampering or secret mismatch.")
