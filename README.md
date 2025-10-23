# Signed Link PoC

Simple Streamlit proof of concept that demonstrates issuing and validating signed links with an HMAC-SHA256 signature over `account_id` and `timestamp`.

## Project Structure

- `app.py`: Streamlit user interface for generating and validating signed URLs.
- `.venv/`: Local Python virtual environment (created via `python3 -m venv .venv`).

## Prerequisites

- Python 3.10+ (the PoC runs with the system `python3`).
- Streamlit and other dependencies (install via the steps below).

## Local Setup

```bash
# clone the repository (if you have not already)
git clone <repo-url>
cd poc-signed-link-streamlit

# create and activate the virtual environment
python3 -m venv .venv
source .venv/bin/activate

# install runtime dependencies
pip install --upgrade pip
pip install -r requirements.txt  # create this if you decide to pin packages

# alternatively, install manually
pip install streamlit
```

## Run the App

```bash
source .venv/bin/activate
streamlit run app.py
```

The UI exposes two modes:

- **Generate (Issuer)**: enter an `account_id`, optional custom timestamp, and secret to create a signed link.
- **Validate (Partner)**: paste the full URL or query string, along with the expected secret, to verify the signature and TTL.

## Notes

- Default settings use `ISSUER_SECRET=test_secret` unless overridden through environment variables.
- TTL is configurable via the sidebar. Links are reusable within the TTL window (no replay protection).
- For production usage, consider secret management, HTTPS, and single-use tokens.

## Issuer vs Partner Responsibilities

The PoC represents two cooperating environments: the **issuer** (who generates links) and the **partner** (who validates them and grants access). The section below summarizes the responsibilities.

- **Issuer environment**
  - Collects the user-facing context (e.g., `account_id`, generated timestamp) when someone clicks a call-to-action in a landing page.
  - Builds a canonical base string in fixed order and signs it with HMAC-SHA256 using a shared secret.
  - Redirects the customer to the partner environment, appending `account_id`, `timestamp`, and `hash` as query parameters.

- **Partner environment**
  - Receives the incoming URL and parses the expected parameters.
  - Recreates the base string and computes the HMAC using the shared secret to compare signatures.
  - Validates timestamp freshness (TTL) and checks any additional business rules (identity checks, login, etc.).
  - Grants or denies access to the promised benefit; on failure, blocks the flow and reports the invalid reason.

The Streamlit tabs in `app.py` mirror this end-to-end flow: the **Generate** tab demonstrates issuer-side behavior, and the **Validate** tab demonstrates partner-side verification.


