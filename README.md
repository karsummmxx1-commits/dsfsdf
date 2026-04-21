# Betco Session Manager

Browser-free session manager for BetConstruct backoffice API. Uses pure Python `requests` — no Chrome, no Playwright.

## Features

- **Pure HTTP** — authenticates via `requests` with TOTP 2FA support
- **SSO callback** — handles the BetConstruct SSO flow automatically
- **Keep-alive** — background thread pings the session to prevent expiry
- **Encrypted state** — persists session state with Fernet encryption
- **Auto re-login** — detects expired sessions and re-authenticates transparently
- **URL masking** — sanitizes URLs in log output for security

## Setup

```bash
pip install -r requirements.txt
cp .env.example .env
# Edit .env with your credentials
```

## Configuration

All configuration is via environment variables (or `.env` file). See `.env.example` for the full list.

| Variable | Required | Description |
|---|---|---|
| `BC_USERNAME` | Yes | Account email |
| `BC_PASSWORD` | Yes | Account password |
| `BC_TOTP_SECRET` | Yes (if 2FA) | Base32 TOTP secret |
| `BC_LOGIN_URL` | No | Full signin page URL |
| `BC_BASE_URL` | No | API host origin |
| `BC_PANEL_URL` | No | Panel URL (used as Referer) |
| `BC_IGNORE_HTTPS` | No | Disable SSL verification |

## Usage

```python
from betco_session_manager import get_session

session = get_session()

# Query withdrawals for a client
withdrawals, error = session.get_withdrawals("client_username")
if error:
    print(f"Error: {error}")
else:
    for w in withdrawals:
        print(w)
```

### Keep-alive loop

To run the background keep-alive (blocks forever):

```python
from betco_session_manager import get_session

session = get_session()
session.ensure_logged_in()
session.run_keepalive_loop()
```

## How it works

1. Loads credentials from `.env`
2. Primes the login session by visiting the signin page
3. POSTs credentials to the auth endpoint
4. Completes TOTP 2FA if required
5. Follows SSO callback to establish backoffice cookies
6. Uses those cookies/tokens for subsequent API calls
7. Periodically pings the session to keep it alive
8. Re-authenticates automatically on 401/403 responses
