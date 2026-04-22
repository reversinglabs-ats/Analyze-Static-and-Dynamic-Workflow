# Getting Your Spectra Analyze API Token

All API calls require a token in the `Authorization: Token <token>` header. There are two ways to obtain one.

---

## Option 1 — API (any user)

POST your username and password to `/api-token-auth/`. This endpoint does not require an existing token.

```python
# https://docs.reversinglabs.com/SpectraAnalyze/API%20Documentation/tokens/
import requests

BASE_URL  = "https://your-spectra-analyze-instance"
USERNAME  = "your_username"
PASSWORD  = "your_password"

response = requests.post(f"{BASE_URL}/api-token-auth/", data={"username": USERNAME, "password": PASSWORD})
response.raise_for_status()
token = response.json()["token"]
print(f"Your token: {token}")
# Copy this value into your .env file as RL_TOKEN=<token>
```

---

## Option 2 — GUI (administrators only)

1. Log in to Spectra Analyze.
2. Go to **Administration → Tokens**.
3. Click **Add Token**, select the user, and save.
4. Copy the token and add it to your `.env` file as `RL_TOKEN=<token>`.

---

## Setting up your `.env` file

Once you have your token:

1. Copy the template: `cp .env.example .env`
2. Fill in `RL_BASE_URL` and `RL_TOKEN`:
   ```
   RL_BASE_URL=https://your-spectra-analyze-instance
   RL_TOKEN=your_token_here
   ```
3. Confirm `.env` is listed in `.gitignore` (it is — never remove it).
4. Install the dependencies: `pip install python-dotenv requests`

Every script in this repository loads these values at startup via `python-dotenv`. Never hardcode credentials in source files.
