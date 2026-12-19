# Demo Bank App Explained

File: `target_app/main.py` (48 lines)

## 1. What it is

The demo bank app is a small, fake banking API built with FastAPI. It is the **target** that API-Guard AI protects. It is not a real bank. Its only job is to give the tool something to scan, probe, and fix.

The data is kept in memory (no database), so it resets every time the server restarts. This keeps the demo simple and repeatable.

## 2. The three official routes

| Route | Method | Login needed? | What it does |
|---|---|---|---|
| `/api/products` | GET | No (public) | Lists the bank's products (Savings Account, Student Credit Card) |
| `/api/account/{user_id}/balance` | GET | Yes (`verify_token`) | Returns the balance of an account, or 404 if the account does not exist |
| `/api/transfer` | POST | Yes (`verify_token`) | Moves money between accounts after checking the amount, the sender's funds, and the receiver |

These three routes are written in the official list, `target_app/openapi.json`. That is why the tool sees 3 routes in the spec.

## 3. The code, part by part

| Lines | Code | Meaning |
|---|---|---|
| 1 to 5 | imports | Loads FastAPI, `os` (to read environment variables) and `secrets` (safe comparison) |
| 7 | `app = FastAPI(...)` | Creates the web app. All routes attach to `app` |
| 9 to 13 | `PRODUCTS`, `BALANCES` | Fake data stored in Python lists and dictionaries |
| 16 to 20 | `verify_token` | The normal user lock. Reads the `X-API-Token` header. A wrong or missing token gives 401 |
| 23 to 27 | `verify_admin_token` | The admin lock. If `ADMIN_TOKEN` is not configured, it rejects everyone |
| 30 to 32 | `list_products` | The public route |
| 35 to 39 | `get_balance` | Protected by `Depends(verify_token)` |
| 42 to 48 | `transfer` | Protected by `Depends(verify_token)`. Rejects invalid amounts, missing funds, or unknown receivers |

## 4. Four ideas to understand

**1. Decorator (`@app.get("/path")`)**
It tells FastAPI: "when someone calls this path, run the function below." Our Shadow Hunter reads these decorators from the code with Python's `ast` module to find the routes that really exist.

**2. `Depends(verify_token)`**
It means "run this check first." If the check raises an error, the route function never runs. This is the lock that Semgrep and the hunter look for.

**3. `secrets.compare_digest`**
It compares two strings in constant time, so an attacker cannot guess a token by measuring how fast the server answers (a timing attack).

**4. `os.getenv("ADMIN_TOKEN")`**
It reads a secret from the environment instead of writing it in the code. This is the same pattern the AI used when it fixed the hardcoded key.

## 5. Fail closed

`verify_admin_token` rejects everyone if `ADMIN_TOKEN` is not set. This is called "fail closed": when something is missing, the safe default is to deny access. It is the reason the fixed admin route returns 401 to strangers during the demo.

## 6. How the demo uses this file

1. `make mistake` appends an extra route, `GET /api/v1/admin/export-users`, and a hardcoded key to this file.
2. The code now has 4 routes, but the official list still has 3. The difference is the Shadow API.
3. The probe calls the new route with no password and gets 200 plus emails and password hashes.
4. The AI fix removes the hardcoded key (it uses `os.getenv`) and adds `Depends(verify_admin_token)` to the route.
5. After the fix, the same call returns 401.

## 7. Two honest weak points (say these before a judge asks)

**1. The `dev-token` default.**
If `API_TOKEN` is not set, the user token is `dev-token`. This is fine for a demo but not for production. A real deployment would require the token to be configured, like the admin lock does.

**2. Object-level access.**
Any valid token can read any account's balance and send money from any account. A real bank must check that the account belongs to the logged-in user. This is the real BOLA (OWASP API1) problem. API-Guard AI catches missing authentication and shadow routes, but it cannot judge business logic like "whose account is this?". Object-level checks are a Phase 2 goal.

## 8. If a judge asks to see the code (60-second walk-through)

> "This is a small demo bank built with FastAPI. It has three routes. `/api/products` is public. `/api/account/{id}/balance` and `/api/transfer` need the user token through `Depends(verify_token)`. The admin lock, `verify_admin_token`, fails closed if no admin token is configured. The data is in memory because this app is a target for the scanner, not a real product. The tool itself lives in `shadow_hunter/hunter.py`, `scanner/run_scanners.py` and `ai_patcher/patcher.py`."

## 9. Likely judge questions

**Is this a real bank?**
No. It is a deliberately small target app so the demo is repeatable.

**Why is the data in memory?**
It keeps the demo simple and resets on restart. The tool does not depend on the database.

**Is the app itself fully secure?**
No. It has the two weak points listed above. The tool's goal is to catch forgotten or unprotected routes in the pipeline, not to replace secure application design.

**Why FastAPI?**
It is simple, popular, and it generates an `openapi.json` automatically, which gives us the official list of routes to compare with.

**Can the tool protect other apps?**
Today it understands FastAPI-style routes and uses the folder paths set in its options (`--source`, `--spec`, `--base-url`). A config file, a reusable GitHub Action, and more frameworks are on the roadmap in `docs/ROADMAP.md`.
