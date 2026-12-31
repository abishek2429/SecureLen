# GitHub App integration

Phase 4 connects metadata and records monitoring intent. Phase 5 adds [queued repository synchronization](REPOSITORY_SYNC.md) after connection. Phase 6 adds optional [push delivery](#push-webhooks). Optional signed report review follows synchronization. Use the [dashboard connection flow](USER_GUIDE.md#user-journey) after configuration. The repository picker lists only the signed-in user’s visible installations and repositories. SecureLen checks administrator authority and the selected branch again at connection time.

## Register a development App

1. Sign in to GitHub. Open your profile or organization's **Settings → Developer settings → GitHub Apps → New GitHub App**. Use a distinct name, an accurate description and your application's homepage. For a local test use http://localhost:5173/ as the landing page.
2. In user authorization settings register exactly one callback, http://localhost:8000/api/v1/integrations/github/callback for local use. Keep expiring user authorization tokens enabled. Leave **Request user authorization (OAuth) during installation** off. SecureLen starts OAuth separately. Device flow is unnecessary.
3. Set **Setup URL** to http://localhost:8000/api/v1/integrations/github/installation/callback. Leave redirect on update off. Initially leave webhook delivery disabled. External installation changes require another discovery or verification request.
4. Select **Repository permissions → Contents → Read-only** for branch metadata. Leave **Metadata** at its mandatory read-only level. No account, organization, administrative, secrets, workflow or write grants are needed. GitHub user admin authority is checked separately. Add Push only when the receiver is ready.
5. Restrict installation to your account for personal development. For other accounts or organizations, allow installation on any account only if distribution is authorized. Organization approval, repository selection and SSO policy still apply. Create the App, copy its numeric App ID, slug from its public URL and Client ID. Generate a client secret and a private key. Store the downloaded PEM outside the checkout with owner-only access.
6. Configure the ignored root .env (or secret manager) and restart the API. Use the same browser hostname throughout. In shared environments replace both callback URLs with stable HTTPS URLs and set ALLOWED_HOSTS and ORIGINS accordingly. Forward the original host and scheme only through a trusted proxy.

## Settings

| Variable | Value |
|---|---|
| GITHUB_ENABLED | true to opt in, false by default |
| GITHUB_APP_ID, GITHUB_APP_SLUG | Numeric App ID and exact installation slug |
| GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET | App OAuth credentials |
| GITHUB_PRIVATE_KEY_FILE | Absolute path to unencrypted GitHub RSA PEM protected by filesystem permissions |
| GITHUB_CALLBACK_URL, GITHUB_SETUP_URL | Exact OAuth and installation URLs above, no query or trailing slash |
| GITHUB_FRONTEND_REDIRECT_URL | Fixed successful return, e.g. http://localhost:5173/ on an allowed origin |
| GITHUB_ENCRYPTION_KEYS | Comma-separated Fernet keys, newest first |
| GITHUB_API_VERSION, GITHUB_TIMEOUT | 2026-03-10 and 3 seconds per network operation by default |

Generate a dedicated encryption key locally from backend with `uv run python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'`. Transfer the output privately to secret storage. Never log it. For rotation prepend a new key and retain old keys until every linked credential has been refreshed or reauthorized. For signing-key or client-secret rotation, provision the replacement, update settings and restart all processes before retiring the previous material. Verify with a designated test installation. Keys are cached per process. Losing all decryption keys requires reauthorization.

## Protocol and security

The API authenticates the caller with SecureLen bearer credentials. Authorization and installation starts return a URL to navigate to in the same browser. Use credentials included on API requests. A five-minute Redis GETDEL challenge binds the unpredictable state to the flow purpose, active session and user. A host-only HttpOnly SameSite Lax browser cookie supplies the independent proof and OAuth S256 verifier. Start one flow at a time. Successful callbacks delete the cookie and return 303 to the configured UI. Callback parameters cannot choose the account or redirect. Redact callback queries in proxy logs and tracing.

The user token exchange verifies /user. Each GitHub ID binds to one local user. Reauthorization must match the original identity. Encrypted user grants carry the local and GitHub identifiers, expiry and refresh material. Renewal is serialized by a row lock, with identity checked again. A failed refresh requires reauthorization. Installation IDs from the browser are hints. The service intersects user installations and their repository lists with a JWT-authenticated installation lookup, App ID, owner ID and current repository metadata. Discovery may include read-only collaborators. Connection requires permissions.admin to be explicitly true and a separate declaration of authority. An organization approval request alone grants nothing. Existing installations need no new installation callback.

App JWTs use RS256 with client ID as issuer and clock skew allowance. Installation credentials request one repository and only read contents and metadata. Returned scope and expiry are checked. Tokens live only in the current request. User and installation calls use HTTPS at github.com and api.github.com, with redirects disabled. GETs retry transient failures up to twice within a nine-second operation budget. Token exchanges are never automatically replayed. Respect 429 Retry-After. Large accounts beyond 50 pages of 100 records or the time budget fail closed during membership lookup.

## Run and verify manually

Start the documented local PostgreSQL and Redis services. From backend run `uv sync --locked`, `uv run alembic upgrade head` and `uv run uvicorn app.main:app --no-access-log`. Run the repositories worker for synchronization. In the same browser use /docs or an authorized first-party client. Register, log in using X-SecureLen set to 1, authorize Swagger with the temporary SecureLen access token and create a project. Keep provider secrets out of the browser.

All paths below are relative to /api/v1. G denotes /integrations/github. All calls except the two callbacks require bearer authentication.

| Method and path | Contract |
|---|---|
| GET G/status | Local configuration availability and identity link, without provider health claims |
| POST G/authorize | Navigate to the returned url. Approve the identity |
| GET G/callback | Browser return with code and state, or denial |
| POST G/install | Navigate to the returned url, select an account and only approved test repositories |
| GET G/installation/callback | Browser return with state and installation_id. Revalidates the installation |
| GET G/installations | Authorized installations and suspension state |
| GET G/installations/{installation_id}/repositories | Discovery metadata and account-local connected flag. q filters full names within the current page |
| POST /projects/{project_id}/repositories | Connect or revalidate the same project and GitHub ID. Returns the local UUID |
| GET /projects/{project_id}/repositories | Retained project connections |
| GET /repositories/{repository_id} | Owner-only stored metadata, branches and last verified status |
| GET /repositories/{repository_id}/branches | Recheck access and list current GitHub heads |
| PATCH /repositories/{repository_id}/monitoring | Enable or disable one named branch |
| POST /repositories/{repository_id}/verify-access | Recheck access and refresh names, metadata and default head |
| DELETE /repositories/{repository_id} | Local disconnection, returns 204 |

List responses carry items, page (1-based), per_page (default 30, maximum 100) and has_more. On branch pages a full final page can require one extra empty request. Use returned numeric IDs, replacing these illustrative values.

```json
{"installation_id":123,"github_repository_id":456,"confirm_authority":true}
```

Optionally include branch to override the default. For monitoring send

```json
{"branch":"main","enabled":true}
```

Check that the observed SHA matches GitHub, awaiting_initial_assessment is true and no baseline exists. Repeat connection to verify UUID stability. Test a second authorized branch and disable it. Verify an unrelated SecureLen user receives 404 on local details. Disconnect and verify monitoring is off and the GitHub installation remains intact. Do not change another person's installations to test failures.

## Lifecycle and troubleshooting

- CONNECTED means last verified access. It carries no security assurance. Explicit checks detect revocation, suspension or missing repositories and disable monitoring. Missing selected branches retain their last observed SHA and are flagged missing. A read of stored details is historical and does not poll GitHub. Renames update by immutable ID. A transfer requires a fresh grant, explicit disconnect and reconnect. Re-enable desired branches after access restoration.
- Disconnect clears local installation and identity references, preserving branch and scan history. Identity unlink would remove a person's shared grant and is not implemented. Uninstalling on GitHub affects the entire installation. SecureLen never uninstalls.
- 503 when disabled or misconfigured leaves unrelated routes available. Check key format, exact URLs, host and origin settings, connectivity and API version. For invalid state restart in the same browser within five minutes. Verify Redis and proxy scheme. For 403 check admin rights, SSO, repository selection and organization approval. Empty repositories need a branch before connection. For 409 check identity binding or ownership transfer.
- Cloud workspaces may lack credentials, stable HTTPS ingress or persistent Redis. A browser callback must reach the same API and Redis challenge. Use a dedicated authorized development App, never temporary hardcoded hosts. The GitHub connector is not an App credential. Run `SECURELEN_TEST_POSTGRES=1 uv run pytest -q` for isolated tests with mocked GitHub.
- See [push webhooks](#push-webhooks) for optional GitHub App delivery. Installation changes still require access verification.

## Official GitHub references

[User access tokens and PKCE](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app) · [Refresh](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/refreshing-user-access-tokens) · [Setup URL](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/about-the-setup-url) · [Installations](https://docs.github.com/en/rest/apps/installations) · [App JWT](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app) · [Installation tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app)

## Push webhooks

Optional since Prompt 06. SecureLen accepts GitHub App push notifications for synchronization only. No additional GitHub permissions or Python packages are required. Keep delivery disabled until the following setup is complete.

1. Configure the App as above. From backend run `uv run alembic upgrade head` and restart the API and workers. Configure the [private repository worker](REPOSITORY_SYNC.md) and the README internal worker, with shared PostgreSQL, Redis and matching job timeouts. The internal queue runs dispatch. Only the repositories queue performs Git work.
2. Generate a unique webhook secret with a password manager or `openssl rand -hex 32`. Configure the same value in the App and the API's GITHUB_WEBHOOK_SECRET, separately from client and encryption secrets. Use at least 32 random characters. Restart after rotation and redeliver any missed pushes. Never log the request body or signature.
3. Run exactly one Celery Beat scheduler with the same broker. From backend, using a private writable state directory outside the checkout, run

   ```sh
   umask 077
   mkdir -p "$HOME/.local/state/securelen"
   uv run celery -A app.worker:worker beat --loglevel=INFO --schedule "$HOME/.local/state/securelen/beat"
   ```

4. In **GitHub App settings → Webhook**, set the URL to `https://<approved-host>/api/v1/integrations/github/webhook`, configure the secret and enable SSL verification. Use JSON. Include the actual host in ALLOWED_HOSTS. The proxy must preserve original bytes, enforce ingress limits and avoid logging sensitive headers. Expose only the intended path. GitHub cannot deliver to localhost.
5. Under **Subscribe to events** select **Push**, enable delivery and save. Check the ping in **Advanced → Recent deliveries**. A ping only confirms HTTP receipt. On a designated test installation connect a monitored branch, wait for initial synchronization, then send an authorized test push. Confirm HTTP 202, a PUSH job with the exact target and a matching snapshot via the owner-only sync history and status endpoints. Redeliver it and verify no extra dispatch. Verify other branches and projects remain isolated.

### Delivery contract and recovery

The receiver checks HMAC-SHA256 on bounded original bytes before decoding JSON. It matches installation, immutable repository and owner IDs, active account, linked identity, active project and monitored ref. PostgreSQL commits the receipt and all eligible recipients together. Unrelated events and tags receive an empty acknowledgement. Installation lifecycle events are not processed. Workers recheck grants and GitHub admin authority before repository access.

Beat sends a short-lived poll every 10 seconds to securelen.internal. A poll claims up to 20 due rows using row locks with SKIP LOCKED. Distinct targets wait behind active work. Identical active work can share a job. Dispatch commits the job link before publishing a job ID. Failed publication is retried on later polls. After SYNC_JOB_TIMEOUT plus 60 seconds, interrupted jobs can be replaced. Dispatch permits three scheduling attempts. The existing job worker separately retries transient failures and fences stale attempts. A later poll records completion or failure. Monitor oldest due work and failed rows. Readiness alone does not establish Beat or worker health.

Check host, App configuration, secret and proxy byte preservation for failures. GitHub expects a response within 10 seconds. Use Recent deliveries to redeliver missed requests. Payloads above 2 MiB require manual synchronization. Accepted deliveries deduplicate even after failure. After retry exhaustion correct the cause, verify authorization, then use manual sync with the original target SHA. Do not substitute the current head for an unavailable target. Reconcile missed events explicitly. There is no automatic GitHub delivery backfill.

A deletion schedules an internal CHECK_BRANCH job without a SHA. A verified missing branch is flagged missing, preserving monitoring intent and history. An existing branch makes the old deletion a no-op. Recreated branches can synchronize again. Only a successful sync of the verified current head advances synchronized state. An unreachable force-pushed target may fail. Configured current-head synchronization without an existing branch baseline can queue [evidence review](FULL_ASSESSMENT.md). Synchronization alone cannot establish a baseline.

For local verification use `SECURELEN_TEST_POSTGRES=1 uv run pytest -q tests/test_webhooks.py` in backend. Fixtures sign synthetic events and use disposable services, mock GitHub and local Git. Live delivery needs a separate authorized environment.

Official references include GitHub's [signature guidance](https://github.com/github/docs/blob/main/content/webhooks/using-webhooks/validating-webhook-deliveries.md), [delivery guidance](https://github.com/github/docs/blob/main/content/webhooks/using-webhooks/best-practices-for-using-webhooks.md) and [webhook-push schema](https://github.com/github/rest-api-description/blob/main/descriptions/api.github.com/api.github.com.json).

## Verify a designated test installation

Use a dedicated, authorized test App and a disposable test repository. Run these checks from `backend` on a trusted operator host. Supply App settings through the deployment secret manager or a private root `.env` and keep the signing key outside the checkout. Use a read-only PostgreSQL role for the verification process. Never paste credentials, raw deliveries or callback queries into a ticket or terminal command.

1. Apply the [settings](#settings) and [push webhook setup](#push-webhooks). Set `WEBHOOK_URL` in the shell to the exact public HTTPS webhook URL, without credentials or query parameters. The CLI compares this string with GitHub's configuration and never requests that URL.
2. Check the local settings, then authenticate to the designated App. The first command is offline. The second uses the existing JWT adapter to read only [App metadata](https://docs.github.com/en/rest/apps/apps?apiVersion=2026-03-10#get-the-authenticated-app) and [hook configuration](https://docs.github.com/en/rest/apps/webhooks?apiVersion=2026-03-10#get-a-webhook-configuration-for-an-app).

   ```sh
   uv run python -m app.github.verify local
   uv run python -m app.github.verify app --webhook "$WEBHOOK_URL"
   ```

   Check that the ID, slug and OAuth client ID match, permissions are exactly Metadata and Contents read-only, Push is subscribed, and the hook uses JSON, a secret and TLS verification. GitHub masks the secret. Only an actual signed delivery tests agreement. These checks cannot establish OAuth success, callback reachability or worker health.
3. Complete the [browser workflow](USER_GUIDE.md#user-journey) with the test account. Verify both callback redirects, administrator access and a successful initial synchronization. Use the local repository UUID from the project repository list as `CONNECTION`. Record the exact monitored branch as `BRANCH`. Use a fresh authorized push to that branch and wait for the repositories worker and the following dispatch poll. Keep the head stable during verification.
4. Set `DELIVERY` to the original push's `X-GitHub-Delivery` GUID in **Advanced → Recent deliveries** and `SHA` to the expected 40-character commit hash from the trusted test history. Use the GUID rather than the numeric delivery record ID. Run the first check, then redeliver that same push from GitHub and run the second check.

   ```sh
   uv run python -m app.github.verify push --webhook "$WEBHOOK_URL" \
     --connection "$CONNECTION" --delivery "$DELIVERY" --branch "$BRANCH" --sha "$SHA"
   # After authorized redelivery
   uv run python -m app.github.verify push --webhook "$WEBHOOK_URL" \
     --connection "$CONNECTION" --delivery "$DELIVERY" --branch "$BRANCH" --sha "$SHA" --redelivered
   ```

5. Confirm the job ID is unchanged in sync history after redelivery. Retain a private record of the revision tested, UTC time, check outcomes and any missing evidence. Disconnect the test connection when finished if appropriate.

A failed check exits nonzero. The push check joins the processed receipt and per-connection dispatch to a completed PUSH job and an available snapshot record at the exact observed and synchronized head. It checks the current active grant and uses the first 100 [delivery summaries](https://docs.github.com/en/rest/apps/webhooks?apiVersion=2026-03-10#list-deliveries-for-an-app-webhook) to match the GUID, installation, GitHub repository and HTTP 202. Redelivery mode requires both original and redelivery summaries. It never fetches individual payloads, submits events or changes a baseline. A pending poll, newer head, rotated connection, failed job, missing snapshot or older delivery outside this window leaves verification incomplete. The result does not certify physical snapshot contents or assessment coverage.
