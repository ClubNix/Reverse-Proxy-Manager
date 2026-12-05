# Reverse Proxy Manager

[![Tests](https://github.com/ClubNix/Reverse-Proxy-Manager/actions/workflows/tests.yml/badge.svg)](https://github.com/ClubNix/Reverse-Proxy-Manager/actions/workflows/tests.yml)

A web application for managing an Nginx reverse proxy: create, edit, enable/disable, and delete proxy configurations with automatic SSL certificate generation, all through a browser UI.

## Features

- Create and manage Nginx reverse proxy configurations
- Home page dashboard: number of proxy hosts (enabled / disabled), backends OK / KO, certificate health and a "needs attention" list
- Automatic self-signed SSL certificate generation per service, or free trusted certificates from Let's Encrypt (issued and renewed automatically)
- Backends by IP address or host name (e.g. a Docker service name)
- Per-service options: HTTP to HTTPS redirect, WebSocket support, max upload size, IP allowlist, basic auth
- Certificate expiry badges with visual warnings (7 / 30 day thresholds)
- Enable / disable configurations without deleting them
- "Service unavailable" (503) page for disabled or unknown domains, instead of falling through to another service
- Clone an existing configuration as a starting point
- Live backend status per service: HTTP check (5xx = KO) or plain TCP check
- Traffic over the last 24 hours from the access logs: requests per hour, 4xx / 5xx rates, busiest hosts
- Alerts through a webhook (Discord, Slack, ntfy or generic JSON) when a backend goes down or comes back, and before a certificate expires
- Access log viewer (last 50 lines, read from the end of the file) with in-page search
- Backup and restore all configurations and certificates
- Authentication: username + password, optional per-user TOTP (2FA), and single sign-on with any OpenID Connect provider (Authentik, Keycloak, ...)
- 30-day persistent sessions
- User management via web UI and CLI, with admin and read-only roles
- Activity log: who logged in, created, edited, deleted or toggled what, and when
- Works offline: icons are served by the web manager itself
- Dark theme UI

## Quick start

Use the pre-built images from GitHub Container Registry:

```yaml
# compose.yml
services:
  reverse-proxy:
    container_name: reverse-proxy
    image: ghcr.io/clubnix/rpm-rp:latest
    environment:
      # Serve the web manager on its own domain over 443, e.g. rp.example.local
      # (put a certificate for it in the manager-ssl volume). Empty: port 8443 only.
      - MANAGER_DOMAIN=
      # Names/IPs (comma-separated) put in the self-signed web manager certificate
      - MANAGER_HOSTNAMES=localhost
    ports:
      - 80:80
      - 443:443
      # Web manager over HTTPS (proxied to web-manager:5000 internally)
      - 8443:8443
    volumes:
      - logs:/var/log/nginx
      - conf:/etc/nginx/conf.d
      - certs:/etc/nginx/certs
      - scripts:/opt/scripts
      - manager-ssl:/etc/nginx/manager-ssl
    depends_on:
      - web-manager
    restart: unless-stopped

  web-manager:
    container_name: web-manager
    image: ghcr.io/clubnix/rpm-web:latest
    environment:
      - SSL_COUNTRY=FR
      - SSL_STATE=France
      - SSL_CITY=Paris
      - SSL_ORGANIZATION_GLOBAL=isnubi
      - SSL_ORGANIZATION_UNIT=Homelab
      - SSL_DAYS=365
    # Not published on the host: reach it through the reverse proxy on :8443.
    expose:
      - 5000
    volumes:
      - logs:/app/nginx/logs
      - conf:/app/nginx/conf.d
      - certs:/app/nginx/certs
      - scripts:/app/scripts
      - ./logs:/app/logs
      - data:/app/data
    restart: unless-stopped

volumes:
  logs:
  conf:
  certs:
  scripts:
  data:
  manager-ssl:
```

```bash
docker compose up -d
```

The web manager is available at [https://localhost:8443](https://localhost:8443). It is served over HTTPS by the bundled nginx and is not published on the host directly; see [Web manager HTTPS](#web-manager-https).

On first visit you will be redirected to the setup page to create the admin account.

## Building locally

A `compose-build.yml` file is included to build both images from source:

```bash
docker compose -f compose-build.yml up -d --build
```

## Configuration

Environment variables for the `web-manager` service:

| Variable | Default | Description |
| --- | --- | --- |
| `SSL_COUNTRY` | `FR` | Country code for generated certificates |
| `SSL_STATE` | `France` | State / province |
| `SSL_CITY` | `Paris` | City |
| `SSL_ORGANIZATION_GLOBAL` | `isnubi` | Organisation name |
| `SSL_ORGANIZATION_UNIT` | `Homelab` | Organisation unit |
| `SSL_DAYS` | `365` | Certificate validity in days |
| `FLASK_SECRET_KEY` | *(auto-generated)* | Override the Flask secret key |
| `AUTH_DB_PATH` | `/app/data/users.db` | Path to the SQLite database |
| `LOG_DIR` | `/app/logs` | Directory for the web manager application logs |
| `OIDC_*` | *(unset)* | Single sign-on, see [Single sign-on (OpenID Connect)](#single-sign-on-openid-connect) |

### Volumes

| Volume | Purpose |
| --- | --- |
| `logs` | Nginx access / error logs (shared with reverse-proxy) |
| `conf` | Nginx `conf.d` directory (shared with reverse-proxy) |
| `certs` | SSL certificates (shared with reverse-proxy) |
| `scripts` | Reload and validation scripts (shared with reverse-proxy) |
| `./logs` | Web manager application logs (host bind-mount) |
| `data` | Persistent data: SQLite database, Flask secret key |
| `manager-ssl` | Web manager HTTPS certificate and key (reverse-proxy) |

### Web manager HTTPS

The web manager only listens on the internal compose network; the `reverse-proxy` container serves it over HTTPS and forwards requests to `web-manager:5000`. Passwords, TOTP codes, session cookies and uploaded keys never cross the network in clear text, and the session cookies are marked `Secure`, so the manager cannot be used over plain HTTP.

It is reachable in two ways:

- **`https://<host>:8443`**, always on.
- **`https://<MANAGER_DOMAIN>/`** on the normal HTTPS port, when `MANAGER_DOMAIN` is set on the `reverse-proxy` service (for example `MANAGER_DOMAIN=rp.example.local`; several names can be comma-separated). Port 80 for that name redirects to HTTPS. Point the name at the Docker host in your DNS or hosts file. This block is generated at container start, outside `conf.d`, so it never appears in the services list.

Both use the certificate in the `manager-ssl` volume (`manager.crt` and `manager.key`). To use a certificate from your own PKI, copy it there (put the full chain in `manager.crt` if you use an intermediate CA) and restart the reverse proxy:

```bash
docker cp rp.example.local.crt reverse-proxy:/etc/nginx/manager-ssl/manager.crt
docker cp rp.example.local.key reverse-proxy:/etc/nginx/manager-ssl/manager.key
docker restart reverse-proxy
```

If no certificate is there, a self-signed one is generated on first start for the names in `MANAGER_HOSTNAMES` and `MANAGER_DOMAIN` (`127.0.0.1` is always included). Before trusting it, compare its fingerprint with the one in the logs:

```bash
docker logs reverse-proxy 2>&1 | grep fingerprint
```

To regenerate it (for example after changing those names), delete both files and restart.

> Upgrading from a version that published port `5000`: if you created a service entry that proxied the manager's domain to `<host>:5000`, delete it from the services list and set `MANAGER_DOMAIN` to that domain instead, with its certificate copied into `manager-ssl`. Otherwise use `https://<host>:8443`.

## Let's Encrypt

Tick **Get a Let's Encrypt certificate** when creating a service, or open an existing one in **Manage → View** and click **Get a Let's Encrypt certificate**. The service starts with a self-signed certificate and switches to the Let's Encrypt one as soon as it is issued (usually within a minute); the result, or the error from Let's Encrypt, shows in the same panel and as an `LE` badge in the list.

Requirements:

- the domain's DNS points to this reverse proxy, and **port 80 is reachable from the Internet** (the HTTP-01 challenge is used, so wildcard domains are not supported);
- the service is enabled.

How it works: certbot runs in the web-manager container and writes the challenge files to `certs/acme-challenge/`, which every generated configuration serves under `/.well-known/acme-challenge/` on port 80 (configurations created by older versions get this location added when you first request a certificate). The certbot account and certificates are kept in the `data` volume. Certificates are renewed automatically 30 days before they expire (checked twice a day); a failed renewal is sent as an alert if alerts are on.

Settings (**Monitoring** page): an optional account e-mail, and the **staging** server for testing the setup without hitting Let's Encrypt's rate limits (staging certificates are not trusted by browsers; switching back to production replaces them).

Uploading a certificate or ticking **Renew certificate** (self-signed) in the edit panel stops Let's Encrypt for that service, as does **Stop using Let's Encrypt**.

## Service options

The **Options** section of the Create page:

| Option | Effect |
|---|---|
| Redirect HTTP to HTTPS | On by default. When off, the service is also served over plain HTTP, without the HSTS header. |
| WebSocket support | Forwards the `Upgrade` / `Connection` headers (HTTP/1.1 to the backend). |
| Max upload size | `client_max_body_size`, e.g. `100m` (nginx default: `1m`). |
| IP allowlist | Only these IPs / networks may access the service (one per line); others get 403. |
| Basic auth | Asks for a username and password before reaching the backend. The password is stored hashed (SHA-512 crypt) in `certs/<domain>.htpasswd`. |

The backend can be an IP address or a host name, with an optional port and path (`192.168.1.10:8080`, `app:3000`, `nas.lan:5001/api`). nginx resolves host names when it loads its configuration, so the name must resolve from the containers (the Create page checks it from the web manager). Every change is checked with `nginx -t` before nginx reloads, and a change it rejects is undone (see *Safe changes* below).

These options are written into the generated configuration; edit it in **Manage → Edit** to change them later. **Clone** copies them, except the basic auth password.

## Safe changes

A configuration that nginx rejects would make every later reload fail, for all services. So each change is checked with `nginx -t`, and if nginx rejects it, the files are put back as they were and nginx keeps running the previous version:

| Change | When nginx rejects it |
| --- | --- |
| Create | The new configuration and its certificate are removed. |
| Edit (including an uploaded certificate or a renewed self-signed one) | The previous configuration and certificate are restored; your edited text stays in the editor so you can fix it. |
| Enable / disable | The configuration stays as it was. |
| Let's Encrypt | The challenge location is not added / the previous certificate is kept. |
| Restore backup | The previous `conf.d` and `certs` are put back. |

The error from nginx is shown on the page and recorded on the Activity page.

## Monitoring and alerts

The **Monitoring** page (top menu) sets how backends are checked and where alerts go.

**Health checks.** In *HTTP* mode (default), the manager sends `GET` to each backend with the host's domain as `Host` header, like nginx does. A 5xx answer, a timeout or a refused connection is **KO**; 2xx, 3xx and 4xx are **OK** (the application answers, even if it wants a login). Backend certificates are not verified. In *TCP* mode, it only checks that the port accepts connections. Configurations without `proxy_pass` (such as an nginx status page) have no backend and are never counted as KO.

**Traffic.** The home page reads each host's `access.log` (nginx *combined* format, as written by the generated configurations) and shows the requests of the last 24 hours. Only the end of each file is read, and the result is cached for a minute.

**Alerts.** When enabled, a background check runs every *N* minutes (5 by default) and posts to the webhook:

- a backend is **down** after *N* failed checks in a row (2 by default), once;
- it is **back up** (can be turned off);
- a certificate gets under the warning delay (14 days by default), then again at 7 days, 1 day and on expiry.

Supported webhooks: Discord and Slack incoming webhooks, ntfy topic URLs (e.g. `https://ntfy.sh/my-topic`), and *generic JSON* (`{"title", "events", "text"}`). Use **Save & send test notification** to check the setup. Only one gunicorn worker runs the check at a time (file lock in the data volume).

## Authentication

### First run

Navigate to [https://localhost:8443](https://localhost:8443). You will be redirected to `/auth/setup` to create the first (admin) account.

The setup page asks for a setup token, so that nobody else who can reach the manager can claim the admin account first. The token is written to the web manager logs each time the setup page is opened:

```bash
docker logs web-manager 2>&1 | grep "setup token"
```

Alternatively, create the first account with the CLI (see below).

### Sessions and login protection

- Logins are tracked server side and last at most 30 days, even with "remember me" cookies.
- Logging out ends that session everywhere its cookies might have been copied to.
- Changing your password, or turning TOTP on or off, signs out all your other devices.
- Turning TOTP on asks for your current password, and each TOTP code can only be used once.
- After 10 failed password attempts from the same IP within 15 minutes, further logins from that IP are refused until the window ends. Other IPs are not affected, so nobody can lock you out of your account.

After upgrading from a version without server-side sessions, everyone has to log in once more.

### Single sign-on (OpenID Connect)

The manager can sign users in through an OpenID Connect provider such as Authentik, Keycloak, Authelia or Zitadel. It uses the authorization code flow with PKCE; the ID token's signature, issuer, audience, expiry and nonce are checked against the provider's published keys.

SSO is turned on by setting `OIDC_ISSUER` and `OIDC_CLIENT_ID` on the `web-manager` service:

| Variable | Default | Description |
| --- | --- | --- |
| `OIDC_ISSUER` | | Issuer URL. `<issuer>/.well-known/openid-configuration` must serve the provider's discovery document. |
| `OIDC_CLIENT_ID` | | Client ID given by the provider |
| `OIDC_CLIENT_SECRET` | | Client secret (leave empty for a public client) |
| `OIDC_PROVIDER_NAME` | `SSO` | Name on the "Sign in with ..." button |
| `OIDC_SCOPES` | `openid profile email` | Scopes requested |
| `OIDC_USERNAME_CLAIM` | `preferred_username` | Claim used as the manager username |
| `OIDC_GROUPS_CLAIM` | `groups` | Claim listing the user's groups |
| `OIDC_ADMIN_GROUPS` | | Comma-separated groups whose members are admins |
| `OIDC_VIEWER_GROUPS` | | Comma-separated groups whose members are read-only |
| `OIDC_DEFAULT_ROLE` | `viewer` | Role of new SSO accounts when no group list is set |
| `OIDC_LINK_LOCAL_USERS` | `false` | Let an SSO login take over the local account with the same username |
| `OIDC_DISABLE_PASSWORD_LOGIN` | `false` | Hide the password form: only SSO can sign in |
| `OIDC_REDIRECT_URI` | *(computed)* | Override the callback URL, if the computed one is wrong |

The callback URL to register at the provider is `https://<manager address>/auth/oidc/callback`, for example `https://rp.example.com/auth/oidc/callback` or `https://192.168.1.10:8443/auth/oidc/callback`.

**Roles.** When `OIDC_ADMIN_GROUPS` or `OIDC_VIEWER_GROUPS` is set, only members of those groups can sign in, and their role is updated from their groups at each login (admin wins when both match; the last admin is never demoted). When neither is set, everyone the provider lets through can sign in: new accounts get `OIDC_DEFAULT_ROLE`, and admins change roles from the **Users** page as usual.

**Accounts.** The first SSO login creates a manager account, linked to the provider's user ID (`sub`), so renaming the user at the provider does not create a new account. SSO accounts have no local password, and the local TOTP step does not apply: the provider handles passwords and MFA. If a local account already has the same username, the login is refused, unless `OIDC_LINK_LOCAL_USERS=true`, in which case the local account is linked to the SSO identity and keeps its password. Deleting an SSO account from the **Users** page signs it out; it is created again at its next SSO login, so remove access at the provider (or with groups) instead.

**First run.** With SSO on and no account yet, the login page shows the SSO button and a link to the setup page. With `OIDC_ADMIN_GROUPS` set, the first admin can simply sign in with SSO. Otherwise, the first SSO user is read-only; make them an admin with `docker exec -it web-manager python manage_users.py role <username> admin`.

**Locked out?** Unset `OIDC_DISABLE_PASSWORD_LOGIN` and restart the container to bring back the password form, and use the CLI below to set a password or role.

If the provider uses a certificate from a private CA, mount the CA file in the container and point `REQUESTS_CA_BUNDLE` at it.

#### Example: Authentik

1. In Authentik, create an **OAuth2/OpenID Provider**: client type *Confidential*, redirect URI `https://rp.example.com/auth/oidc/callback` (strict), signing key: any certificate (RS256). The default `openid`, `profile` and `email` scope mappings send the username and groups.
2. Create an **Application** using this provider, with slug `reverse-proxy-manager`. Bind groups or policies to it to choose who can sign in.
3. Configure the web manager:

```yaml
  web-manager:
    environment:
      - OIDC_PROVIDER_NAME=Authentik
      - OIDC_ISSUER=https://auth.example.com/application/o/reverse-proxy-manager/
      - OIDC_CLIENT_ID=<client ID>
      - OIDC_CLIENT_SECRET=<client secret>
      - OIDC_ADMIN_GROUPS=authentik Admins
      - OIDC_VIEWER_GROUPS=rpm-viewers
```

### User management — web UI

The **Users** page (navbar link) lists all accounts. Admins can add and delete users and change their role:

| Role | Can |
| --- | --- |
| **Admin** | Everything. |
| **Read-only** | See the home page, the services list, their details and access logs. Cannot create, edit, enable/disable, delete or clone services, request certificates, download or restore backups, or open the Monitoring, Users and Activity pages. |

The first user is an admin, and users created by older versions keep full access as admins. There is always at least one admin: you cannot change your own role or delete yourself, and the CLI refuses to demote or delete the last admin. A role change applies on the user's next page load.

Each user can manage their own password and TOTP settings from the **Settings** dropdown in the top-right of the navbar.

### Activity

The **Activity** page (admins only) lists who did what and when, with the client IP: logins and failed logins, password and 2FA changes, user and role changes, created / edited / deleted / enabled / disabled services, Let's Encrypt requests and results, backups, restores and monitoring settings changes. Entries are kept for one year and can be filtered by user, IP, action or service.

### User management — CLI

Run commands inside the container:

```bash
docker exec -it web-manager python manage_users.py <command>
```

| Command | Description |
| --- | --- |
| `list` | List all users |
| `add <username> [admin\|viewer]` | Create a new user (prompts for password); admin by default |
| `role <username> admin\|viewer` | Change a user's role (`viewer` = read-only) |
| `passwd <username>` | Change a user's password |
| `delete <username>` | Delete a user |
| `reset-totp <username>` | Disable TOTP for a user |

Example:

```bash
docker exec -it web-manager python manage_users.py add alice
docker exec -it web-manager python manage_users.py list
docker exec -it web-manager python manage_users.py reset-totp alice
```

## Testing

Two test suites cover the project:

| Suite | Location | What it checks |
| --- | --- | --- |
| Web manager unit tests | `web-manager/tests/` | Configuration management (create, edit, enable/disable, delete, certificates, backup/restore, the disabled-domains file), authentication (setup, login, TOTP, single sign-on, user management) and the `/manager` pages. Runs with pytest against temporary folders and a temporary database; nothing under `/app` or `/etc/nginx` is touched. |
| Reverse proxy routing tests | `reverse-proxy/tests/test_routing.sh` | Builds the reverse-proxy image, starts it with an enabled, a disabled and an unknown domain, and checks the healthcheck, the 503 page and which certificate each domain serves. Requires Docker. |

### Running the tests locally

Set up a virtual environment once:

```bash
cd web-manager
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt pytest
```

Then, from `web-manager/`:

```bash
.venv/bin/pytest                                  # all unit tests
.venv/bin/pytest tests/test_auth.py               # one file
.venv/bin/pytest tests/test_manager.py::test_get_cert_expiry   # one test
.venv/bin/pytest -k unavailable                   # tests whose name matches
```

Add `-v` to list each test, or `-x` to stop at the first failure.

The routing tests run from the repository root:

```bash
./reverse-proxy/tests/test_routing.sh
```

### Continuous integration

The **Tests** workflow (`.github/workflows/tests.yml`) runs both suites with GitHub Actions:

- on every push to any branch
- on every pull request (results appear as checks on the PR)
- manually: **Actions** → **Tests** → **Run workflow**, or `gh workflow run tests.yml`

Results are in the repository's **Actions** tab; open a run, then a job, to see each test's output.

## Releasing

Docker images are published automatically via GitHub Actions when a tag matching `v*` is pushed:

```bash
git tag v1.0.0
git push origin v1.0.0
```

The workflow first runs the test suites; if any test fails, nothing is published. It then builds and pushes `ghcr.io/clubnix/rpm-rp` and `ghcr.io/clubnix/rpm-web` with the tag and `latest`.

## License

This project is licensed under the GNU General Public License v3.0 — see the [LICENSE](LICENSE) file for details.
