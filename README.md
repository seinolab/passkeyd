# passkeyd

Passkey authentication for web apps that use HTTP Basic Auth.

`passkeyd` is a WebAuthn gateway for applications that do not implement passkeys themselves. It runs behind nginx on a Unix socket. An administrator issues a short-lived registration token, and users sign in by selecting a passkey in their browser.

`passkeyd` supports three modes.

| Mode | Where it fits | What happens after sign-in |
| --- | --- | --- |
| `auth-only` | Apps such as Trac that expose a login endpoint over FastCGI | Sends the verified username as `REMOTE_USER`. The application manages authorization and its own session. |
| `with-session` | Apps such as Monit that serve HTTP over a Unix socket | Creates a `passkeyd` session and proxies authenticated requests to the application with a `Remote-User` header. |
| `static-files` | Private documents or a static site | Creates a `passkeyd` session and serves files from a local directory. |

## Build

Build on a Unix system with Rust and Cargo. SQLite is required and linked dynamically. Use SQLite 3.41.0 or later. Linux builds require the SQLite and OpenSSL development libraries. The macOS build uses vendored OpenSSL.

```sh
cargo build --release --locked
cargo test --locked
```

## Install

Run these commands from the repository root on the Linux host. This example uses a system account named `passkeyd` and gives the nginx workers access to its Unix sockets through the `passkeyd` group.

```sh
sudo install -d /usr/local/bin /usr/local/lib/systemd/system /usr/local/share/passkeyd/htdocs
sudo install -m 0755 target/release/passkeyd /usr/local/bin/passkeyd
sudo install -m 0644 passkeyd@.service passkeyd@.socket /usr/local/lib/systemd/system/
sudo cp -R htdocs/. /usr/local/share/passkeyd/htdocs/

sudo useradd -r -U -M -s /usr/sbin/nologin passkeyd
sudo usermod -aG passkeyd nginx
```

For this account layout, set `User=passkeyd` and `Group=passkeyd` in the installed template or a systemd drop-in. Set the configuration path in `ExecStart` to match where you place the TOML files, for example `/etc/passkeyd/%i.toml`. Run `sudo systemctl daemon-reload` after editing the unit and restart nginx to apply its new group membership.

## Configure and run

Start with one of the example configurations for [Trac](examples/trac.toml), [Monit](examples/monit.toml), or [static files](examples/static.toml). The configuration file can live anywhere the service account can read it. Use separate socket and database paths for each instance.

For systemd socket activation, set `auth_sock` to match `ListenStream` in the
socket unit. The template uses `/run/passkeyd/%i/auth.sock`. Keep the nginx
upstream pointed at the same path.

When switching an existing instance, disable and stop its old service
before replacing the units. Remove any leftover socket file from that stopped
instance before starting its socket unit.

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now passkeyd@trac.socket passkeyd@monit.socket
```

systemd keeps the sockets listening. The first connection starts the matching
service. After `idle_timeout` seconds without a request, passkeyd stops accepting
connections and lets in-flight requests finish before exiting. The next
connection starts it again. Sessions remain in SQLite.

For standalone use, run `passkeyd CONFIG` with a private or group-accessible
socket directory. It binds the socket specified by `auth_sock`.

| Setting | Description |
| --- | --- |
| `name` | Service name shown on the sign-in and registration pages and in WebAuthn registration. |
| `type` | `"auth-only"`, `"with-session"`, or `"static-files"`. |
| `origin` | Public HTTPS origin, such as `https://trac.example.com`. Include a nondefault port if needed. The hostname becomes the WebAuthn RP ID. |
| `auth_sock` | Absolute path of the Unix socket that nginx connects to. |
| `auth_db` | Absolute path of the SQLite database. Its parent directory must be private to the service account. |
| `app_sock` | In `auth-only`, an absolute template such as `/run/trac/{project}/trac.sock`, with `{project}` as a complete path component. In `with-session`, the absolute path of the upstream HTTP socket. |
| `app_root` | The absolute path of the protected document root in `static-files`. Keep it separate from `htdocs` and the database directory. Omit `app_sock` in this mode. |
| `htdocs` | Absolute path of the directory containing `login.html`, `register.html`, and optionally `assets/`. |
| `register_ttl` | Registration token lifetime in seconds. Defaults to 600. |
| `session_ttl` | Session lifetime for `with-session` and `static-files`, in seconds. Defaults to 28,800. In `auth-only`, the upstream application controls its session lifetime. |
| `idle_timeout` | Inactivity timeout for socket activation, in positive seconds. Defaults to 300. |

```sh
passkeyd /etc/passkeyd/trac.toml
```

For systemd, use the [template unit](examples/passkeyd@.service) and update its executable path, configuration path, users, and groups. For example, an `ExecStart` argument of `/etc/passkeyd/%i.toml` lets `passkeyd@trac.service` load `trac.toml` and `passkeyd@monit.service` load `monit.toml`. The example keeps each instance's runtime and state directories separate. For a static-files instance, clear `SupplementaryGroups=` in an instance drop-in if you use the template as written.

Use mode `0700` for the database directory. A socket directory with mode `0750` or `2750` gives the socket mode `0660` and the directory's group. This lets the nginx workers connect while the database stays private. Give the `passkeyd` service account access to the upstream socket when the selected mode requires one.

Each database is bound to its service name, mode, and origin. When reusing a database, use the same values in its configuration.

## Register a passkey

Run the CLI as the user and group configured for the running instance, and pass the same TOML file. The examples use `User=passkeyd` and `Group=passkeyd`. If your units use different accounts, substitute their configured values. Using the service account keeps newly created database files writable by the service.

```sh
sudo -u passkeyd -g passkeyd passkeyd issue /etc/passkeyd/trac.toml alice
```

Give the token to the intended user. They open the registration page, such as [https://example.com/auth/register](https://example.com/auth/register), enter the token, and register a passkey. A successful registration consumes the token. For Trac, use the exact application username that should be sent as `REMOTE_USER`.

In `with-session` and `static-files`, unauthenticated GET and HEAD requests with `Sec-Fetch-Mode: navigate` are redirected to `/auth/login`. Other unauthenticated GET and HEAD requests receive `401 Unauthorized`. After sign-in, the browser returns to the requested URL. Open `/auth/logout` and confirm to end the current browser session.

## Manage passkeys and sessions

Use the same service account and instance configuration for listing and revocation.

```sh
sudo -u passkeyd -g passkeyd passkeyd list /etc/passkeyd/monit.toml
sudo -u passkeyd -g passkeyd passkeyd list /etc/passkeyd/monit.toml alice
sudo -u passkeyd -g passkeyd passkeyd revoke /etc/passkeyd/monit.toml alice CREDENTIAL_ID
```

Omit the username to list every registered passkey in the instance, with its username.
Use the hexadecimal credential ID from the list. Registration timestamps are shown in UTC.
Passkeys enrolled before timestamps were recorded display `-`.

Revoking a passkey also ends sessions created with that passkey. Sessions created before
credential tracking are ended for the affected user because their passkey is unknown.
With `auth-only`, revoke existing sessions in the upstream application.

## Connect nginx

Put the proxy rules in the HTTPS server block for the configured origin. Use the socket path from `auth_sock`.

### Trac

This example assumes a multi-project Trac deployment with one systemd-activated FastCGI socket per project. For the setup behind this example, see [trac-systemd-fcgi](https://github.com/seinolab/trac-systemd-fcgi).

Route the login and authentication endpoints to `passkeyd`. Put these blocks before the general Trac project regex.

```nginx
location ~ ^/auth/(?:register|assets)(?:/|$) {
    proxy_pass http://unix:/run/passkeyd/trac/auth.sock;
}

location ~ ^/[A-Za-z0-9]+/login(?:/start)?$ {
    proxy_pass http://unix:/run/passkeyd/trac/auth.sock;
}
```

This example follows a Trac deployment with alphanumeric project names. Use the same project-name pattern as your Trac routing.

### HTTP apps and static files

On a dedicated host, send all requests to the instance. The example below uses the `auth_sock` of a Monit instance. Use the `auth_sock` from your HTTP app or static-files configuration.

```nginx
location / {
    auth_basic off;
    proxy_pass http://unix:/run/passkeyd/monit/auth.sock;
}
```

For Monit, configure its HTTP Unix socket to accept requests without upstream Basic Auth and restrict direct socket access to `passkeyd` and local administrators. Users enrolled on the Monit instance can use its management functions.

For static files, a request for `/reports/index.html` reads `reports/index.html` inside `app_root`. Directory URLs can use an `index.html` in that directory. Only GET and HEAD are served.

### Log successful sign-ins

On a successful sign-in, `passkeyd` returns the verified username in the
`X-Passkeyd-User` response header. This works for all three modes.

Add `passkey_user="$upstream_http_x_passkeyd_user"` to the existing nginx
`log_format` used by the site's `access_log`. In each location that proxies
login requests to `passkeyd`, hide the header from the browser.

```nginx
proxy_hide_header X-Passkeyd-User;
```

A successful sign-in adds a field such as `passkey_user="alice"` to the login
POST's access log entry. Ordinary page requests and failed sign-ins show `-`.

### Authentication Without Page Navigation

To initiate passkey authentication directly from the current Trac page without navigating to a separate authentication page, additional client-side integration is required on the Trac side.

[trac-passkeyd](https://github.com/seinolab/trac-passkeyd) is an example of such an integration. It intercepts Trac login links, initiates WebAuthn authentication using passkeyd, and submits the authentication assertion to passkeyd for verification.

This allows users to authenticate with a passkey without leaving the current page during the authentication process, while preserving Trac's native session management.

## Customize the pages

Edit the files under `htdocs` and restart the instance to reload the HTML. The `{{service}}` placeholder in `login.html` and `register.html` is replaced with the configured `name`. Put stylesheets and images in `htdocs/assets/`, and reference them with paths such as `/auth/assets/style.css`. Keep protected files under `app_root`.

To customize the sign-in failure page, put `error.html` in `htdocs`.
Use `{{message}}` for the public error message and `{{retry_url}}` as the retry link's `href`.
The built-in page is used when the file is absent. The response keeps its error status,
and detailed authentication failures are available in the service journal.

## Third-party licenses

Most Rust dependencies are licensed under MIT, Apache-2.0, or a choice of the two. The `webauthn-rs` family uses MPL-2.0. SQLite is in the public domain, and OpenSSL 3.x uses Apache-2.0. If you distribute a compiled binary, include the applicable third-party notices and tell recipients where they can obtain the corresponding MPL-covered dependency source. [Mozilla MPL 2.0 FAQ](https://www.mozilla.org/en-US/MPL/2.0/FAQ/#q8)
