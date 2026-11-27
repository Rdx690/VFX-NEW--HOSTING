# SOURAJITVFX HOSTING

A Flask control panel for running trusted Python and Node.js projects and previewing static HTML sites. The interface uses a responsive iOS-inspired liquid-glass style. The Docker image bundles Node.js 22, Python 3, and npm.

## Features

- Upload project ZIPs (up to 200 MB) and create static sites from a standalone `.html` or `.htm` file (up to 50 MB). A ZIP with one wrapper directory is flattened when its top level contains a recognized project entry.
- Upload individual files and nested assets through the project file manager. Files can be edited and deleted there; individual uploads are limited to 50 MB each.
- Detect Python entry points and install `requirements.txt` into a project virtual environment. Node projects support recognized JavaScript entries, `package.json` `main`, and `npm start`. Dependencies install with `npm ci` when a `package-lock.json` exists, otherwise `npm install`. A failed dependency installation prevents the app from starting and is shown in the project logs.
- Configure a per-project port and use the raw environment editor for `KEY=value` settings. The editor accepts comments and optional `export KEY=value`, performs no shell expansion, and reserves `PORT`, `HOST`, `BIND_HOST`, panel secrets, and several process-critical variables. Saved environment values take effect on the next start; restart a running process to apply changes.
- Start, stop, restart, validate, inspect logs, edit files, download project archives, and configure auto-on/auto-restart for supported process projects.
- Preview HTML projects after login and create public HTML site links. Public server-control links are bearer links: anyone who has the link can view logs and start or stop that process.
- Admin tools for user creation/deletion, password changes, VIP status, admin-owned projects, server start/stop/delete, project ports, concurrency limits, and Telegram bot/chat-ID configuration and test messages. Optional Telegram notifications cover account and project creation.
- Health endpoint at `GET /health`.

The Telegram integration calls the official Bot API `sendMessage` method over HTTPS and submits `chat_id` and `text` as JSON. See [Telegram Bot API](https://core.telegram.org/bots/api).

## Run locally

Use Python 3.11+ and install Node.js/npm if you want to run uploaded Node projects locally.

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export ADMIN_PASS="choose-a-long-admin-password"
export DATA_DIR="./data"
export PORT=8000
python app.py
```

Open `http://localhost:8000`. The first email/password sign-in creates an account; `/register` is also available. No user email is preconfigured. Administrator access is at `/admin` and is disabled unless `ADMIN_PASS` is set. Never use a weak or shared administrator password.

## Project ZIP format

Put project files at the archive root when possible. One outer wrapper folder is also accepted when it contains a recognizable entry at its top level.

- **Python:** include `main.py`, `bot.py`, `app.py`, `run.py`, or `start.py`. Add `requirements.txt` when dependencies are needed.
- **Node.js:** include `package.json` with a `scripts.start` command or a valid in-project `main` file, or include `index.js`, `server.js`, `bot.js`, `app.js`, or `main.js`. A start script is preferred. Listen on `0.0.0.0` and read the injected `PORT` environment variable, for example `server.listen(process.env.PORT || 3000, '0.0.0.0')`.
- **Static HTML:** upload an `.html` or `.htm` file. It is stored as `index.html`; add CSS, JavaScript, and images later with the file manager. Use relative asset paths.

If a Node app does not start, inspect its Logs first. Check that `package.json` is valid, the start script exists, required files are included, dependencies install successfully, and the server binds to `0.0.0.0` on `PORT`. The panel executes the package's `npm start` command when available.

The raw environment editor uses simple `KEY=value` lines. Values are passed to child processes without shell interpretation. It is not a `.env` file editor and does not override the port or host values managed by the panel.

## Project ports and public routing

A project's configured port is passed to its child process as `PORT`; the panel also sets `HOST=0.0.0.0` and `BIND_HOST=0.0.0.0`. The port is reserved in the panel's project settings to avoid assigning the same value to another project. The port setting does **not** add a reverse proxy, domain, or public route for that child process. Render forwards inbound web traffic to one public HTTP port per web service; Koyeb lets an operator configure exposed ports and routes separately. This panel does not configure those provider routes. The child app may listen inside the panel container without being independently reachable from the public internet. To publish it independently, configure provider routing manually where supported or deploy the app as its own provider service.

## Deploy the panel

Build this repository with its root `Dockerfile` on a Docker-compatible web-service plan. Persist `DATA_DIR` across restarts and keep `SECRET_KEY` stable. Use one service instance unless you replace the JSON store and local process management with shared, concurrency-safe services.

### Render

The included `render.yaml` is a Blueprint for a Docker web service. It configures `/health`, generates `SECRET_KEY` and `ADMIN_PASS`, and attaches a 1 GB persistent disk at `/var/data`. Inspect the generated `ADMIN_PASS` in the service environment settings before signing in at `/admin`. Keep the disk enabled so accounts, projects, logs, and Python virtual environments survive service replacement.

### Railway

Create a project from the repository and use the root Dockerfile. Add a persistent volume mounted at `/data`, set `DATA_DIR=/data`, and set `RAILWAY_RUN_UID=0` so the startup helper can grant the unprivileged runtime user access to the mounted volume. Set a long random `SECRET_KEY` and a strong `ADMIN_PASS`. Configure `/health` as the deployment health check if you enable one.

### Koyeb

Create a Web Service from the repository and select the Dockerfile builder. Configure `SECRET_KEY`, `ADMIN_PASS`, and `DATA_DIR`; set the public HTTP service port to the panel's configured `PORT` (8000 by default) and use `/health` for its HTTP health check. Attach persistent storage at the path used by `DATA_DIR` when available. Without it, treat local files as temporary and keep backups elsewhere.

Platform interfaces and plan capabilities can change. Confirm the service port, persistent-storage options, and health-check configuration in the provider dashboard when deploying.

## Important security and scaling limits

This is a small personal/trusted-user hosting panel, **not a secure public multi-tenant platform**. Uploaded programs execute as the same operating-system user as the panel and can read or modify files available to that user. A hostile project could access environment values or interfere with other projects, consume resources, or alter panel data. The environment editor is convenient configuration, not a secrets-isolation boundary. Do not expose registration or project uploads to untrusted users without real OS/container isolation, resource limits, and a separate security review.

The app stores its JSON database and projects on local disk. Run one service instance unless you replace the JSON store with a shared durable database and make process management concurrency-safe. Scale-to-zero or ephemeral container filesystems can stop child processes and discard unpersisted state. Keep `SECRET_KEY` stable across restarts so sessions remain valid. Treat public control links as secrets and revoke them by deleting/recreating the project share token if exposed.

## Provider references

- Render [Blueprint YAML](https://render.com/docs/blueprint-spec), [web-service port binding](https://render.com/docs/web-services#port-binding), [persistent disks](https://render.com/docs/disks), and [health checks](https://render.com/docs/health-checks).
- Railway [Dockerfile builds](https://docs.railway.com/builds/dockerfiles) and [volumes](https://docs.railway.com/volumes).
- Koyeb [deploy from Git](https://www.koyeb.com/docs/build-and-deploy/deploy-with-git), [expose a service](https://www.koyeb.com/docs/build-and-deploy/exposing-your-service), [environment variables](https://www.koyeb.com/docs/build-and-deploy/environment-variables), and [health checks](https://www.koyeb.com/docs/run-and-scale/health-checks).
- Telegram [Bot API](https://core.telegram.org/bots/api).
