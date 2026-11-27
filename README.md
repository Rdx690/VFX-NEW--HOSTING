# SOURAJITVFX HOSTING

A lightweight Flask control panel for running trusted Python and Node.js projects from ZIP uploads. The UI is a responsive iOS-inspired liquid-glass dashboard. The Docker image bundles Node.js 22, Python 3, and npm; the root `render.yaml` configures a Render Blueprint deployment.

## Included features

- Upload ZIP archives, validate Python/JavaScript syntax, and detect Python or Node.js apps.
- Install Python `requirements.txt` in a per-project virtual environment; install npm dependencies from `package.json`.
- Start Python entry points and Node entry points, including `npm start` and a safe in-project `package.json` `main` path.
- Start, stop, restart, inspect logs, edit project files, download project archives, generate public control links, and configure restart/auto-on behavior.
- Health endpoint at `GET /health`.
- Shared Dockerfile for Render, Railway, Koyeb, or any Docker-compatible host.

## Run locally

Use Python 3.11+ and install Node.js/npm if you want to run uploaded Node projects on your local host.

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

Open `http://localhost:8000`. The first email/password login creates a user account. Administrator access is at `/admin`; it is disabled unless `ADMIN_PASS` is set. Never use the previous archive's default administrator password.

## Project ZIP format

ZIP the project files at the archive root, rather than wrapping everything in an extra folder.

- **Python:** include one of `main.py`, `bot.py`, `app.py`, `run.py`, or `start.py`. Add `requirements.txt` when dependencies are needed.
- **Node.js:** include a recognized entry such as `index.js`, `server.js`, `bot.js`, `app.js`, or `main.js`; or a `package.json` with a `scripts.start` command or an in-project `main` file. `package.json` dependencies are installed with `npm install`.

The host runs uploaded code as child processes inside the panel's own container. It is not an isolated app-per-container deployment service.

## Deploy the panel

Push this folder to a Git repository, then connect that repository to your preferred host. Each platform should build from the root `Dockerfile`.

### Render

The included `render.yaml` is a Blueprint for a Docker web service. It provisions a health check at `/health`, generates `SECRET_KEY` and `ADMIN_PASS`, and attaches a 1 GB persistent disk at `/var/data`. The app database, uploaded projects, logs, and Python virtual environments are stored under `DATA_DIR`.

Create a Blueprint from the repository and inspect the generated `ADMIN_PASS` value in the service environment settings before signing in at `/admin`. Keep the attached disk enabled; without persistent storage the accounts, projects, logs, and installed environments can be lost when the service is replaced.

### Railway

Create a project from the repository. Railway detects the root `Dockerfile` and builds the container. Add a persistent volume mounted at `/data`, set `DATA_DIR=/data`, and set `RAILWAY_RUN_UID=0` so the startup helper can grant the app's unprivileged runtime user access to the mounted volume. Set `SECRET_KEY` to a long random value and `ADMIN_PASS` to a strong administrator password in service variables. The container reads `PORT` from the platform, with 8000 as its fallback. Configure `/health` as the deployment health check if you enable one.

### Koyeb

Create a Web Service from the repository and select the Dockerfile builder. Expose port `8000` as public HTTP and configure `SECRET_KEY`, `ADMIN_PASS`, and `DATA_DIR` as service environment variables. Configure an HTTP health check for `/health`. Attach persistent storage at the path used by `DATA_DIR` if available for the service plan; otherwise treat the local filesystem as temporary and keep backups elsewhere. Koyeb provides the `PORT` environment variable for web services, and this app honors it.

## Important security and scaling limits

This is a small personal/trusted-user host panel, **not a secure public multi-tenant platform**. Uploaded programs execute with the same operating-system user and filesystem access as the panel process. A hostile uploaded project could read or modify panel data, consume resources, or interfere with other projects. Do not expose user registration or public uploads to untrusted users without adding real OS/container isolation, resource limits, and a separate authorization/security review.

The app stores its JSON database and projects on local disk. Run one service instance unless you replace this with shared durable storage and a concurrency-safe database. Scale-to-zero or ephemeral container filesystems can also stop child processes and discard unpersisted state. Keep `SECRET_KEY` stable across restarts so sessions remain valid.

## Provider references

- Render [Blueprint YAML reference](https://render.com/docs/blueprint-spec) and [health checks](https://render.com/docs/health-checks).
- Railway [Dockerfile builds](https://docs.railway.com/builds/dockerfiles) and [volumes](https://docs.railway.com/guides/volumes).
- Koyeb [deploy from Git](https://www.koyeb.com/docs/build-and-deploy/deploy-with-git), [expose a service](https://www.koyeb.com/docs/build-and-deploy/exposing-your-service), and [health checks](https://www.koyeb.com/docs/run-and-scale/health-checks).
