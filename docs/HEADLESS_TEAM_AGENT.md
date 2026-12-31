# Headless Always-On Team Agent Guide (`systemd` & Docker `:ro`)

[English](HEADLESS_TEAM_AGENT.md) · [简体中文](HEADLESS_TEAM_AGENT.zh-CN.md)

When a team shares a KB-RAG vault, running `kb-rag-agent` on a founder's or analyst's personal laptop means teammates lose access whenever that laptop closes its lid or sleeps. Running `kb-rag-agent` headlessly on a dedicated **Linux VM / server (`systemd`)** or **NAS / container host (Docker Compose `:ro`)** keeps the shared vault queryable **24/7** while preserving KB-RAG's **0-byte server note-body storage** guarantee.

> **Two quick reminders before you deploy:**
> - **Outbound-only (zero open ports):** `kb-rag-agent` initiates an outbound HTTPS/SSE tunnel on port `443` to your hosted (`https://kb-rag.syzroy.com`) or self-hosted KB-RAG server. No inbound firewall holes, public IP, or router port forwarding is needed.
> - **Honest at-rest vs. in-transit boundary:** Your files stay on your host's disk (`0 B` of vault files, attachment blobs, or LLM API keys are persisted on the KB-RAG server). During active Web Workspace Q&A, only the narrow matched excerpts traverse TLS 1.3 in ephemeral server RAM to answer and verify citations (see [THREAT_MODEL.md](../THREAT_MODEL.md)). For zero third-party transit, pair this daemon with a self-hosted KB-RAG server or use offline `kb-rag-agent mcp`.

---

## 1. Linux VM / Server Deployment (`systemd`)

Use this path for any Ubuntu, Debian, Rocky, AlmaLinux, or Arch server/VM. Every command and environment variable below is verified against **`kb-rag-agent v0.12.7`**.

### Step 1: Install and verify the pinned `v0.12.7` binary

Pin a release tag on team servers instead of tracking `latest` blindly:

```bash
# Option A: Official zero-quarantine installer (verifies SHA256SUMS.txt automatically)
curl -fsSL https://raw.githubusercontent.com/knowledge-base-rag/kb-rag-agent/v0.12.7/packaging/unix/install.sh \
  | sudo bash -s -- --version v0.12.7 --install-dir /usr/local/bin --no-setup

# Verify installed version
/usr/local/bin/kb-rag-agent --version
```

If your security policy requires manual archive + **SLSA v1 build provenance** verification before installation:

```bash
TAG="v0.12.7"
ARCH="linux-x86_64"   # use linux-aarch64 on ARM64 VMs
ARCHIVE="kb-rag-agent-${ARCH}.tar.gz"
BASE="https://github.com/knowledge-base-rag/kb-rag-agent/releases/download/${TAG}"

curl -fsSLO "${BASE}/${ARCHIVE}"
curl -fsSLO "${BASE}/SHA256SUMS.txt"
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify "${ARCHIVE}" --repo knowledge-base-rag/kb-rag-agent

tar -xzf "${ARCHIVE}" kb-rag-agent
sudo install -o root -g root -m 0755 kb-rag-agent /usr/local/bin/kb-rag-agent
```

### Step 2: Create a least-privilege user and read-only vault path

Create a dedicated system account with no interactive shell and a private state directory (`/var/lib/kb-rag-agent`, mode `0700`):

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin kb-rag-agent
sudo install -d -o kb-rag-agent -g kb-rag-agent -m 0700 /var/lib/kb-rag-agent
```

Make your shared vault available at `/srv/vault` (for example via a read-only NFS/SMB mount, a Git mirror pulled by a separate sync timer, Syncthing, or a read-only bind mount) and grant `kb-rag-agent` **read-only** traversal/file permissions (`r-x` on directories, `r--` on files — no write bit):

```bash
# Example if synced by another owner/group into /srv/vault:
sudo setfacl -R -m u:kb-rag-agent:rX /srv/vault
sudo setfacl -R -d -m u:kb-rag-agent:rX /srv/vault
```

### Step 3: Create the `0600` environment file (`/etc/kb-rag-agent/agent.env`)

Mint a one-time `kbr_live_...` agent token in your KB-RAG workspace (**Connect device** or `/vaults/{id}/health`) and store it in a `0600` file owned by `root:root` (systemd reads `EnvironmentFile=` before dropping privileges to `User=kb-rag-agent`):

```bash
sudo install -d -o root -g root -m 0755 /etc/kb-rag-agent
sudo tee /etc/kb-rag-agent/agent.env >/dev/null <<'EOF'
KB_RAG_SERVER=https://kb-rag.syzroy.com
KB_RAG_TOKEN=kbr_live_replace_with_one_time_token
KB_RAG_VAULT_PATH=/srv/vault
KB_RAG_HEARTBEAT_SECS=30
RUST_LOG=info

# Optional: Verified-only PDF/DOCX auto-indexing (default is strict `quarantine`)
# KB_RAG_INGEST_MODE=auto-verified-only

# Optional: Local Agent LLM Relay (keys & LAN URLs never leave this host)
# Example 1 — LAN/local Ollama or vLLM:
# KB_RAG_AGENT_LLM_PROVIDER=ollama
# KB_RAG_AGENT_LLM_BASE_URL=http://127.0.0.1:11434/v1
# KB_RAG_AGENT_LLM_MODEL=qwen2.5:14b
#
# Example 2 — Zero Data Retention (ZDR) cloud preset (`bailian-intl`, `tencent-tokenhub`,
# `openrouter`, or `fireworks`; standard API presets like `deepseek`/`openai` also work):
# KB_RAG_AGENT_LLM_PROVIDER=bailian-intl
# KB_RAG_AGENT_LLM_MODEL=qwen-flash
# KB_RAG_AGENT_LLM_API_KEY=sk-replace-me
EOF

sudo chown root:root /etc/kb-rag-agent/agent.env
sudo chmod 0600 /etc/kb-rag-agent/agent.env
```

> **Multiple vault folders?** Remove `KB_RAG_VAULT_PATH` from `/etc/kb-rag-agent/agent.env` (it takes precedence over `config.json` mounts), then either pass repeatable `--vault name=/path` flags in `ExecStart` (for example `ExecStart=/usr/local/bin/kb-rag-agent run --no-auto-update --vault handbooks=/srv/vault/handbooks --vault rfcs=/srv/vault/rfcs`) or store multi-mount / `configure-llm` settings in a `0600` `config.json` at `/var/lib/kb-rag-agent/config/kb-rag-agent/config.json` (owned by `kb-rag-agent:kb-rag-agent`). In either case, replace `ReadOnlyPaths=/srv/vault` in the unit file with your exact mount directories (systemd exits with `226/NAMESPACE` if any listed path does not exist).

### Step 4: Install and start the hardened reference systemd unit

Use the hardened reference unit shipped in [`packaging/unix/kb-rag-agent.service`](../packaging/unix/kb-rag-agent.service):

```bash
sudo curl -fsSL \
  https://raw.githubusercontent.com/knowledge-base-rag/kb-rag-agent/v0.12.7/packaging/unix/kb-rag-agent.service \
  -o /etc/systemd/system/kb-rag-agent.service

sudo systemd-analyze verify /etc/systemd/system/kb-rag-agent.service
sudo systemctl daemon-reload
sudo systemctl enable --now kb-rag-agent.service
```

Key sandboxing directives enforced by the unit:

| Directive | What it guarantees |
| --- | --- |
| `User=kb-rag-agent` / `Group=kb-rag-agent` | Runs without root privileges or login shell. |
| `ProtectSystem=strict` & `ProtectHome=read-only` | Entire OS filesystem is mounted read-only except explicit writable paths. |
| `ReadOnlyPaths=/srv/vault` | Kernel enforces that `kb-rag-agent` cannot modify, delete, or write `_staging/` drafts inside the vault. |
| `ReadWritePaths=/var/lib/kb-rag-agent` | Confines optional ingest/vector caches (`XDG_CACHE_HOME`) and optional `config.json` (`XDG_CONFIG_HOME`) to a single `0700` state directory. |
| `NoNewPrivileges=true` & `PrivateTmp=true` | Blocks privilege escalation and isolates `/tmp`. |
| `Restart=on-failure` & `RestartSec=5s` | Automatically recovers from transient crashes or network resets without tight restart loops. |

### Step 5: Verify health and monitor logs

Check the live systemd service, stream structured logs, and run the one-shot zero-content `kb-rag-agent status` CLI as the service user to verify that `kb-rag-agent` sees every expected note:

```bash
# 1. Service state and uptime
sudo systemctl status kb-rag-agent.service

# 2. Live structured logs (connection, heartbeats, index refreshes)
sudo journalctl -u kb-rag-agent.service -f

# 3. One-shot zero-content vault check as the least-privilege service user
sudo -u kb-rag-agent /usr/local/bin/kb-rag-agent status --vault /srv/vault --json
```

> **Note:** `kb-rag-agent service status` / `service logs` manage per-user zero-sudo desktop services (`systemd --user`, `launchd`, Windows Task Scheduler). For a system-wide `/etc/systemd/system/kb-rag-agent.service` daemon, use `systemctl status`, `journalctl -u kb-rag-agent`, and `kb-rag-agent status --vault ...`.

### Step 6: Pinned releases & opt-in update posture

In `kb-rag-agent v0.12.2+`, **idle background auto-update is OFF by default** (`--auto-update` is opt-in only). The reference systemd unit additionally passes `--no-auto-update` because `/usr/local/bin` is mounted read-only under `ProtectSystem=strict`. To upgrade on your own maintenance window:

```bash
# Replace v0.12.7 with the new release tag, verify checksum/provenance, and restart
curl -fsSL https://raw.githubusercontent.com/knowledge-base-rag/kb-rag-agent/v0.12.7/packaging/unix/install.sh \
  | sudo bash -s -- --version v0.12.7 --install-dir /usr/local/bin --no-setup
sudo systemctl restart kb-rag-agent.service
```

---

## 2. NAS (Synology / TrueNAS / Unraid) & Docker Compose (`:ro`)

Multi-architecture images (`linux/amd64` and `linux/arm64`) are published to GHCR at **`ghcr.io/knowledge-base-rag/kb-rag-agent:v0.12.7`**. The container runs as non-root UID/GID `10001` (`kbrag`), sets `KB_RAG_IN_DOCKER=1` (disabling in-place self-update), and includes a built-in `HEALTHCHECK`.

### Step 1: Verify the container image provenance (optional, recommended)

```bash
gh attestation verify oci://ghcr.io/knowledge-base-rag/kb-rag-agent:v0.12.7 \
  --repo knowledge-base-rag/kb-rag-agent
```

### Step 2: Create a `0600` `.env` file alongside `docker-compose.yml`

Never hardcode `KB_RAG_TOKEN` or LLM keys inside version-controlled YAML:

```bash
cat > .env <<'EOF'
KB_RAG_SERVER=https://kb-rag.syzroy.com
KB_RAG_TOKEN=kbr_live_replace_with_one_time_token
VAULT_HOST_PATH=/volume1/team-vault
# Optional: LAN Ollama / vLLM Local Agent LLM Relay (no cloud LLM egress)
# KB_RAG_AGENT_LLM_PROVIDER=ollama
# KB_RAG_AGENT_LLM_BASE_URL=http://192.168.1.50:11434/v1
# KB_RAG_AGENT_LLM_MODEL=qwen2.5:14b
EOF
chmod 0600 .env
```

### Step 3: Deploy hardened read-only `docker-compose.yml`

This expands on [`packaging/docker/docker-compose.agent.yml`](../packaging/docker/docker-compose.agent.yml) with a pinned release tag and optional LAN Ollama/vLLM relay:

```yaml
services:
  kb-rag-agent:
    image: ghcr.io/knowledge-base-rag/kb-rag-agent:v0.12.7
    container_name: kb-rag-agent
    restart: unless-stopped
    # Uncomment if your NAS share requires a specific read-only UID:GID
    # (e.g. Synology DSM: "1026:100", Unraid: "99:100").
    # user: "1026:100"
    environment:
      KB_RAG_SERVER: ${KB_RAG_SERVER:-https://kb-rag.syzroy.com}
      KB_RAG_TOKEN: ${KB_RAG_TOKEN:?set KB_RAG_TOKEN in .env}
      KB_RAG_VAULT_PATH: /vault
      KB_RAG_HEARTBEAT_SECS: "30"
      RUST_LOG: info
      # Optional: Local Agent LLM Relay to a LAN Ollama / vLLM host
      # (Private LAN IPs are allowed on the agent; metadata IPs remain blocked.
      # Neither LAN URLs nor API keys are ever sent to the KB-RAG server.)
      # KB_RAG_AGENT_LLM_PROVIDER: ${KB_RAG_AGENT_LLM_PROVIDER:-ollama}
      # KB_RAG_AGENT_LLM_BASE_URL: ${KB_RAG_AGENT_LLM_BASE_URL:-http://192.168.1.50:11434/v1}
      # KB_RAG_AGENT_LLM_MODEL: ${KB_RAG_AGENT_LLM_MODEL:-qwen2.5:14b}
      # Optional: if using `KB_RAG_INGEST_MODE=auto-verified-only` or local
      # embeddings with `read_only: true`, point cache to /tmp or a cache volume:
      # XDG_CACHE_HOME: /tmp/kb-rag-cache
    volumes:
      - ${VAULT_HOST_PATH:?set VAULT_HOST_PATH in .env}:/vault:ro
    read_only: true
    tmpfs:
      - /tmp
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
```

Start and verify:

```bash
docker compose up -d
docker compose ps
docker compose logs -f kb-rag-agent

# Verify indexed note count inside the read-only container (zero-content JSON)
docker compose exec kb-rag-agent kb-rag-agent status --vault /vault --json
```

### NAS Path & Permission Cheat Sheet

| Platform | Typical Host Vault Path | Permission Notes |
| --- | --- | --- |
| **Synology DSM** (Container Manager) | `/volume1/team-vault:/vault:ro` | Create a read-only shared folder or DSM user with **Read only** share ACL, then set `user: "<UID>:<GID>"` (find via `id <user>` over SSH). |
| **TrueNAS SCALE** | `/mnt/tank/team-vault:/vault:ro` | Grant read-only dataset ACL to UID `10001` (or set `user:` to a dedicated read-only user/group). |
| **Unraid** | `/mnt/user/team-vault:/vault:ro` | Default share ownership is typically `99:100` (`nobody:users`); set `user: "99:100"` if UID `10001` cannot read the share. |

> **Connecting to Ollama on the same Docker host?** On Linux Docker Engine, either bind Ollama to your LAN/Docker bridge IP (e.g., `http://192.168.1.50:11434/v1`) or add `extra_hosts: ["host.docker.internal:host-gateway"]` and set `KB_RAG_AGENT_LLM_BASE_URL=http://host.docker.internal:11434/v1`.

---

## 3. Team Security Checklist

Use this checklist before inviting teammates into a shared vault:

- [ ] **Dedicated always-on host, not a personal laptop:** Run the shared vault daemon on an isolated VM or NAS that stores *only* the intended team folder. Never mount a personal home directory (`$HOME`) or laptop folder containing private notes, `.env` files, or SSH keys.
- [ ] **OS-level read-only vault mount (`:ro` / `ReadOnlyPaths=`):** Enforce read-only access at the OS/container layer in addition to `kb-rag-agent`'s built-in live-note read-only invariant, hardcoded credential blocker (`.env*`, `*.key`, `*.pem`, `id_rsa*`, `*credentials*`, `*secret*`, `*.db`), and `.kb-rag-ignore` exclusions.
- [ ] **Strict `0600` secret permissions:** Protect `/etc/kb-rag-agent/agent.env`, Docker `.env`, and any optional `config.json` with mode `0600`, and keep them out of Git repositories and shared backups.
- [ ] **Zero-downtime token rotation & instant revocation via `/vaults/{id}/health`:**
  1. Open **`/vaults/{id}/health`** in your KB-RAG workspace (vault owner/admin) and mint a new one-time `kbr_live_...` token.
  2. Update `KB_RAG_TOKEN` in `/etc/kb-rag-agent/agent.env` or Docker `.env` and restart the daemon (`systemctl restart kb-rag-agent` or `docker compose up -d`).
  3. Confirm the new agent reports **Online** on `/vaults/{id}/health`, then click **Revoke** on the superseded or compromised agent entry immediately.
- [ ] **Pinned versions & controlled upgrades:** Keep `--auto-update` off (default) on team hosts; upgrade on a scheduled maintenance window after verifying `SHA256SUMS.txt` and `gh attestation verify`.
- [ ] **Clear sync ownership:** Keep vault editing/syncing (Git pull timer, Syncthing, Obsidian Sync, or NAS SMB write permissions for editors) in a separate OS user/process from the read-only `kb-rag-agent` reader.
- [ ] **Verify the `0 B` server note-body guarantee & data boundary:** Remember that the KB-RAG server stores **0 bytes** of your vault files, attachment blobs, or LLM API keys on disk or in Postgres. In hosted Web Workspace mode, matched excerpts pass through ephemeral TLS 1.3 server RAM during active queries and saved Q&A conversations live under per-user Postgres 17 RLS (or zero saved history in Ephemeral Q&A mode). If your team policy forbids any third-party RAM transit, deploy a self-hosted KB-RAG server or run `kb-rag-agent mcp` locally.
