# 无头常驻团队部署指南（`systemd` 与 Docker `:ro`）

[English](HEADLESS_TEAM_AGENT.md) · [简体中文](HEADLESS_TEAM_AGENT.zh-CN.md)

当团队共用一个 KB-RAG 知识库时，如果 `kb-rag-agent` 运行在某位成员的个人笔记本电脑上，电脑一合盖或休眠，全队都会立刻断连。将 `kb-rag-agent` 以无头常驻守护进程部署在专用的 **Linux 虚拟机 / 服务器（`systemd`）** 或 **NAS / 容器主机（Docker Compose `:ro`）** 上，即可让团队知识库 **7×24 小时在线可查**，同时保持 KB-RAG **服务端零字节（`0 B`）落盘存储笔记正文** 的核心安全保证。

> **部署前两项核心事实说明：**
> - **纯出站隧道（零入站端口）：** `kb-rag-agent` 仅向托管端（`https://kb-rag.syzroy.com`）或自建 KB-RAG 服务端发起 `443` 端口出站 HTTPS/SSE 连接，无需公网 IP、无需路由器端口映射，也无需开放入站防火墙端口。
> - **静态零存储与传输期边界：** 笔记文件始终留在你的主机磁盘上（KB-RAG 服务端数据库与磁盘对笔记正文、附件二进制和 LLM API Key 恒为 **`0 B` 持久化**）。在网页工作台发起问答时，仅被检索命中的极窄原文片段经 TLS 1.3 流经服务端**易失内存（RAM）**用于回答与引用核验（详见 [THREAT_MODEL.md](../THREAT_MODEL.md)）。若安全策略要求零第三方内存过境，请搭配自建 KB-RAG 服务端或使用纯离线 `kb-rag-agent mcp`。

---

## 1. Linux 虚拟机 / 服务器部署（`systemd`）

适用于 Ubuntu、Debian、Rocky Linux、AlmaLinux 或 Arch 等常见 Linux 发行版。以下所有命令、参数与环境变量均已对照 **`kb-rag-agent v0.12.7`** 实际二进制核实。

### 第 1 步：安装并核验固定版本 `v0.12.7` 二进制

团队服务器建议显式锁定版本号，而非盲目跟随 `latest`：

```bash
# 方式 A：官方安装脚本（自动核验 SHA256SUMS.txt 并仅安装二进制，不启动交互引导）
curl -fsSL https://raw.githubusercontent.com/knowledge-base-rag/kb-rag-agent/v0.12.7/packaging/unix/install.sh \
  | sudo bash -s -- --version v0.12.7 --install-dir /usr/local/bin --no-setup

# 确认已安装版本
/usr/local/bin/kb-rag-agent --version
```

若内部合规要求在安装前手动核验压缩包哈希与 **SLSA v1 构建溯源证明**：

```bash
TAG="v0.12.7"
ARCH="linux-x86_64"   # ARM64 主机请改为 linux-aarch64
ARCHIVE="kb-rag-agent-${ARCH}.tar.gz"
BASE="https://github.com/knowledge-base-rag/kb-rag-agent/releases/download/${TAG}"

curl -fsSLO "${BASE}/${ARCHIVE}"
curl -fsSLO "${BASE}/SHA256SUMS.txt"
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify "${ARCHIVE}" --repo knowledge-base-rag/kb-rag-agent

tar -xzf "${ARCHIVE}" kb-rag-agent
sudo install -o root -g root -m 0755 kb-rag-agent /usr/local/bin/kb-rag-agent
```

### 第 2 步：创建最小权限系统账号与只读知识库目录

创建无交互登录 Shell 的专用系统账号，以及 `0700` 权限的状态目录 `/var/lib/kb-rag-agent`：

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin kb-rag-agent
sudo install -d -o kb-rag-agent -g kb-rag-agent -m 0700 /var/lib/kb-rag-agent
```

将团队共享知识库挂载或同步到 `/srv/vault`（例如只读 NFS/SMB 挂载、由独立定时任务拉取的 Git 镜像、Syncthing 或只读 bind mount），仅向 `kb-rag-agent` 授予**只读**遍历与读取权限（目录 `r-x`、文件 `r--`，不给写权限）：

```bash
# 示例：当 /srv/vault 由其他同步进程维护时授予只读 ACL
sudo setfacl -R -m u:kb-rag-agent:rX /srv/vault
sudo setfacl -R -d -m u:kb-rag-agent:rX /srv/vault
```

### 第 3 步：创建 `0600` 权限的环境配置文件（`/etc/kb-rag-agent/agent.env`）

在 KB-RAG 工作台（**连接设备** 或 `/vaults/{id}/health`）签发一次性 `kbr_live_...` 代理令牌，并写入 `root:root` 拥有且权限为 `0600` 的环境文件（`systemd` 会在降权切换到 `User=kb-rag-agent` 之前以 root 读取 `EnvironmentFile=`）：

```bash
sudo install -d -o root -g root -m 0755 /etc/kb-rag-agent
sudo tee /etc/kb-rag-agent/agent.env >/dev/null <<'EOF'
KB_RAG_SERVER=https://kb-rag.syzroy.com
KB_RAG_TOKEN=kbr_live_replace_with_one_time_token
KB_RAG_VAULT_PATH=/srv/vault
KB_RAG_HEARTBEAT_SECS=30
RUST_LOG=info

# 可选：开启已核验 PDF/DOCX 自动索引（默认为严格隔离 `quarantine`）
# KB_RAG_INGEST_MODE=auto-verified-only

# 可选：本机 Agent LLM 中继（密钥与内网地址绝不离开本机）
# 示例 1 — 本机或局域网 Ollama / vLLM：
# KB_RAG_AGENT_LLM_PROVIDER=ollama
# KB_RAG_AGENT_LLM_BASE_URL=http://127.0.0.1:11434/v1
# KB_RAG_AGENT_LLM_MODEL=qwen2.5:14b
#
# 示例 2 — 无数据留存（ZDR）云端预设（`tencent-tokenhub`、`bailian-intl`、`openrouter`、`fireworks`；
# 也支持 `deepseek`、`bailian-cn`、`volcano-ark`、`glm` 等常规 API 预设）：
# KB_RAG_AGENT_LLM_PROVIDER=tencent-tokenhub
# KB_RAG_AGENT_LLM_MODEL=deepseek-flash
# KB_RAG_AGENT_LLM_API_KEY=sk-replace-me
EOF

sudo chown root:root /etc/kb-rag-agent/agent.env
sudo chmod 0600 /etc/kb-rag-agent/agent.env
```

> **需要挂载多个团队目录？** 请先从 `/etc/kb-rag-agent/agent.env` 中移除 `KB_RAG_VAULT_PATH`（该环境变量优先级高于 `config.json` 中的多挂载配置），再二选一：在 `ExecStart` 中重复传入 `--vault name=/path`（如 `ExecStart=/usr/local/bin/kb-rag-agent run --no-auto-update --vault handbooks=/srv/vault/handbooks --vault rfcs=/srv/vault/rfcs`），或将多挂载与 `configure-llm` 配置写入 `/var/lib/kb-rag-agent/config/kb-rag-agent/config.json`（`kb-rag-agent:kb-rag-agent`，权限 `0600`）。无论采用哪种方式，都请将服务单元中的 `ReadOnlyPaths=/srv/vault` 替换为实际存在的全部挂载目录（若 `ReadOnlyPaths=` 中包含不存在的路径，`systemd` 会以 `226/NAMESPACE` 启动失败）。

### 第 4 步：安装并启动加固版 `systemd` 服务单元

直接使用仓库内置的参考加固单元 [`packaging/unix/kb-rag-agent.service`](../packaging/unix/kb-rag-agent.service)：

```bash
sudo curl -fsSL \
  https://raw.githubusercontent.com/knowledge-base-rag/kb-rag-agent/v0.12.7/packaging/unix/kb-rag-agent.service \
  -o /etc/systemd/system/kb-rag-agent.service

sudo systemd-analyze verify /etc/systemd/system/kb-rag-agent.service
sudo systemctl daemon-reload
sudo systemctl enable --now kb-rag-agent.service
```

该服务单元的核心安全加固项：

| 配置项 | 安全作用 |
| --- | --- |
| `User=kb-rag-agent` / `Group=kb-rag-agent` | 全程以非 root、无登录 Shell 的专用系统账号运行。 |
| `ProtectSystem=strict` 与 `ProtectHome=read-only` | 整个系统文件系统默认只读，仅显式白名单目录可写。 |
| `ReadOnlyPaths=/srv/vault` | 由内核强制保障 `kb-rag-agent` 无法修改、删除知识库文件，也无法写入 `_staging/` 草稿。 |
| `ReadWritePaths=/var/lib/kb-rag-agent` | 将可选解析/向量缓存（`XDG_CACHE_HOME`）与可选 `config.json`（`XDG_CONFIG_HOME`）严格限制在单个 `0700` 状态目录内。 |
| `NoNewPrivileges=true` 与 `PrivateTmp=true` | 禁止进程提权，并隔离临时目录 `/tmp`。 |
| `Restart=on-failure` 与 `RestartSec=5s` | 异常退出或网络抖动后延迟 5 秒自动拉起，避免死循环刷屏。 |

### 第 5 步：运行状态检查与日志观测

通过 `systemctl` 和 `journalctl` 监控守护进程，并以 `kb-rag-agent` 服务账号执行一次性零正文 `kb-rag-agent status` 命令确认只读挂载与索引数量正常：

```bash
# 1. 查看服务运行状态与在线时长
sudo systemctl status kb-rag-agent.service

# 2. 实时跟踪结构化日志（隧道连接、心跳、索引刷新）
sudo journalctl -u kb-rag-agent.service -f

# 3. 以最小权限服务账号核验本地知识库可见性与笔记计数（零正文输出）
sudo -u kb-rag-agent /usr/local/bin/kb-rag-agent status --vault /srv/vault --json
```

> **提示：** `kb-rag-agent service status` / `service logs` 仅面向桌面端免 sudo 的用户级后台服务（`systemd --user`、`launchd`、Windows 任务计划程序）。系统级 `/etc/systemd/system/kb-rag-agent.service` 请统一使用 `systemctl`、`journalctl -u kb-rag-agent` 与 `kb-rag-agent status --vault ...`。

### 第 6 步：版本锁定与按需升级策略

在 `kb-rag-agent v0.12.2+` 中，**空闲后台自动更新默认关闭**（需显式开启 `--auto-update` 才会生效）。加固版 `systemd` 单元额外显式传入 `--no-auto-update`，因为在 `ProtectSystem=strict` 下 `/usr/local/bin` 为只读目录，无法也不应原地自替换二进制。需要升级时，在维护窗口按固定版本号受控更新即可：

```bash
# 将 v0.12.7 替换为新版本号，校验哈希/溯源证明后平滑重启
curl -fsSL https://raw.githubusercontent.com/knowledge-base-rag/kb-rag-agent/v0.12.7/packaging/unix/install.sh \
  | sudo bash -s -- --version v0.12.7 --install-dir /usr/local/bin --no-setup
sudo systemctl restart kb-rag-agent.service
```

---

## 2. NAS（群晖 Synology / TrueNAS / Unraid）与 Docker Compose（`:ro`）

多架构容器镜像（`linux/amd64` 与 `linux/arm64`）直接发布在 GHCR：**`ghcr.io/knowledge-base-rag/kb-rag-agent:v0.12.7`**。容器默认以非 root 用户 `10001:10001`（`kbrag`）运行，内置 `KB_RAG_IN_DOCKER=1`（禁用原地自更新）及 `HEALTHCHECK` 探针。

### 第 1 步：核验容器镜像构建溯源（可选，建议执行）

```bash
gh attestation verify oci://ghcr.io/knowledge-base-rag/kb-rag-agent:v0.12.7 \
  --repo knowledge-base-rag/kb-rag-agent
```

### 第 2 步：在 `docker-compose.yml` 同目录创建 `0600` 权限的 `.env`

切勿把 `KB_RAG_TOKEN` 或 LLM API Key 硬编码进纳入 Git 管理的 YAML 文件中：

```bash
cat > .env <<'EOF'
KB_RAG_SERVER=https://kb-rag.syzroy.com
KB_RAG_TOKEN=kbr_live_replace_with_one_time_token
VAULT_HOST_PATH=/volume1/team-vault
# 可选：接入局域网 Ollama / vLLM 作为本机 Agent LLM 中继（零云端推理外发）
# KB_RAG_AGENT_LLM_PROVIDER=ollama
# KB_RAG_AGENT_LLM_BASE_URL=http://192.168.1.50:11434/v1
# KB_RAG_AGENT_LLM_MODEL=qwen2.5:14b
EOF
chmod 0600 .env
```

### 第 3 步：部署只读加固版 `docker-compose.yml`

该配置在 [`packaging/docker/docker-compose.agent.yml`](../packaging/docker/docker-compose.agent.yml) 基础上锁定 `v0.12.7` 标签并附带可选局域网 Ollama/vLLM 中继配置：

```yaml
services:
  kb-rag-agent:
    image: ghcr.io/knowledge-base-rag/kb-rag-agent:v0.12.7
    container_name: kb-rag-agent
    restart: unless-stopped
    # 若 NAS 共享目录需要指定只读 UID:GID，请取消注释并修改
    # （例如群晖 DSM："1026:100"，Unraid："99:100"）。
    # user: "1026:100"
    environment:
      KB_RAG_SERVER: ${KB_RAG_SERVER:-https://kb-rag.syzroy.com}
      KB_RAG_TOKEN: ${KB_RAG_TOKEN:?set KB_RAG_TOKEN in .env}
      KB_RAG_VAULT_PATH: /vault
      KB_RAG_HEARTBEAT_SECS: "30"
      RUST_LOG: info
      # 可选：本机 Agent LLM 中继，直连局域网 Ollama / vLLM
      # （代理运行在你的内网主机上，允许访问局域网 IP 并继续拦截云元数据地址；
      # 内网地址与 API Key 均绝不发送给 KB-RAG 服务端。）
      # KB_RAG_AGENT_LLM_PROVIDER: ${KB_RAG_AGENT_LLM_PROVIDER:-ollama}
      # KB_RAG_AGENT_LLM_BASE_URL: ${KB_RAG_AGENT_LLM_BASE_URL:-http://192.168.1.50:11434/v1}
      # KB_RAG_AGENT_LLM_MODEL: ${KB_RAG_AGENT_LLM_MODEL:-qwen2.5:14b}
      # 可选：若在 `read_only: true` 容器内启用 `KB_RAG_INGEST_MODE=auto-verified-only`
      # 或本地语义向量，可将缓存目录指向 /tmp 或独立缓存卷：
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

启动并核验运行状态：

```bash
docker compose up -d
docker compose ps
docker compose logs -f kb-rag-agent

# 在只读容器内执行一次性零正文状态检查，确认笔记数正常
docker compose exec kb-rag-agent kb-rag-agent status --vault /vault --json
```

### 常见 NAS 路径与权限速查

| 平台 | 常见宿主机挂载路径 | 权限建议 |
| --- | --- | --- |
| **群晖 Synology DSM**（Container Manager） | `/volume1/team-vault:/vault:ro` | 新建仅具该共享文件夹**只读**权限的 DSM 账号，SSH 下用 `id <用户名>` 查到 UID:GID 后填入 `user: "<UID>:<GID>"`。 |
| **TrueNAS SCALE** | `/mnt/tank/team-vault:/vault:ro` | 为数据集向 UID `10001` 授予只读 ACL，或将 `user:` 设为专用只读用户组。 |
| **Unraid** | `/mnt/user/team-vault:/vault:ro` | Unraid 共享目录默认属主常为 `99:100`（`nobody:users`）；若 UID `10001` 无读取权限，设置 `user: "99:100"` 即可。 |

> **Ollama 与容器在同一台 Linux 宿主机上？** 可让 Ollama 监听内网或 Docker 网桥地址（如 `http://192.168.1.50:11434/v1`），或在 `docker-compose.yml` 添加 `extra_hosts: ["host.docker.internal:host-gateway"]` 并将 `KB_RAG_AGENT_LLM_BASE_URL` 设为 `http://host.docker.internal:11434/v1`。

---

## 3. 团队安全上线检查清单

在邀请团队成员加入共享知识库前，建议逐项核对：

- [ ] **使用专用常驻主机，而非个人笔记本：** 将团队守护进程部署在仅存放目标共享目录的独立 VM 或 NAS 上；切勿挂载个人 `$HOME` 目录或混有私人笔记、`.env`、SSH 私钥的目录。
- [ ] **操作系统级只读挂载（`:ro` / `ReadOnlyPaths=`）：** 除 `kb-rag-agent` 内置的线上笔记只读不变量、硬编码敏感文件拦截（`.env*`、`*.key`、`*.pem`、`id_rsa*`、`*credentials*`、`*secret*`、`*.db`）与 `.kb-rag-ignore` 外，在系统或容器层再次强制只读。
- [ ] **严格 `0600` 凭据权限：** 将 `/etc/kb-rag-agent/agent.env`、Docker `.env` 以及可选 `config.json` 权限锁定为 `0600`，严禁提交至 Git 仓库或共享备份盘。
- [ ] **通过 `/vaults/{id}/health` 无停机轮换与即时吊销令牌：**
  1. 知识库所有者或管理员打开工作台 **`/vaults/{id}/health`**，签发一个新的 `kbr_live_...` 一次性连接令牌。
  2. 将新令牌更新至 `/etc/kb-rag-agent/agent.env` 或 Docker `.env`，重启守护进程（`systemctl restart kb-rag-agent` 或 `docker compose up -d`）。
  3. 确认新代理在 `/vaults/{id}/health` 显示 **在线** 后，立即点击旧代理或疑似泄露条目的 **吊销（Revoke）**。
- [ ] **锁定版本、受控升级：** 团队主机保持默认关闭 `--auto-update`，在计划维护窗口核验 `SHA256SUMS.txt` 与 `gh attestation verify` 后手动升级。
- [ ] **读写职责分离：** 将知识库编辑/同步流程（如 Git 定时拉取、Syncthing、Obsidian Sync 或面向编辑者的 NAS SMB 写权限）与只读的 `kb-rag-agent` 进程隔离在不同系统账号下运行。
- [ ] **确认 `0 B` 服务端存储与数据边界：** KB-RAG 服务端对你的笔记文件、附件二进制和 LLM API Key 始终保持 **0 字节落盘存储**。使用托管网页工作台时，被命中的极窄原文片段会在提问期间经 TLS 1.3 流经服务端易失内存，网页保存的问答记录受 Postgres 17 按用户 RLS 隔离（也可切换“无痕问答”零历史留存）；若内部安全规范禁止任何第三方内存过境，请自建 KB-RAG 服务端或直接使用离线 `kb-rag-agent mcp`。
