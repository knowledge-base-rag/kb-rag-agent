# kb-rag-agent

[English](README.md) · [简体中文](README.zh-CN.md)

[![CI](https://github.com/knowledge-base-rag/kb-rag-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/knowledge-base-rag/kb-rag-agent/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/knowledge-base-rag/kb-rag-agent?sort=semver)](https://github.com/knowledge-base-rag/kb-rag-agent/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-APACHE)
[![Security Policy](https://img.shields.io/badge/security-policy-brightgreen.svg)](SECURITY.md)

**让 AI 精准检索你的私人笔记、PDF 与 Word 文档——全程无需将文件上传到云端数据库。**

`kb-rag-agent` 是一个纯 Rust 单二进制文件，数秒内即可在你的本机硬盘上为 Markdown 文件夹、Obsidian 知识库、PDF 与 `.docx` 文档建立索引。你可以完全离线通过本地 MCP 或命令行使用，也可以直接使用内置它的 [**KB-RAG 原生桌面端**](https://github.com/knowledge-base-rag/kb-rag/blob/main/README.zh-CN.md#原生桌面端macos--windows)（macOS 与 Windows，零命令行、零账号、向 KB-RAG 服务器发送 0 字节），或通过纯出站隧道接入 [KB-RAG](https://kb-rag.syzroy.com) 网页工作台——服务端对笔记正文、附件和 API Key 仍保持 **0 字节** 持久化存储。

- **本机优先、实时同步：** 实时监听目录变动，每次直接从磁盘返回精确路径、行号/页码、逐字原文与校验和。
- **默认安全防护：** 硬编码敏感文件屏蔽（`.env*`、`*.key`、`*.pem`、SSH 私钥、凭据文件、`*.db`）、`.kb-rag-ignore`、`--exclude-glob` 与符号链接越界防护。
- **零信任 PDF 与 DOCX 解析：** 纯 Rust、无 LLM 本机提取，默认启用严格隔离审阅并附带 BLAKE3 过期源文件校验。
- **可核验检索：** 纯 Rust BM25 + 双链/引文图谱 PPR + 可选本机语义向量、YAML frontmatter 过滤与闭锁式时间点（`as_of`）过滤。

---

## 快速开始

### 安装

```bash
# macOS / Linux（免 sudo，内置 SHA-256 校验，安装至 ~/.local/bin）
curl -fsSL https://raw.githubusercontent.com/knowledge-base-rag/kb-rag-agent/v0.12.7/packaging/unix/install.sh | bash -s -- --no-setup
```

```powershell
# Windows（无需管理员、免手动解压、内置 SHA-256 校验 — 兼容 Windows PowerShell 5.1 与 7）
iex "& { $(irm 'https://raw.githubusercontent.com/knowledge-base-rag/kb-rag-agent/v0.12.7/packaging/windows/bootstrap.ps1') } -InstallAutoStart -RunNow"
```

- **想要免命令行原生桌面端？** 前往公开桌面发行仓库 [**KB-RAG Desktop Releases**](https://github.com/knowledge-base-rag/kb-rag-desktop/releases) 下载原生桌面应用（macOS `.dmg` 与 Windows `.msi`/`.zip`，附 `SHA256SUMS.txt` 校验和；桌面端问题提交至 [`kb-rag-desktop/issues`](https://github.com/knowledge-base-rag/kb-rag-desktop/issues)）——内置 `kb-rag-agent` 作为本机 MCP 与隧道伴随进程、共享同一份 `0600` / NTFS-ACL `config.json`、支持一键 SHA-256 校验端侧语义检索，默认零账号 100% 本地优先运行。
- **Windows（ZIP 压缩包，无需管理员）：** 从 [GitHub Releases](https://github.com/knowledge-base-rag/kb-rag-agent/releases) 下载 `kb-rag-agent-windows-x86_64.zip`，右键选择 **全部解压缩...**，打开解压目录后双击运行 `Start-KB-RAG-Agent.cmd`。
- **Docker / NAS（`linux/amd64`、`linux/arm64`）：** `docker pull ghcr.io/knowledge-base-rag/kb-rag-agent:latest`（参见 [docker-compose.agent.yml](packaging/docker/docker-compose.agent.yml)）。
- **从源码构建（Rust 1.99+）：** `cargo build --release --locked -p kb-agent --bin kb-rag-agent`

### 方式 A：零云端本地 MCP 与 CLI（无需注册账号）

直接以只读本地 stdio MCP 服务运行（日志严格输出到 `stderr`），或执行一次性离线检索：

```bash
# 为一个或多个本地目录启动 stdio MCP 服务
kb-rag-agent mcp --vault ~/Documents/ObsidianVault

# 终端或脚本一次性检索（支持 --json、--frontmatter、--as-of、--exclude-glob）
kb-rag-agent search "revenue recognition" --vault ~/Documents/ObsidianVault --json
```

添加到 Claude Desktop（`claude_desktop_config.json`）、Cursor（`.cursor/mcp.json`）或 Windsurf：

```json
{
  "mcpServers": {
    "obsidian-vault": {
      "command": "/Users/you/.local/bin/kb-rag-agent",
      "args": ["mcp", "--vault", "notes=/Users/you/Documents/ObsidianVault"]
    }
  }
}
```

提供 5 个只读核验工具：`vault_search`、`vault_list`、`vault_grep`、`vault_read_verified` 与 `vault_status`。

→ **完整文档：** [本地 MCP、CLI、过滤条件、混合语义检索与个性化适配](docs/LOCAL_MCP_AND_SEARCH.zh-CN.md)

### 方式 B：接入 KB-RAG 网页工作台

通过纯出站 HTTPS/SSE 隧道（443 端口，无需开放入站端口）将本地目录接入托管版（[kb-rag.syzroy.com](https://kb-rag.syzroy.com)）或自建 KB-RAG 工作台：

```bash
kb-rag-agent setup                # 交互式引导（自建服务可传 --ask-server）
kb-rag-agent service install      # 免管理员后台服务（launchd / systemd --user / Windows 任务计划）
kb-rag-agent service status       # 查看运行状态、PID、配置与日志路径
```

在本机配置**一次** LLM 服务商（`kb-rag-agent configure-llm`，内置中国与全球无数据留存 ZDR 预设、Ollama/LM Studio/vLLM 或可选 ChatGPT OAuth），即可让手机和浏览器经由本机代理直接对话，服务端永不接触或留存 API Key。

- **LLM 中继、ZDR 预设与产物核验：** [出站隧道、本机 LLM 中继与可复现构建](docs/TUNNEL_AND_LLM_RELAY.zh-CN.md)
- **团队 7×24 小时无头常驻部署（`systemd` / Docker `:ro`）：** [无头常驻团队部署指南](docs/HEADLESS_TEAM_AGENT.zh-CN.md)

---

## 本地 PDF 与 DOCX 解析

`.pdf` 与 `.docx` 文档直接在你本机通过纯 Rust 管线（无 LLM、无 C/C++ FFI）解析，默认采用**严格隔离审阅**（先提取至 `_staging/`，人工确认后再进入问答），也可按需开启 `--ingest-mode auto-verified-only`：

```bash
kb-rag-agent ingest run --vault ~/Documents/Notes
kb-rag-agent ingest status --vault ~/Documents/Notes
kb-rag-agent ingest approve _staging/contract.md --vault ~/Documents/Notes --dest contracts/2026
```

→ **完整文档：** [零信任本地 PDF 与 DOCX 解析指南](docs/DOCUMENT_INGESTION.zh-CN.md)

---

## 可复现开源评测（[`kb-eval-bench`](https://github.com/knowledge-base-rag/kb-eval-bench/blob/main/README.zh-CN.md)）

在开源基准 [`knowledge-base-rag/kb-eval-bench`](https://github.com/knowledge-base-rag/kb-eval-bench/blob/main/README.zh-CN.md) 上作为黑盒端到端实测（`deepseek-chat`，`temp = 0.0`，`$0` 磁盘原文与改稿核验器；离线复现：`cargo run -p kb-eval-bench -- --offline-demo`）：

| 系统 | 大规模合成库（`1,240` 篇，`585K` tok） | 真实语料 `obsidian-help`（`6,557` 篇，`12.0M` tok） | 单条核验成本（大合成 → 真实库） | 实时改稿（`6` 题） | 服务端持久化存储 |
| --- | ---: | ---: | ---: | ---: | ---: |
| `long-context-1m` | **97.9%** | **0.0%** *(HTTP 400：`11.44×` 1M)* | `$0.042` *(命中缓存)* → N/A | 改稿击穿缓存 | **0 B** *(每次传 `2.10 MiB`)* |
| `long-context-128k` | `45.8%` | `52.8%` | `$0.016` → `$0.016` | 截断 | **0 B** *(每次传 `342–364 KiB`)* |
| `bm25-fixed` / `hybrid-open` | `89.6%` / `85.4%` | `66.7%` / `72.2%` | `$0.0007–$0.0008` → `$0.0011–$0.0013` | `0/6` *(静态)* | `6.6–14.9 MiB` → `104–215 MiB` |
| `agentic-open` *（同等算力）* | `93.8%` | **100.0%** | `$0.0046` → `$0.0066` | 未监听为静态 | `14.9 MiB` → `215.4 MiB` *（`13m` 向量化）* |
| **KB-RAG（`kb-rag-agent`）** | **97.9%** | **100.0%** | `$0.0055` → `$0.0064` | **6/6 严格通过** | **0 B** *（`<1 秒`索引；DB `0/0/0`）* |

> **坦诚权衡：** `long-context-1m` 在 `1,240` 篇语料上与 KB-RAG 打平（`p = 1.0000`，p50 延迟更低），但命中缓存贵 `7.6×`、未命中贵 `28.6×`，且在 `6,557` 篇语料上超窗失败。同等算力的 `agentic-open` 在 `obsidian-help` 上打平（`100%`，p50 略快且 `pass^3` 为 `100%` 对比 `91.7%`），但服务端需持久化 `215.4 MiB`（`13 分钟`向量化），且在 `scale_kb_v2` 的 `pass^3`（`75%` 对比 `100%`）与时效替代链（`66.7%` 对比 `100%`）上落后。完整数据、`p` 值、推理与 PDF/DOCX 赛道及原始轨迹见 [`kb-eval-bench/RESULTS.zh-CN.md`](https://github.com/knowledge-base-rag/kb-eval-bench/blob/main/RESULTS.zh-CN.md)。

---

## 安全、供应链与更新策略

- **按需更新（默认关闭静默自更新）：** `kb-rag-agent run` 默认不会静默替换本机二进制，需显式传入 `--auto-update`（或 `KB_RAG_AUTO_UPDATE=1`）才会启用空闲自动更新；随时可通过 `kb-rag-agent update` 按需升级（闭锁式 SHA-256 校验）。
- **可核验发布产物：** 每个 GitHub Release 与 GHCR 容器镜像均由固定 SHA 工作流（[`.github/workflows/release.yml`](.github/workflows/release.yml)）构建，附带 `SHA256SUMS.txt`、签名 **SLSA 构建溯源证明**（`gh attestation verify`）及 Docker **SBOM** 清单。
- **坦诚安全边界：** 参见 [THREAT_MODEL.md](THREAT_MODEL.md)，了解本机留存数据与网页工作台实时传输数据的明确界限。

---

## 相关文档与开源协议

- [docs/LOCAL_MCP_AND_SEARCH.zh-CN.md](docs/LOCAL_MCP_AND_SEARCH.zh-CN.md) — 多挂载点 MCP、CLI `search`/`status`、`frontmatter` 与 `as_of` 过滤、本机混合/端侧语义向量与知识库个性化适配。
- [docs/DOCUMENT_INGESTION.zh-CN.md](docs/DOCUMENT_INGESTION.zh-CN.md) — 零信任本地 PDF 与 DOCX 提取、严格隔离审阅与 BLAKE3 过期源文件校验。
- [docs/TUNNEL_AND_LLM_RELAY.zh-CN.md](docs/TUNNEL_AND_LLM_RELAY.zh-CN.md) — 网页工作台隧道、中国/全球 ZDR LLM 中继预设、Codex OAuth、SLSA/SBOM 核验与工作区架构。
- [docs/HEADLESS_TEAM_AGENT.zh-CN.md](docs/HEADLESS_TEAM_AGENT.zh-CN.md) — 团队 7×24 小时无头常驻部署指南（`systemd` 与 Docker `:ro`）。
- [THREAT_MODEL.md](THREAT_MODEL.md) · [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [CHANGELOG.md](CHANGELOG.md)
- 采用 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE) 双重开源协议，由您任选其一。
