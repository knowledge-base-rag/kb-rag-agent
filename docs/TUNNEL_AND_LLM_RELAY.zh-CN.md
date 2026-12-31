# 实时出站隧道、本机 Agent LLM 中继与可复现构建

[English](TUNNEL_AND_LLM_RELAY.md) · [简体中文](TUNNEL_AND_LLM_RELAY.zh-CN.md)

通过纯出站 HTTPS/SSE 隧道（`443` 端口，无需开放任何入站端口）将 `kb-rag-agent` 接入托管或自建 [KB-RAG](https://kb-rag.syzroy.com) 网页工作台，在手机、平板与团队浏览器上随时问答本地知识库，同时保持服务端对笔记正文、附件与 API Key **0 字节**持久化存储。

---

## 1. 引导配置与后台服务

```bash
# 交互式引导配置（macOS / Linux / Windows）
kb-rag-agent setup

# 如连接自建 KB-RAG 服务，通过 --server 或 KB_RAG_SERVER 指定地址
KB_RAG_SERVER=https://kb.example.com kb-rag-agent setup --ask-server
```

安装与管理免管理员后台服务（macOS `launchd`、Linux `systemd --user` 或 Windows 任务计划程序）：

```bash
kb-rag-agent service install     # 安装并启动后台服务
kb-rag-agent service status      # 查看运行状态、PID、配置与日志路径
kb-rag-agent service logs -f     # 实时跟踪代理日志
kb-rag-agent service uninstall   # 停止并移除后台服务（绝不触碰你的知识库文件）
```

在无管理员权限的 Windows 电脑上，可运行内置 SHA-256 校验的一键 PowerShell 安装命令（`iex "& { $(irm 'https://raw.githubusercontent.com/knowledge-base-rag/kb-rag-agent/v0.12.7/packaging/windows/bootstrap.ps1') } -InstallAutoStart -RunNow"`，兼容 Windows PowerShell 5.1 与 7、免手动解压），或从 [GitHub Releases](https://github.com/knowledge-base-rag/kb-rag-agent/releases) 下载 `kb-rag-agent-windows-x86_64.zip`、右键选择「全部解压缩...」后双击运行 `Start-KB-RAG-Agent.cmd`（支持本地路径、映射网络盘 `Z:\...` 与 UNC 共享路径 `\\nas\share`）。

如需在 Linux 虚拟机（`systemd`）或群晖/威联通/TrueNAS NAS（Docker `:ro`）上 7×24 小时托管团队共享知识库，参见 [HEADLESS_TEAM_AGENT.zh-CN.md](HEADLESS_TEAM_AGENT.zh-CN.md) 与 [packaging/docker/docker-compose.agent.yml](../packaging/docker/docker-compose.agent.yml)。

---

## 2. 本机零知识 Agent LLM 中继与 ZDR 预设

在自己电脑上配置**一次** LLM 服务商，之后手机、平板和任意浏览器都能经由本机代理直接对话，既不用在各个浏览器反复粘贴 API Key，服务端也永远不会接触或留存密钥。`kb-rag-agent configure-llm` 内置精选**中国与全球无数据留存（ZDR）预设**及本机回环推理引擎：

| 区域 / 类别 | 预设标识（`--provider`） | 说明 |
| --- | --- | --- |
| **全球 / ZDR** | `bailian-intl`、`openrouter`、`fireworks`、`openai`、`deepseek` | 阿里云百炼国际版（新加坡，无数据留存；兼容旧别名 `qwen`）、OpenRouter（支持 ZDR 路由）、Fireworks AI（欧美，无数据留存）、OpenAI、DeepSeek |
| **中国及跨区 ZDR** | `tencent-tokenhub`、`bailian-cn`、`volcano-ark`、`glm` | 腾讯 TokenHub（无数据留存，中国与全球可用）、阿里云百炼国内版、火山引擎方舟、智谱 GLM |
| **100% 本地模型（`127.0.0.1`）** | `ollama`、`lmstudio`、`vllm` | 本机 OpenAI 兼容推理，无需云端 API Key |
| **自定义 OpenAI 兼容** | `custom` | 任意本地或远程 HTTPS OpenAI 兼容接口（API Key 可选） |

```bash
# 全球 / 中国 ZDR BYOK 预设示例
KB_RAG_AGENT_LLM_API_KEY="sk-..." kb-rag-agent configure-llm \
  --provider bailian-intl \
  --model qwen-flash

KB_RAG_AGENT_LLM_API_KEY="sk-..." kb-rag-agent configure-llm \
  --provider tencent-tokenhub \
  --model deepseek-flash

KB_RAG_AGENT_LLM_API_KEY="sk-..." kb-rag-agent configure-llm \
  --provider deepseek \
  --model deepseek-flash

# 通过 Ollama、LM Studio 或 vLLM 实现 100% 本机推理
kb-rag-agent configure-llm \
  --provider ollama \
  --base-url http://127.0.0.1:11434/v1 \
  --model qwen2.5:14b
```

所有凭据仅保存在本机 `config.json` 中（Unix `0600` 权限 / Windows 仅当前用户可读 NTFS ACL），绝不上传至 KB-RAG 服务端。

### 可选第三方 ChatGPT（Codex）OAuth 登录

如果你希望在遵守 OpenAI 服务条款的前提下，直接使用个人 ChatGPT 订阅而非 API Key 或本地模型：

```bash
# 桌面浏览器 PKCE 登录
kb-rag-agent login-openai

# 无头主机 / SSH / Docker / NAS（OpenAI 设备码登录）
kb-rag-agent login-openai --device
```

`kb-rag-agent` 会如实标识自身为 `"kb-rag-agent"`（`originator`），支持通过 `KB_RAG_OPENAI_OAUTH_CLIENT_ID` 覆盖客户端 ID，并将 OAuth 令牌严格保存在本机 `config.json` 中。

---

## 3. 按需更新、SLSA 构建证明与容器 SBOM

每个发布压缩包与多架构容器镜像均由固定 SHA 的 GitHub Actions 工作流 [`.github/workflows/release.yml`](../.github/workflows/release.yml) 构建（内置可选、由密钥门控的 macOS Developer ID 公证与 Windows Authenticode 签名挂钩），并附带 `SHA256SUMS.txt`、已签名的 **SLSA 构建溯源证明**（`actions/attest-build-provenance`）以及 Docker **SBOM + provenance** 清单。

为保障受管及企业办公电脑的安全策略，**空闲后台自动更新默认关闭（按需开启）**——除非显式传入 `--auto-update`（或设置 `KB_RAG_AUTO_UPDATE=1` / 在 `config.json` 配置 `"auto_update": true`），`kb-rag-agent run` 绝不会静默替换本机二进制文件。

```bash
# 手动检查或执行按需升级（闭锁式 SHA-256 校验，可选交叉核验本地 SHA256SUMS.txt）
kb-rag-agent update --check
kb-rag-agent update --sha256sums SHA256SUMS.txt

# 如需开启空闲后台自动更新，显式传入 --auto-update（默认关闭）
kb-rag-agent run --auto-update

# 核验下载的发布压缩包（SHA-256 校验和 + SLSA 构建溯源证明）
sha256sum -c SHA256SUMS.txt
gh attestation verify kb-rag-agent-macos-aarch64.tar.gz --repo knowledge-base-rag/kb-rag-agent

# 核验 GHCR 多架构容器镜像（SLSA 溯源证明 + 随附 SBOM）
gh attestation verify oci://ghcr.io/knowledge-base-rag/kb-rag-agent:0.12.7 \
  --repo knowledge-base-rag/kb-rag-agent
docker buildx imagetools inspect --format '{{json .SBOM}}' \
  ghcr.io/knowledge-base-rag/kb-rag-agent:0.12.7
```

---

## 4. 工作区架构与从源码构建

本仓库为包含 3 个 crate 的独立 Rust 工作区，无任何闭源服务端依赖：

| Crate | 职责 |
| --- | --- |
| [`crates/kb-agent`](../crates/kb-agent) | `kb-rag-agent` 主程序：多根目录扫描器、文件监听、纯 Rust PDF/DOCX 提取与 BLAKE3 缓存、本地混合 BM25 + 语义索引、YAML frontmatter 与 `as_of` 时间点过滤引擎、stdio MCP 服务、出站隧道客户端、本机 Agent LLM 中继、后台服务安装器、SHA-256 更新器与 `_staging/` 初始化工具 |
| [`crates/kb-vault`](../crates/kb-vault) | 纯 Rust Markdown 解析器、YAML frontmatter 与双链解析、BM25 分词器、正则/字面检索与知识库地图 |
| [`crates/kb-sync`](../crates/kb-sync) | 隧道线协议（`search_filters` / `strict_as_of` 能力协商与 `filters_applied` 回显）、带类型 `SourceLocator`（`MarkdownLines`、`DocumentPage`、`DocumentSection`）、SemVer 版本比较、路径规范化、规范符号链接防越界、硬编码敏感文件与 `.kb-rag-ignore` 规则、共享 MCP 契约 |

```bash
# 运行完整本地测试与供应链安全检查（Rust 1.99+）
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check

# 从源码构建 Release 二进制
cargo build --release --locked -p kb-agent --bin kb-rag-agent
```
