# kb-rag-agent

[English](README.md) · [简体中文](README.zh-CN.md)

[![CI](https://github.com/knowledge-base-rag/kb-rag-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/knowledge-base-rag/kb-rag-agent/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/knowledge-base-rag/kb-rag-agent?sort=semver)](https://github.com/knowledge-base-rag/kb-rag-agent/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-APACHE)
[![Security Policy](https://img.shields.io/badge/security-policy-brightgreen.svg)](SECURITY.md)

**让 AI 精准检索你的私人笔记、PDF 与 Word 文档——全程无需将文件上传到云端数据库。**

大多数 AI 笔记工具都要求你把整个 Obsidian 知识库或工作文件夹上传到它们的服务器，苦等云端重建索引，最后还得祈祷模型别编造或引用过期的句子。`kb-rag-agent` 让你的文件始终留在自己电脑的硬盘上，只在提问时按需读取所需片段。

- **文件始终留在你自己的硬盘上：** 作为单个轻量二进制文件在本机运行，数秒即可为任意 Markdown 文件夹、Obsidian 知识库、PDF 与 `.docx` 文档建立本地索引——无需云端数据库，也无需注册账号。你可以直接通过本地 MCP 接入 Claude Desktop、Claude Code、Cursor、Windsurf 或本地模型（仅向客户端返回其请求查阅的原文片段），也可以在终端里完全离线检索。
- **实时同步，精确到行与页：** 实时监听文件夹变动，改稿立刻生效；每次返回的都是直接来自磁盘的精确文件路径、行号或页码、逐字原文以及文件校验和，绝不返回过期的云端快照。
- **对私密目录默认安全防护：** 自动拦截敏感凭据文件（`.env*`、`*.key`、`*.pem`、SSH 私钥、凭据文件、数据库等），并将未审阅的 PDF 与 Word 文档默认置于隔离区，待你确认或显式开启后再纳入检索。
- **可选网页工作台：** 需要浏览器界面或团队协作又不想牺牲隐私？通过纯出站隧道将 `kb-rag-agent` 接入 [KB-RAG](https://kb-rag.syzroy.com) 即可——服务端对你的笔记、附件和 API Key 仍保持 **0 字节** 持久化存储。

<details>
<summary>技术细节（MCP 工具、本地 PDF/DOCX 解析、时间点过滤、安全边界）</summary>

- **零云端独立 MCP 服务与一次性 CLI（`kb-rag-agent mcp`、`search`、`status`）：** 通过本地 stdio 暴露一个或多个 Markdown 文件夹、Obsidian 知识库及已核验的 PDF/DOCX 提取内容（`vault_search`、`vault_list`、`vault_grep`、`vault_read_verified`、`vault_status`），内置纯 Rust BM25 与可选本地混合语义检索；也可直接在脚本或终端执行零网络外发的一次性 `search`/`status` 查询。
- **零信任本地 PDF 与 DOCX 解析：** 纯 Rust、无 LLM、无 C/C++ FFI 的本机提取管线，默认启用严格隔离审阅（`kb-rag-agent ingest run|status|approve`），可选 `--ingest-mode auto-verified-only`，内置基于 BLAKE3 的过期源文件闭锁缓存（`INGEST_SCHEMA_VERSION=2`）及结构化页码/章节引用（`DocumentPage` / `DocumentSection`）。
- **Frontmatter 元数据与时间点（`as_of`）过滤：** 在 BM25、语义向量、RRF 融合及图谱扩展（双链 wikilink、标准 Markdown 链接与 Pandoc 引文）全链路执行闭锁式 `frontmatter`、`as_of`、`as_of_field` 与严格 `--as-of-no-mtime-fallback` 过滤，并通过能力握手（`search_filters` / `strict_as_of`）与 `filters_applied` 回显确保服务端不会静默忽略过滤条件。
- **按需实时出站隧道（`kb-rag-agent run`）：** 纯出站 HTTPS/SSE 隧道连接托管或自建 [KB-RAG](https://kb-rag.syzroy.com) 工作台，服务端 **0 字节** 落盘笔记正文或密钥，内置中国与全球无数据留存（ZDR）LLM 预设。
- **内置纵深防御：** 硬编码敏感文件屏蔽（`.env*`、`*.key`、`*.pem`、`id_rsa*`、`*credentials*`、`*secret*`、`*.db` 等）、`.kb-rag-ignore`、非侵入式 `--exclude-glob` 运行时排除、抗 TOCTOU 的规范符号链接越界防护与多挂载点隔离。

</details>

详见 [THREAT_MODEL.md](THREAT_MODEL.md)（如实说明哪些数据留在本地、哪些在接入控制平面时经 TLS 传输）、[SECURITY.md](SECURITY.md)（安全漏洞披露渠道）与 [CHANGELOG.md](CHANGELOG.md)（`v0.12.2` 完整更新日志）。

### 可复现开源评测数据（[`kb-eval-bench v0.3.0`](https://github.com/knowledge-base-rag/kb-eval-bench/blob/main/README.zh-CN.md)）

在开源、确定性优先的 [`knowledge-base-rag/kb-eval-bench`](https://github.com/knowledge-base-rag/kb-eval-bench/blob/main/README.zh-CN.md) 基准中作为黑盒端到端实测（`deepseek-chat`，`temp = 0.0`，`$0` 磁盘原文与改稿核验器，`$0` 本地 `intfloat/multilingual-e5-small` 向量模型），覆盖两套合成诊断语料（`83` 篇与 `1,240` 篇）及外部真实 `6,557` 篇 [`obsidianmd/obsidian-help`](https://github.com/obsidianmd/obsidian-help) 官方文档库（实测 `11,997,531` DeepSeek Token = 1M 窗口的 `11.44×`，零人工编写干扰文档；本地零成本复现：`cargo run -p kb-eval-bench -- --offline-demo`）：

| 系统 | 小规模合成库（`83` 篇） | 大规模合成库（`1,240` 篇，`585K` tok） | 真实语料 `obsidian-help`（`6,557` 篇，`12.0M` tok） | 单条核验成本（大合成 → 真实库） | 实时改稿（`scale_kb_v2`，6 题） | 服务端持久化存储（大合成 → 真实库） |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `long-context-1m` / `long-context` | **97.1%** | **97.9%** *(`p = 1.0000`)* | **0.0%** *(HTTP 400：`11.44×` 1M)* | `$0.04207` *(命中缓存；未命中 `$0.1581`)* → N/A | 改稿即击穿前缀缓存 | **0 B** *(每次传 `2.10 MiB`)* → 超窗 |
| `long-context-128k` *（含二进制 `mtime`）* | N/A | **45.8%** *(`p = 0.0005`)* | **52.8%** *(`p = 0.0005`)* | `$0.01556` → `$0.01644` | 仅装入 `16.4%` / `1.3%` | **0 B** *(每次传 `342–364 KiB`)* |
| `bm25-fixed` / `hybrid-open` *（单轮检索）* | `85.7%` / `88.6%` | `89.6%` *(`p = 0.0615`)* / `85.4%` *(`p = 0.0185`)* | `66.7%` *(`p = 0.0005`)* / `72.2%` *(`p = 0.0020`)* | `$0.00066`–`$0.00078` → `$0.00105`–`$0.00129` | `0/6` *(`*-static`，无监听)* | `6.6–14.9 MiB` → `104.1–215.4 MiB` |
| `agentic-open` *（同等算力多步代理）* | N/A | **93.8%** *(`p = 0.2694`；`75%` `pass^3`)* | **100.0%** *(`p = 1.0000`；`100%` `pass^3`)* | `$0.00460` → `$0.00656` | 未配监听时为静态索引 | `14.85 MiB` → `215.41 MiB` *（`13 分钟`向量化）* |
| **KB-RAG（`kb-rag-agent`）** | **97.1%** | **97.9%** *(`100%` `pass^3`)* | **100.0%** *(`91.7%` `pass^3`)* | `$0.00553` → `$0.00644` | **6/6 严格通过** *（0 过期泄露）* | **0 B** → **0 B** *（`<1 秒`索引；DB `0/0/0`）* |

> **坦诚权衡说明：** `long-context-1m` 在 `scale_kb_v2` 上与 KB-RAG 打平（`97.9%`，`p = 1.0000`，`1,733 ms`），但命中缓存成本高 `7.6×`、改稿未命中缓存高 `28.6×`，每次请求外发 `2.10 MiB` 带行号全文（原始库 `1.91 MiB`），且在 `6,557` 篇语料上直接触发 HTTP 400 超窗（`11.44×` 1M）。同等算力的 `agentic-open` 在 `obsidian_help_v1` 上与 KB-RAG 打平（`100.0%`，`p = 1.0000`），且 p50 延迟略快（`3,089 ms` 对比 `3,478 ms`）、`pass^3` 更高（`100.0%` 对比 `91.7%`）、Rubric #3 蕴含更高（`98.4%` 对比 `96.7%`）；但单条成本略高（`$0.00656` 对比 `$0.00644`）、服务端需持久化 `215.41 MiB`（`13 分钟` MPS 向量化对比 `<1 秒`本地索引），且在 `scale_kb_v2` 的 `pass^3`（`75.0%` 对比 `100.0%`）、时效替代链（`66.7%` 对比 `100.0%`）、p50/p95 延迟（`3,413 / 8,853 ms` 对比 `3,049 / 6,620 ms`）以及 Rubric #3 蕴含（`91.3%` 对比 `100.0%`）上均落后。完整数据表、精确 `p` 值、Rubric #3 判决、原始轨迹与所有失败案例请见 [`kb-eval-bench/RESULTS.zh-CN.md`](https://github.com/knowledge-base-rag/kb-eval-bench/blob/main/RESULTS.zh-CN.md)。

---

## 1. 零云端独立本地 MCP 服务（`kb-rag-agent mcp`）

你可以将 `kb-rag-agent` 完全离线运行为本地 stdio MCP 服务，直接服务于 Obsidian 知识库或任意 Markdown 文件夹——无需部署 KB-RAG 服务器，也无需注册账号。

### 安装二进制文件

```bash
# macOS / Linux（免 sudo；仅安装二进制至 ~/.local/bin，不启动云端引导）
curl -fsSL https://raw.githubusercontent.com/knowledge-base-rag/kb-rag-agent/main/packaging/unix/install.sh | bash -s -- --no-setup
```

或从源码编译（需要 Rust 1.99+）：

```bash
cargo build --release --locked -p kb-agent --bin kb-rag-agent
```

### 直接启动或挂载多个文件夹

```bash
# 单个目录（PDF/DOCX 默认启用严格隔离审阅）
kb-rag-agent mcp --vault ~/Documents/ObsidianVault

# 多个命名挂载点（各挂载点拥有独立的规范路径根目录，彼此隔离）
kb-rag-agent mcp \
  --vault notes=~/Documents/ObsidianVault \
  --vault papers=~/Research/MarkdownNotes

# 可选开启已核验 PDF/DOCX 自动索引，与 Markdown 一并检索
kb-rag-agent mcp --vault ~/Documents/ObsidianVault --ingest-mode auto-verified-only

# 运行时排除非正文目录，无需在知识库内新建 .kb-rag-ignore
kb-rag-agent mcp \
  --vault ~/Documents/ObsidianVault \
  --exclude-glob '_templates/**' \
  --exclude-glob 'archive/**'

# 在代码仓库内挂载项目知识库（使用仓内工具描述及可选自定义说明）
kb-rag-agent mcp \
  --vault docs=./docs \
  --vault-scope in-repo \
  --instructions "Use these tools to search and verify citations in the project knowledge base."
```

本地 stdio 服务提供 5 个经过核验的只读 MCP 工具，全部日志严格输出到 `stderr` 以确保 `stdout` 仅承载干净的 JSON-RPC 2.0 消息（并支持 `SIGTERM` 优雅退出）：

| 工具名 | 用途 |
| --- | --- |
| `vault_search` | 混合 BM25（保留原子标识符、精确字面加权与长短文档校准）、可选量化语义向量 + RRF 融合、标题/标签/别名匹配，以及基于双链、标准 Markdown 链接与 Pandoc 引文的 HippoRAG 图谱 PPR。支持 `path_prefix`、`tag`、`frontmatter`、`as_of`、`as_of_field` 与 `strict_as_of`，并回显 `filters_applied`。 |
| `vault_list` | 列出已索引的笔记与目录，支持按 `path_prefix`（或 `prefix`）、`tag`、`frontmatter`、`as_of`、`as_of_field` 与 `strict_as_of` 过滤。 |
| `vault_grep` | 在已索引笔记中执行精确字面或有界 Rust 正则检索，支持 `path_prefix`、`tag`、`frontmatter`、`as_of`、`as_of_field` 与 `strict_as_of` 过滤。 |
| `vault_read_verified` | 按限定行号范围读取允许访问的笔记，返回带行号的逐字原文、确定性 `[E#]` 定位符（`path:start-end`）以及片段 SHA-256 + BLAKE3 校验和。强制执行敏感文件屏蔽、`_staging/` 隔离、`--exclude-glob` 与符号链接边界校验。 |
| `vault_status` | 返回不含正文的轻量元数据（挂载点列表、各挂载点与总笔记数、附件数、索引版本号、被屏蔽敏感文件数、暂存文件数及文件监听状态），支持传 `refresh: true` 按需重扫。 |

#### 仓库内知识库挂载与运行时排除

- **`--vault-scope <external|in-repo>`**（环境变量 `KB_RAG_MCP_VAULT_SCOPE`，默认 `external`）：控制 MCP `initialize` 说明与 `tools/list` 描述。挂载个人/工作区外笔记时保持默认 `external`，让编程智能体在当前代码库内继续使用原生 `rg`/`glob`/`read_file`；挂载仓库内的项目文档或研究知识库时改用 `in-repo`。
- **`--instructions <TEXT>`**（环境变量 `KB_RAG_MCP_INSTRUCTIONS`）：自定义发送给 MCP 客户端的 `initialize` `instructions` 文案。
- **`--exclude-glob <GLOB>`**（可在 `mcp`、`search`、`status` 中重复传入）：在索引构建、热重载、全部 MCP 工具及一次性 CLI 查询中排除匹配的相对路径（如 `--exclude-glob '_templates/**' --exclude-glob 'archive/**'`），无需在目录内新建或修改 `.kb-rag-ignore`。

### 一次性本地命令行查询（`kb-rag-agent search` 与 `kb-rag-agent status`）

无需常驻 MCP 服务或云端隧道，即可在终端、CI 任务或脚本中直接检索或查看目录状态：

```bash
# 本地排序检索（支持可读输出或与 MCP vault_search 结构一致的 --json）
kb-rag-agent search "revenue recognition" \
  --vault ~/Documents/ObsidianVault \
  --path-prefix research \
  --tag finance \
  --frontmatter company=AAPL \
  --as-of 2025-03-15 \
  --as-of-field known_at_ts \
  --as-of-no-mtime-fallback \
  --limit 10 \
  --json

# 零正文知识库状态检查（支持多挂载汇总与带过滤条件的笔记计数）
kb-rag-agent status \
  --vault notes=~/Documents/ObsidianVault \
  --vault papers=~/Research/Notes \
  --as-of 2025-03-15 \
  --json
```

`--frontmatter` 可重复指定，支持 `=`、`!=`、`>=`、`<=`、`>`、`<` 与 `~=`（子串包含）。`search` 与 `status` 同样支持重复 `--exclude-glob <GLOB>`、`--path`（或 `KB_RAG_VAULT_PATH`）、`--ingest-mode`（`KB_RAG_INGEST_MODE`）及 `--as-of-no-mtime-fallback`（`KB_RAG_AS_OF_NO_MTIME_FALLBACK`）。

### 配置 Claude Desktop / Cursor / Windsurf

将以下配置加入 MCP 客户端（如 `claude_desktop_config.json`、`.cursor/mcp.json` 或 Windsurf MCP 设置）：

```json
{
  "mcpServers": {
    "obsidian-vault": {
      "command": "/Users/you/.local/bin/kb-rag-agent",
      "args": [
        "mcp",
        "--vault",
        "notes=/Users/you/Documents/ObsidianVault",
        "--vault",
        "papers=/Users/you/Research/Notes"
      ]
    }
  }
}
```

### Frontmatter 元数据与时间点（`as_of`）检索过滤

本地 stdio MCP（`vault_search`、`vault_list`、`vault_grep`）、远程 Streamable HTTP `/mcp` 与实时隧道 `SearchNotes` 均支持结构化过滤参数：

- `frontmatter`：作用于 YAML frontmatter 字段的 `{ "key", "op", "value" }` 过滤数组。
- `as_of`：ISO-8601 日期/时间戳截止点，执行**闭锁式时间点检索**（要求 `note_ts <= cutoff_ts`，自动排除无日期笔记、在截止点当天或之前已被替代的旧笔记，以及在截止点前已过期的笔记）。
- `as_of_field`：可选 frontmatter 时间字段名（如 `known_at_ts`）。未指定时按序查找 `known_at_ts`、`effective_date`、`published_at`、`published`、`upload_date`、`date`、`updated`、`created`、`year`（支持 ISO 日期、紧凑 `YYYYMMDD` 与 4 位年份 `YYYY`），最后才回退到文件系统 `mtime`（`updated_at`），除非开启严格模式。
- `strict_as_of`：可选布尔开关（需配合 `as_of`），开启后闭锁排除缺乏显式 frontmatter 时间戳的笔记，不再回退到可变的文件系统 `mtime`。若需在整进程内全局启用严格时间点回放（如新克隆的 git 仓库或 worktree），可在 `mcp`/`search`/`status`/`run`/`serve-once` 中传入 `--as-of-no-mtime-fallback`（或设置 `KB_RAG_AS_OF_NO_MTIME_FALLBACK=true` / `config.json` 中 `"as_of_no_mtime_fallback": true`；传入 `--as-of-no-mtime-fallback=false` 可覆盖环境变量或配置默认值）。

所有过滤条件统一作用于 BM25、量化语义向量、RRF 融合、子串回退、命中外链与 HippoRAG 图谱 PPR。隧道注册时，`kb-rag-agent` 会声明 `search_filters` 与 `strict_as_of` 能力并在检索响应中回显 `filters_applied`，以便服务端在连接旧版 `kb-rag-agent` 时闭锁拒绝（fail closed），绝不静默丢弃过滤条件。

```json
{
  "query": "revenue recognition guidance",
  "frontmatter": [{ "key": "company", "op": "eq", "value": "AAPL" }],
  "as_of": "2025-03-15",
  "as_of_field": "known_at_ts"
}
```

### 开启本地混合语义检索（可选）

默认情况下，`kb-rag-agent` 使用纯 Rust BM25、双链解析与字面/正则检索在本地建索引。如需在**零云端独立 `mcp` 模式**下叠加经 RRF 融合的本地稠密语义召回（无需 `config.json` 或 `link`），直接在 MCP 客户端配置中传入 `KB_RAG_AGENT_EMBEDDINGS_*` 环境变量即可：

```json
{
  "mcpServers": {
    "obsidian-vault": {
      "command": "/Users/you/.local/bin/kb-rag-agent",
      "args": ["mcp", "--vault", "/Users/you/Documents/ObsidianVault"],
      "env": {
        "KB_RAG_AGENT_EMBEDDINGS_PROVIDER": "ollama",
        "KB_RAG_AGENT_EMBEDDINGS_BASE_URL": "http://127.0.0.1:11434/v1",
        "KB_RAG_AGENT_EMBEDDINGS_MODEL": "bge-m3"
      }
    }
  }
}
```

E5 系列模型（如 `intfloat/multilingual-e5-small`）会自动添加 `query: ` / `passage: ` 前缀并套用校准后的 `0.78` 默认 `min_cosine` 阈值（可通过 `KB_RAG_AGENT_EMBEDDINGS_PREFIX_MODE` 与 `KB_RAG_AGENT_EMBEDDINGS_MIN_COSINE` 覆盖）。若已通过 `setup` 或 `link` 绑定了 `config.json`，也可执行 `kb-rag-agent configure-llm` 同级的 `kb-rag-agent configure-embeddings` 持久化配置（执行 `kb-rag-agent configure-embeddings --clear` 即可切回纯 BM25）。

#### 免 Ollama 内置端侧向量推理（可选特性 `--features local-embed`）

如果希望用**纯 Rust（`candle`）在进程内直接完成多语言稠密语义检索，且不依赖 Ollama、C++ 运行库或 ONNX 动态库**，可在编译安装时开启可选的 `local-embed` Cargo 特性（预编译 GitHub Release 默认保持关闭，以维持默认二进制体积精简）：

```bash
# 从源码编译（或通过 cargo install kb-agent --features local-embed 安装）
cargo build --release --locked -p kb-agent --bin kb-rag-agent --features local-embed

# 下载并经 SHA-256 校验 intfloat/multilingual-e5-small 至 ~/.cache/kb-rag-agent/models/
# 同时写入 config.json（独立 MCP 模式可传 --download-only）
kb-rag-agent enable-semantic

# 或直接启用内置端侧向量运行零云端独立 MCP
kb-rag-agent mcp --local-embed --vault /Users/you/Documents/ObsidianVault
```

- **首次下载后 100% 离线复用：** 模型权重（`config.json`、`tokenizer.json`、`model.safetensors`，`intfloat/multilingual-e5-small` 共 `465.1 MiB`）经 SHA-256 校验后原子写入 `~/.cache/kb-rag-agent/models/<org>/<repo>/`（可通过 `KB_RAG_AGENT_MODELS_CACHE_DIR` / `KB_RAG_AGENT_HF_ENDPOINT` 自定义），此后彻底离线复用，零网络请求。
- **可控内存占用与空闲自动卸载：** 纯安全 Rust 流式加载 safetensors（零 `unsafe` mmap、零整文件双份缓存）结合按长度分桶微批处理，让真实权重下 `intfloat/multilingual-e5-small` 建索引峰值 RSS 控制在 `~884 MiB` 以内（驻留常驻内存约 `~637 MiB`），空闲 `300s` 后自动释放模型权重（`--idle-unload-secs` / `KB_RAG_AGENT_EMBEDDINGS_IDLE_UNLOAD_SECS`，设为 `0` 则常驻），物理内存回落至 `~38 MiB`，同时保持量化 `i8` 向量索引在线并在下次提问时无感离线重载。
- **同等隐私保障：** 向量经标量 `i8` 量化后仅缓存在本机（`0600` 权限），**不落盘任何笔记正文**，**0 字节原文或向量离开你的设备**。
- **发布打包策略（`v0.12.0`）：** 预编译 GitHub Release 与 GHCR 容器镜像继续发布精简默认版（strip 后 `20.09 MiB` / `.gz` `8.40 MiB`，开启 `local-embed` 后为 `23.40 MiB` / `9.51 MiB` 且干净编译耗时约 `2.4×`），同时 CI 每次提交都会强制执行 `--features local-embed` 下的 `cargo clippy` 与 `cargo test`。需要免 Ollama 进程内向量的用户可通过 `cargo install kb-agent --features local-embed` 按需编译；已部署 Ollama/LM Studio/vLLM 的用户使用默认预编译二进制即可直接开启混合语义检索。

### 可选本地知识库个性化适配（`kb-rag-agent adaptation`）

将个人缩写词典、同义词与常用枢纽笔记严格保存在本机（位于 `~/.cache/kb-rag-agent/adaptation/<vault-fingerprint>.json`，`0600` 权限，**默认关闭**，**0 B 经隧道或 MCP 上传**，绝不修改任何笔记文件）：

```bash
# 添加知识库局部缩写/同义词扩展（有界、确定性、单跳）
kb-rag-agent adaptation glossary-add K8S kubernetes --vault ~/Documents/ObsidianVault
kb-rag-agent adaptation glossary-add NISA jp_new_nisa --vault ~/Documents/ObsidianVault
kb-rag-agent adaptation glossary-add CR "closed route" --vault ~/Documents/ObsidianVault

# 置顶经确认的本地核心枢纽笔记（严格遵循目录范围、frontmatter 与 as_of 过滤）
kb-rag-agent adaptation hub-pin architecture/overview.md --weight 1.0 --vault ~/Documents/ObsidianVault

# 随时开启、检查、停用或彻底重置
kb-rag-agent adaptation enable --vault ~/Documents/ObsidianVault
kb-rag-agent adaptation inspect --vault ~/Documents/ObsidianVault --json
kb-rag-agent adaptation disable --vault ~/Documents/ObsidianVault
kb-rag-agent adaptation reset --vault ~/Documents/ObsidianVault
```

可通过 `KB_RAG_ADAPTATION_DIR` 与 `KB_RAG_ADAPTATION_ENABLED=false` 按进程覆盖目录或禁用（另支持 `kb-rag-agent adaptation status|glossary-remove|hub-unpin`）。

---

## 2. 零信任本地 PDF 与 DOCX 解析

`kb-rag-agent` 直接在你的本机通过 **纯 Rust、无 LLM、无 C/C++ FFI** 管线（`pdf_oxide`、`zip`、`quick-xml`）解析 `.pdf` 与 `.docx` 文档：

- **解析器与内容纵深加固：** 文件魔数校验，文件体积、页数、压缩包条目数、解压体积与压缩比多重上限，XXE 拒绝，panic 隔离，敏感凭据自动隔离，DOCX 修订删除内容（`w:del`）与隐藏文本（`w:vanish`）剥离，以及 PDF 逐页质量评级（识别隐藏文字、极小字号、扫描图片页与 CJK 乱码），对不可读页面输出诚实的拒答占位符，而非静默吐出垃圾文本。
- **结构化页码与章节引用：** 生成带类型的 `SourceLocator`（`DocumentPage` `#page=<N>:<start>-<end>` 与 `DocumentSection` `#section=<idx>:<start>-<end>`），并实时比对磁盘源文件的 BLAKE3 哈希——一旦源文件被修改或损坏，立即闭锁拒绝，绝不泄露过期事实。

### 严格隔离审阅模式（默认 —— `--ingest-mode quarantine`）

默认（`quarantine`）下，原始 `.pdf`/`.docx` 不会未经人工确认就进入线上问答：

```bash
# 1. 将本地 PDF/DOCX 确定性提取至 _staging/
kb-rag-agent ingest run --vault ~/Documents/Notes

# 2. 检查逐页提取评级、缓存状态与源文件变更状态
kb-rag-agent ingest status --vault ~/Documents/Notes

# 3. 核验哈希并将已审阅草稿正式发布到知识库
kb-rag-agent ingest approve _staging/contract.md --vault ~/Documents/Notes --dest contracts/2026
# 若希望保留未核验页面的显式拒答占位，可附加 --allow-partial-verified
```

### 可选自动验证模式（`--ingest-mode auto-verified-only`）

在 `kb-rag-agent run`、`mcp`、`serve-once` 或 `ingest run --mode auto-verified-only` 中传入 `--ingest-mode auto-verified-only`（或设置 `KB_RAG_INGEST_MODE=auto-verified-only`），即可将校验通过的 PDF/DOCX 页面自动写入本机 BLAKE3 增量缓存，未通过页面继续保持显式拒答占位：

```bash
kb-rag-agent run --ingest-mode auto-verified-only
```

---

## 3. 接入 KB-RAG 网页工作台（实时出站隧道 + 本地密钥中继）

当需要在手机、平板或团队浏览器上随时问答本地知识库时，只需通过纯出站 HTTPS/SSE 隧道（443 端口，无需开放任何入站端口）将 `kb-rag-agent` 连至托管或自建 KB-RAG 服务：

```bash
# 交互式引导配置（macOS / Linux / Windows）
kb-rag-agent setup

# 如连接自建 KB-RAG 服务，通过 --server 或 KB_RAG_SERVER 指定地址
KB_RAG_SERVER=https://kb.example.com kb-rag-agent setup --ask-server
```

### 本机零知识 Agent LLM 中继与中国/全球无数据留存（ZDR）预设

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

#### 可选第三方 ChatGPT（Codex）OAuth 登录

如果你希望在遵守 OpenAI 服务条款的前提下，直接使用个人 ChatGPT 订阅而非 API Key 或本地模型：

```bash
# 桌面浏览器 PKCE 登录
kb-rag-agent login-openai

# 无头主机 / SSH / Docker / NAS（OpenAI 设备码登录）
kb-rag-agent login-openai --device
```

`kb-rag-agent` 会如实标识自身为 `"kb-rag-agent"`（`originator`），支持通过 `KB_RAG_OPENAI_OAUTH_CLIENT_ID` 覆盖客户端 ID，并将 OAuth 令牌严格保存在本机 `config.json` 中。

---

## 4. 后台服务与 Docker / NAS 部署

### 免管理员后台服务（macOS / Linux / Windows）

```bash
kb-rag-agent service install     # macOS launchd、Linux systemd --user 或 Windows 任务计划程序
kb-rag-agent service status      # 查看运行状态、PID、配置与日志路径
kb-rag-agent service logs -f     # 实时跟踪代理日志
kb-rag-agent service uninstall   # 停止并移除后台服务（绝不触碰你的知识库文件）
```

### macOS / Linux 一行安装脚本

```bash
curl -fsSL https://raw.githubusercontent.com/knowledge-base-rag/kb-rag-agent/main/packaging/unix/install.sh | bash
```

脚本会从 GitHub Releases 下载对应架构的压缩包，核验 `SHA256SUMS.txt`，规避 macOS 浏览器隔离属性，安装到 `~/.local/bin/kb-rag-agent` 并启动 `kb-rag-agent setup`。

### Windows PC（无需管理员权限）

前往 [GitHub Releases](https://github.com/knowledge-base-rag/kb-rag-agent/releases) 下载 `kb-rag-agent-windows-x86_64.zip`，解压后双击 `Start-KB-RAG-Agent.cmd` 即可（支持本地路径、映射网络盘 `Z:\...` 以及 UNC 共享路径 `\\nas\share`）。

### Docker / NAS（群晖 Synology、威联通 QNAP、TrueNAS —— `linux/amd64` 与 `linux/arm64`）

本仓库直接发布多架构镜像至 `ghcr.io/knowledge-base-rag/kb-rag-agent`：

```bash
docker pull ghcr.io/knowledge-base-rag/kb-rag-agent:latest
```

加固版只读 Compose 模板见 [packaging/docker/docker-compose.agent.yml](packaging/docker/docker-compose.agent.yml)（`read_only: true`、`cap_drop: [ALL]`、非 root UID `10001`、知识库以 `:ro` 只读挂载）。

### 团队 7×24 小时无头常驻部署（`systemd` 与 Docker `:ro`）

需要把团队共享知识库部署在 Linux 虚拟机或 NAS 上持续在线，避免笔记本合盖休眠断连？请查看 [无头常驻团队部署指南](docs/HEADLESS_TEAM_AGENT.zh-CN.md)（[English](docs/HEADLESS_TEAM_AGENT.md)）及加固参考单元 [`packaging/unix/kb-rag-agent.service`](packaging/unix/kb-rag-agent.service)。

---

## 5. 工作区架构与可复现构建

本仓库为包含 3 个 crate 的独立 Rust 工作区，无任何闭源服务端依赖：

| Crate | 职责 |
| --- | --- |
| [`crates/kb-agent`](crates/kb-agent) | `kb-rag-agent` 主程序：多根目录扫描器、文件监听、纯 Rust PDF/DOCX 提取与 BLAKE3 缓存、本地混合 BM25 + 语义索引、YAML frontmatter 与 `as_of` 时间点过滤引擎、stdio MCP 服务、出站隧道客户端、本机 Agent LLM 中继（中国/全球 ZDR 预设）、后台服务安装器、SHA-256 更新器与 `_staging/` 初始化工具 |
| [`crates/kb-vault`](crates/kb-vault) | 纯 Rust Markdown 解析器、YAML frontmatter 与双链解析、BM25 分词器、正则/字面检索与知识库地图 |
| [`crates/kb-sync`](crates/kb-sync) | 隧道线协议（`search_filters` 能力协商与 `filters_applied` 回显）、带类型 `SourceLocator`（`MarkdownLines`、`DocumentPage`、`DocumentSection`）、SemVer 版本比较、路径规范化、规范符号链接防越界、硬编码敏感文件与 `.kb-rag-ignore` 规则、共享 MCP 契约 |

### 核验发布产物、按需自动更新、SLSA 构建证明与容器 SBOM

每个发布压缩包与多架构容器镜像均由固定 SHA 的 GitHub Actions 工作流 [`.github/workflows/release.yml`](.github/workflows/release.yml) 构建（内置可选、由密钥门控的 macOS Developer ID 公证与 Windows Authenticode 签名挂钩），并附带 `SHA256SUMS.txt`、已签名的 **SLSA 构建溯源证明**（`actions/attest-build-provenance`）以及 Docker **SBOM + provenance** 清单。

为保障受管及企业办公电脑的安全策略，**空闲后台自动更新默认关闭（按需开启）**——除非你显式传入 `--auto-update`（或在环境变量设置 `KB_RAG_AUTO_UPDATE=1` / 在 `config.json` 配置 `"auto_update": true`），`kb-rag-agent run` 绝不会静默替换本机二进制文件。你随时可以通过 `kb-rag-agent update` 手动按需升级（强制执行闭锁式 SHA-256 校验，并支持通过 `--sha256sums SHA256SUMS.txt` 交叉核验）：

```bash
# 手动检查或执行按需升级（可选交叉核验本地 SHA256SUMS.txt）
kb-rag-agent update --check
kb-rag-agent update --sha256sums SHA256SUMS.txt

# 如需开启空闲后台自动更新，显式传入 --auto-update（默认关闭）
kb-rag-agent run --auto-update

# 核验下载的发布压缩包（SHA-256 校验和 + SLSA 构建溯源证明）
sha256sum -c SHA256SUMS.txt
gh attestation verify kb-rag-agent-macos-aarch64.tar.gz --repo knowledge-base-rag/kb-rag-agent

# 核验 GHCR 多架构容器镜像（SLSA 溯源证明 + 随附 SBOM）
gh attestation verify oci://ghcr.io/knowledge-base-rag/kb-rag-agent:0.12.2 \
  --repo knowledge-base-rag/kb-rag-agent
docker buildx imagetools inspect --format '{{json .SBOM}}' \
  ghcr.io/knowledge-base-rag/kb-rag-agent:0.12.2

# 运行完整本地测试与供应链安全检查
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check

# 从源码构建 Release 二进制
cargo build --release --locked -p kb-agent --bin kb-rag-agent
```

---

## 相关文档、社区与开源协议

- [kb-eval-bench](https://github.com/knowledge-base-rag/kb-eval-bench/blob/main/README.zh-CN.md) — 开源黑盒引用核验与个人知识库评测基准（`MIT OR Apache-2.0`）。
- [docs/HEADLESS_TEAM_AGENT.zh-CN.md](docs/HEADLESS_TEAM_AGENT.zh-CN.md)（[English](docs/HEADLESS_TEAM_AGENT.md)）— Linux 虚拟机与 NAS 7×24 小时无头常驻团队部署指南（`systemd` 与 Docker `:ro`）。
- [THREAT_MODEL.md](THREAT_MODEL.md) — 如实界定隐私、持久化、传输与文件系统安全边界。
- [SECURITY.md](SECURITY.md) — 安全漏洞披露政策与受支持版本。
- [CONTRIBUTING.md](CONTRIBUTING.md) — 开发环境搭建、安全不变量与贡献指南。
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — Contributor Covenant v2.1 社区行为准则。
- [CHANGELOG.md](CHANGELOG.md) — 版本发布历史与 `v0.12.2` 更新说明。
- 采用 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE) 双重开源协议，由您任选其一。
