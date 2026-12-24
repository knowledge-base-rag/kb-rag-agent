# 本地 MCP 服务、命令行检索、过滤条件与混合语义检索

[English](LOCAL_MCP_AND_SEARCH.md) · [简体中文](LOCAL_MCP_AND_SEARCH.zh-CN.md)

将 `kb-rag-agent` 完全离线运行为本地 stdio MCP 服务或一次性 CLI 工具，直接服务于 Obsidian 知识库与任意 Markdown 目录——无需 KB-RAG 服务端或账号。

---

## 1. 独立本地 MCP 服务（`kb-rag-agent mcp`）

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

### 仓库内知识库挂载与运行时排除

- **`--vault-scope <external|in-repo>`**（环境变量 `KB_RAG_MCP_VAULT_SCOPE`，默认 `external`）：控制 MCP `initialize` 说明与 `tools/list` 描述。挂载个人/工作区外笔记时保持默认 `external`，让编程智能体在当前代码库内继续使用原生 `rg`/`glob`/`read_file`；挂载仓库内的项目文档或研究知识库时改用 `in-repo`。
- **`--instructions <TEXT>`**（环境变量 `KB_RAG_MCP_INSTRUCTIONS`）：自定义发送给 MCP 客户端的 `initialize` `instructions` 文案。
- **`--exclude-glob <GLOB>`**（可在 `mcp`、`search`、`status` 中重复传入）：在索引构建、热重载、全部 MCP 工具及一次性 CLI 查询中排除匹配的相对路径，无需在目录内新建或修改 `.kb-rag-ignore`。

### 客户端配置（Claude Desktop / Cursor / Windsurf）

将以下配置加入 `claude_desktop_config.json`、`.cursor/mcp.json` 或 Windsurf MCP 设置：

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

---

## 2. 一次性本地命令行查询（`kb-rag-agent search` 与 `kb-rag-agent status`）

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

---

## 3. Frontmatter 元数据与时间点（`as_of`）过滤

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

---

## 4. 开启本地混合语义检索（可选）

默认情况下，`kb-rag-agent` 使用纯 Rust BM25、双链/引文图谱解析与字面/正则检索在本地建索引。如需在**零云端独立 `mcp` 模式**下叠加经 RRF 融合的本地稠密语义召回（无需 `config.json` 或 `link`），直接在 MCP 客户端配置中传入 `KB_RAG_AGENT_EMBEDDINGS_*` 环境变量即可：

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

E5 系列模型（如 `intfloat/multilingual-e5-small`）会自动添加 `query: ` / `passage: ` 前缀并套用校准后的 `0.78` 默认 `min_cosine` 阈值（可通过 `KB_RAG_AGENT_EMBEDDINGS_PREFIX_MODE` 与 `KB_RAG_AGENT_EMBEDDINGS_MIN_COSINE` 覆盖）。若已绑定 `config.json`，也可执行 `kb-rag-agent configure-embeddings` 持久化配置（执行 `kb-rag-agent configure-embeddings --clear` 即可切回纯 BM25）。

### 免 Ollama 内置端侧向量推理（`--features local-embed`）

如果希望用**纯 Rust（`candle`）在进程内直接完成多语言稠密语义检索，且不依赖 Ollama、C++ 运行库或 ONNX 动态库**，可在编译安装时开启可选的 `local-embed` Cargo 特性（预编译默认版本保持关闭以维持体积精简）：

```bash
# 从源码编译（或通过 cargo install kb-agent --features local-embed 安装）
cargo build --release --locked -p kb-agent --bin kb-rag-agent --features local-embed

# 下载并经 SHA-256 校验 intfloat/multilingual-e5-small 至 ~/.cache/kb-rag-agent/models/
# 同时写入 config.json（独立 MCP 模式可传 --download-only）
kb-rag-agent enable-semantic

# 或直接启用内置端侧向量运行零云端独立 MCP
kb-rag-agent mcp --local-embed --vault /Users/you/Documents/ObsidianVault
```

- **首次下载后 100% 离线复用：** 模型权重（`config.json`、`tokenizer.json`、`model.safetensors`，`intfloat/multilingual-e5-small` 共 `465.1 MiB`）经 SHA-256 校验后原子写入 `~/.cache/kb-rag-agent/models/<org>/<repo>/`（可通过 `KB_RAG_AGENT_MODELS_CACHE_DIR` / `KB_RAG_AGENT_HF_ENDPOINT` 自定义）。
- **空闲自动卸载：** 纯安全 Rust 流式加载 safetensors，在空闲 `300s` 后自动释放模型权重（`--idle-unload-secs` / `KB_RAG_AGENT_EMBEDDINGS_IDLE_UNLOAD_SECS`，设为 `0` 则常驻），保持量化 `i8` 向量索引在线并在下次提问时无感离线重载。
- **同等隐私保障：** 向量经标量 `i8` 量化后仅缓存在本机（`0600` 权限），不落盘任何笔记正文，0 字节离开你的设备。

---

## 5. 可选本地知识库个性化适配（`kb-rag-agent adaptation`）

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
