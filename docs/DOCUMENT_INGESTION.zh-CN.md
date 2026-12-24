# 零信任本地 PDF 与 DOCX 解析指南

[English](DOCUMENT_INGESTION.md) · [简体中文](DOCUMENT_INGESTION.zh-CN.md)

`kb-rag-agent` 直接在你的本机通过**纯 Rust、无 LLM、无 C/C++ FFI** 管线（`pdf_oxide`、`zip`、`quick-xml`）解析 `.pdf` 与 `.docx` 文档，原始文件绝不离开本机上传至云端解析服务。

---

## 安全与提取保障

- **解析器与内容纵深加固：** 文件魔数校验，文件体积、页数、压缩包条目数、解压体积与压缩比多重上限，XXE 拒绝，panic 隔离，敏感凭据自动隔离，以及 DOCX 修订删除内容（`w:del`）与隐藏文本（`w:vanish`）剥离。
- **PDF 逐页质量评级：** 识别隐藏文字、极小字号注入、扫描图片页与 CJK 乱码，对不可读页面输出诚实的显式拒答占位符，而非静默吐出垃圾文本。
- **结构化页码与章节引用：** 生成带类型的 `SourceLocator`（`DocumentPage` `#page=<N>:<start>-<end>` 与 `DocumentSection` `#section=<idx>:<start>-<end>`），写入基于 BLAKE3 的增量缓存（`INGEST_SCHEMA_VERSION=2`）并实时比对磁盘源文件的 BLAKE3 哈希——一旦源文件被修改或损坏，立即闭锁拒绝。

---

## 模式 1：严格隔离审阅（默认 —— `--ingest-mode quarantine`）

默认（`quarantine`）下，原始 `.pdf`/`.docx` 不会未经提取、检查与人工确认就进入线上问答：

```bash
# 1. 将本地 PDF/DOCX 确定性提取至 _staging/
kb-rag-agent ingest run --vault ~/Documents/Notes

# 2. 检查逐页提取评级、缓存状态与源文件变更状态
kb-rag-agent ingest status --vault ~/Documents/Notes

# 3. 核验哈希并将已审阅草稿正式发布到知识库
kb-rag-agent ingest approve _staging/contract.md --vault ~/Documents/Notes --dest contracts/2026

# 若希望保留未核验页面的显式拒答占位，可附加 --allow-partial-verified
kb-rag-agent ingest approve _staging/scan-mix.md --vault ~/Documents/Notes --dest contracts/2026 --allow-partial-verified
```

---

## 模式 2：可选自动验证模式（`--ingest-mode auto-verified-only`）

在 `kb-rag-agent run`、`mcp`、`serve-once` 或 `ingest run --mode auto-verified-only` 中传入 `--ingest-mode auto-verified-only`（或设置 `KB_RAG_INGEST_MODE=auto-verified-only`），即可将校验通过的 PDF/DOCX 页面自动写入本机 BLAKE3 增量缓存，未通过页面继续保持显式拒答占位：

```bash
# 网页工作台实时隧道 + 自动索引已核验 PDF/DOCX
kb-rag-agent run --ingest-mode auto-verified-only

# 离线本地 MCP 服务 + 自动索引已核验 PDF/DOCX
kb-rag-agent mcp --vault ~/Documents/Notes --ingest-mode auto-verified-only
```
