======================================================================
  KB-RAG Live Tunnel Agent — macOS & Linux Quickstart (Zero Sudo)
  KB-RAG 本地隧道客户端 — macOS / Linux 快速上手指南（无需 sudo）
======================================================================

FIRST-RUN macOS GATEKEEPER TIP / 首次运行 macOS 安全提示:
  EN: Browser downloads (Safari/Chrome) attach macOS `com.apple.quarantine`
      to unsigned beta binaries. Before running from an extracted browser
      archive, clear the quarantine attribute on this folder:
        xattr -dr com.apple.quarantine ./kb-rag-agent
      (Tip: Installing via `curl` / `install.sh` avoids quarantine completely.)

  中文: 通过 Safari/Chrome 下载未签名测试版时，macOS 会附加隔离属性。
        解压后首次运行前，请在终端执行：
          xattr -dr com.apple.quarantine ./kb-rag-agent
        （提示：使用 curl 运行 install.sh 安装可完全避免隔离弹窗。）

[ENGLISH] 2-Step Guided Setup (Zero Sudo)
----------------------------------------------------------------------
1. Move `kb-rag-agent` to a directory on your PATH (e.g. ~/.local/bin):
     mkdir -p ~/.local/bin
     cp ./kb-rag-agent ~/.local/bin/kb-rag-agent
     chmod +x ~/.local/bin/kb-rag-agent

   (On macOS, if downloaded via browser, run first:)
     xattr -dr com.apple.quarantine ~/.local/bin/kb-rag-agent

2. Run the guided interactive setup wizard:
     ~/.local/bin/kb-rag-agent setup

   The wizard walks you through:
   - Step 1/4 — Agent Token (`kbr_live_...` generated once in KB-RAG)
   - Step 2/4 — Obsidian Vault folder (drag-and-drop or type `~/path/to/vault`)
   - Step 3/4 — Optional local Zero-Knowledge Agent LLM Relay
                (DeepSeek, Alibaba Bailian Global/CN, Tencent TokenHub,
                 Volcano Engine Ark, OpenRouter, Fireworks AI, Zhipu GLM,
                 OpenAI, local Ollama, Custom, or optional ChatGPT Codex OAuth
                 — stored in 0600 config.json, never sent to the KB-RAG server)
   - Step 4/4 — Zero-sudo background service auto-start on login:
                * macOS: launchd (`~/Library/LaunchAgents/com.kbrag.agent.plist`)
                * Linux: systemd --user (`~/.config/systemd/user/kb-rag-agent.service`)

Background Service Management (Zero Sudo):
  kb-rag-agent service install     # Install & start background service
  kb-rag-agent service status      # Check live running status & paths
  kb-rag-agent service logs -f     # View or follow agent logs
  kb-rag-agent service uninstall   # Stop & remove service (NEVER touches vault!)
                                   # Add --purge-config to also delete config.json

Logs, Auto-Update & Privacy:
- macOS logs: ~/Library/Logs/kb-rag-agent/agent.log
- Linux logs: ~/.local/state/kb-rag-agent/agent.log
- Config:     ~/.config/kb-rag-agent/config.json (mode 0600)
- Auto-Update: Opt-in (disabled by default for managed/corporate laptop safety).
               Run `kb-rag-agent update --check` / `kb-rag-agent update` for
               SHA-256-verified on-demand updates, or opt in to idle updates with
               `--auto-update` or `"auto_update": true` in config.json.
- Zero-Retention: 0 bytes of your notes, attachments, or API keys are ever
                  stored on the KB-RAG server. `.env`, `*.key`, `*.pem`, and
                  `id_rsa*` are skipped automatically.


======================================================================
[简体中文] 2 步引导配置（无需 sudo / 无需开放端口）
----------------------------------------------------------------------
1. 将 `kb-rag-agent` 复制到用户可执行目录（例如 ~/.local/bin）：
     mkdir -p ~/.local/bin
     cp ./kb-rag-agent ~/.local/bin/kb-rag-agent
     chmod +x ~/.local/bin/kb-rag-agent

   （macOS 浏览器下载时请先解除隔离属性：）
     xattr -dr com.apple.quarantine ~/.local/bin/kb-rag-agent

2. 运行交互式引导向导：
     ~/.local/bin/kb-rag-agent setup

   向导将依次引导你完成：
   - 第 1/4 步 — 粘贴一次性客户端密钥（kbr_live_...）
   - 第 2/4 步 — 输入或拖入你的 Obsidian 笔记文件夹（支持 ~/...）
   - 第 3/4 步 — 可选配置本地零知识 Agent LLM 中继（支持 DeepSeek、阿里云百炼国际/国内、
                 腾讯云 TokenHub、火山引擎方舟 Ark、OpenRouter、Fireworks AI、智谱 GLM、
                 OpenAI、本地 Ollama、自定义地址或可选 ChatGPT Codex OAuth；
                 密钥仅存于 0600 权限的 config.json，绝不上传至服务器）
   - 第 4/4 步 — 安装零 sudo 开机自启后台服务：
                 * macOS：launchd（~/Library/LaunchAgents/com.kbrag.agent.plist）
                 * Linux：systemd --user（~/.config/systemd/user/kb-rag-agent.service）

后台服务管理命令（全程无需 sudo）：
  kb-rag-agent service install     # 安装并启动后台服务
  kb-rag-agent service status      # 查看服务运行状态与路径
  kb-rag-agent service logs -f     # 查看或实时跟踪运行日志
  kb-rag-agent service uninstall   # 停止并卸载服务（绝不触碰任何笔记文件；
                                   # 如需同时删除 config.json 请加 --purge-config）
