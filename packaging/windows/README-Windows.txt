======================================================================
  KB-RAG Live Tunnel Agent — Windows PC Quickstart (Primary Setup)
  KB-RAG 本地隧道客户端 — Windows PC 快速上手指南（簡/繁體中文）
======================================================================

FIRST-RUN SMARTSCREEN TIP / 首次运行 Windows SmartScreen 提示:
  EN: If Windows shows "Windows protected your PC" on this unsigned
      beta, click "More info" -> "Run anyway".
  中文: 若弹出「Windows 已保护你的电脑 / Windows 已保護您的電腦」，
        请点击「更多信息 -> 仍要运行」（繁體：「其他資訊 -> 仍要執行」）。

[ENGLISH] 1-Line PowerShell Install (No Unzip) OR 3-Step ZIP Setup (No Admin)
----------------------------------------------------------------------
Option A (Fastest — Zero Manual Unzip, SHA-256 Verified, PowerShell 5.1 & 7):
  Open PowerShell and run (downloads kb-rag-agent-windows-x86_64.zip, verifies
  SHA256SUMS.txt, clears Mark-of-the-Web, and launches install-windows.ps1):
    iex "& { $(irm 'https://raw.githubusercontent.com/knowledge-base-rag/kb-rag-agent/v0.12.7/packaging/windows/bootstrap.ps1') } -InstallAutoStart -RunNow"
  (Pass -Token 'kbr_live_...' or -Server 'https://...' to pre-fill values.)

Option B (ZIP Bundle — No Developer Tools Required):
1. Right-click kb-rag-agent-windows-x86_64.zip -> click "Extract All..." to
   unzip the full folder (e.g. Downloads\kb-rag-agent). Do NOT double-click
   Start-KB-RAG-Agent.cmd directly inside the Explorer ZIP preview.
2. Open the extracted folder and double-click:  Start-KB-RAG-Agent.cmd
   - First-run SmartScreen tip: Click "More info" -> "Run anyway".
   - Connects automatically to https://kb-rag.syzroy.com (no Server URL
     prompt). For a self-hosted server, run `Start-KB-RAG-Agent.cmd -AskServer`
     or paste the pre-filled install-windows.ps1 command from the KB-RAG
     Connect modal inside this folder.
3. Follow the 3 interactive steps in install-windows.ps1:
   - Step 1/3 — Agent Token (kbr_live_... generated once in KB-RAG, input hidden)
   - Step 2/3 — Obsidian Vault Folder (folder picker, local path, mapped NAS
                drive Z:\..., or UNC share \\nas\share)
   - Step 3/3 (Optional) — Cross-Device Zero-Knowledge Agent LLM Relay:
                Enter an OpenAI-compatible API key once (DeepSeek, Alibaba
                Bailian Global/CN, Tencent TokenHub, Volcano Engine Ark,
                OpenRouter, Fireworks AI, Zhipu GLM, OpenAI, local Ollama, or
                Custom) — OR choose [12] "ChatGPT (Codex OAuth)" to sign in
                via your browser with your ChatGPT Plus/Pro/Business/Enterprise
                subscription (zero API key needed; defaults to `gpt-6.3-astra`
                with `medium` reasoning effort) — so your phone, iPad, and all
                browsers chat automatically while your OAuth tokens / API key
                stay strictly on this PC (never sent to the KB-RAG server). Once
                connected, you can switch models or Codex reasoning effort live
                directly from the KB-RAG web Model Settings modal (zero restart),
                or run anytime in terminal:
                  `%LOCALAPPDATA%\kb-rag-agent\kb-rag-agent.exe login-openai`
                  (add `--model gpt-6.3-astra --reasoning-effort medium`, or
                   `--manual` if port 1455 is busy or on headless/SSH)
                  `%LOCALAPPDATA%\kb-rag-agent\kb-rag-agent.exe configure-llm`
                  (set, update, or `--clear`; restart the background agent or
                   re-run Start-KB-RAG-Agent.cmd to apply provider/key changes).

   The installer copies kb-rag-agent.exe to %LOCALAPPDATA%\kb-rag-agent,
   saves ACL-protected config to %APPDATA%\kb-rag-agent\config.json,
   optionally adds a per-user logon startup task (no UAC prompt), and
   connects automatically.

Optional Local Staging & Human Review (_inbox/ & _staging/):
- Run `%LOCALAPPDATA%\kb-rag-agent\kb-rag-agent.exe init-staging` to create
  `_inbox/`, `_staging/`, and `_staging\CONVERSION_PROMPT.md` in your vault.
- Drop raw PDF/Word/PPTX files in `_inbox/` and AI-converted Markdown drafts
  in `_staging/` (or add `review_status: pending` in YAML frontmatter) — all
  unreviewed drafts stay excluded from Q&A until you set
  `review_status: approved` (or remove the field) and move the note out of
  `_staging/` into a normal vault folder.

Zero-Retention Privacy Summary:
- 0 bytes stored on server: your notes and attachments stay on your PC/NAS
  and stream on demand only when you browse or ask a question.
- Zero stored API keys or OAuth tokens: your Agent LLM Relay API key or
  ChatGPT (Codex) OAuth tokens stay strictly in your PC's ACL-protected
  config.json (never sent to the KB-RAG server), or use per-browser BYOK
  in Model Settings.
- Read-only tunnel runtime: `kb-rag-agent run` never modifies or deletes your
  notes (optional `init-staging` only creates `_inbox/` & `_staging/` if run).
- Built-in credential guard: .env, *.key, *.pem, id_rsa*, *secret*, and
  *credentials* files are blocked automatically.
- Outbound-only HTTPS (port 443): zero open router/firewall ports required.

Logs, Updates & Uninstall:
- Auto-Update: Opt-in (disabled by default for managed/corporate PC safety).
               Run `%LOCALAPPDATA%\kb-rag-agent\kb-rag-agent.exe update` (SHA-256
               verified, zero MOTW SmartScreen re-prompts, automatic crash rollback)
               anytime locally. Opt in to idle & Vault Health remote updates with
               `--auto-update` or `"auto_update": true` in config.json.
- Logs:      %LOCALAPPDATA%\kb-rag-agent\logs\agent.log
- Releases:  https://github.com/knowledge-base-rag/kb-rag-agent/releases
- Issues:    https://github.com/knowledge-base-rag/kb-rag-agent/issues
             (never paste confidential notes, tokens, or API keys)
- Uninstall: Run uninstall-windows.ps1 (stops the agent and removes auto-start;
             never touches your Obsidian vault folder).


======================================================================
[简体中文 / 繁體中文] PowerShell 一键安装（免解压）或 3 步 ZIP 快速连接（无需管理员）
----------------------------------------------------------------------
方式 A（最快 — 免手动解压、内置 SHA-256 校验，兼容 Windows PowerShell 5.1 与 7）：
  打开 PowerShell 并运行（自动下载压缩包、校验 SHA256SUMS.txt、清除网络来源标记并启动向导）：
    iex "& { $(irm 'https://raw.githubusercontent.com/knowledge-base-rag/kb-rag-agent/v0.12.7/packaging/windows/bootstrap.ps1') } -InstallAutoStart -RunNow"
  （可附加 -Token 'kbr_live_...' 或 -Server 'https://...' 预填令牌与自建地址。）

方式 B（ZIP 压缩包 — 无需开发工具）：
1. 右键点击 kb-rag-agent-windows-x86_64.zip -> 选择「全部解压缩...」解压至任意文件夹
   （例如 下载\kb-rag-agent）。請勿在壓縮檔預覽視窗中直接雙擊執行。
2. 打开解压后的文件夹，双击运行：Start-KB-RAG-Agent.cmd
   - 首次运行 SmartScreen 提示：点击「更多信息 -> 仍要运行」
     （繁體：「其他資訊 -> 仍要執行」）。
   - 默认自动连接 https://kb-rag.syzroy.com（无需手动填写服务器地址）。
     如需连接自建服务器，请运行 `Start-KB-RAG-Agent.cmd -AskServer`，或在
     解压目录中直接粘贴 KB-RAG 连接弹窗里的 install-windows.ps1 命令。
3. 按 install-windows.ps1 向导完成 3 步配置：
   - 第 1/3 步 — 客户端令牌 / 客戶端權杖（网页中生成的 kbr_live_... 一次性令牌，输入隐藏）
   - 第 2/3 步 — Obsidian 知识库文件夹 / 知識庫資料夾（支持弹窗选择、本机路径、
                 映射磁盘 Z:\... 或 UNC 网络共享 \\nas\share）
   - 第 3/3 步（可选）— 跨设备零知识本地 Agent LLM 中继：
                 在此输入一次 OpenAI 兼容模型 API Key（支持 DeepSeek、阿里云百炼国际/
                 国内、腾讯云 TokenHub、火山引擎方舟 Ark、OpenRouter、Fireworks AI、
                 智谱 GLM、OpenAI、本机 Ollama 或自定义地址），或选择 [12]「ChatGPT
                 (Codex OAuth)」直接通过浏览器登录您的 ChatGPT Plus/Pro/Business/
                 Enterprise 订阅（无需 API Key，默认模型 `gpt-6.3-astra`，推理强度
                 `medium`），手机、iPad 与所有浏览器即可零粘贴直接问答；OAuth 令牌与
                 密钥仅保存在本机（绝不发送到 KB-RAG 服务器）。连接后可直接从网页「模型设置」弹窗实时切换模型
                 与 Codex 推理强度（无需重启代理），也可随时在终端运行：
                   `%LOCALAPPDATA%\kb-rag-agent\kb-rag-agent.exe login-openai`
                   （可指定 `--model gpt-6.3-astra --reasoning-effort medium`；
                    若 1455 端口被占用或在无浏览器环境，可加 `--manual` 手动粘贴回调地址）
                   `%LOCALAPPDATA%\kb-rag-agent\kb-rag-agent.exe configure-llm`
                   （配置、修改或 `--clear` 清除；更换服务商或密钥后请重启后台代理或
                    重新运行 Start-KB-RAG-Agent.cmd 使其生效）。

   安装程序会将 kb-rag-agent.exe 复制到 %LOCALAPPDATA%\kb-rag-agent，将受
   ACL 保护的配置保存到 %APPDATA%\kb-rag-agent\config.json，可选配置当前用户
   开机自启（无需 UAC 管理员弹窗），并立即在后台连接。

可选本地暂存与人工审阅工作流（_inbox/ 与 _staging/）：
- 运行 `%LOCALAPPDATA%\kb-rag-agent\kb-rag-agent.exe init-staging` 一键在知识库中
  生成 `_inbox/`、`_staging/` 及中英双语提示词模板 `_staging\CONVERSION_PROMPT.md`。
- 将原始 PDF/Word/PPTX 放入 `_inbox/`，AI 转换草稿存入 `_staging/`（或在笔记
  YAML Frontmatter 中标记 `review_status: pending`），未审阅草稿默认不参与问答；
  人工核对无误后，将 `review_status: pending` 改为 `review_status: approved`
  （或删除该字段）并移出 `_staging/` 到常规目录，约 65ms 内即可实时生效。

零留存隐私保障 / 零留存隱私保障：
- 服务器零存储：您的笔记与附件始终保存在本机或 NAS，仅在查询时按需流式读取。
- 服务端零密钥/零令牌：本地 Agent LLM 中继 API Key 与 ChatGPT (Codex) OAuth
  令牌仅存于本机受 ACL 保护的 config.json，绝不上传或经过服务器；也可选择在
  浏览器模型设置中单独配置 BYOK。
- 运行期只读访问：`kb-rag-agent run` 绝不修改或删除您的任何笔记文件
  （仅在您主动运行 `init-staging` 时才创建 `_inbox/` 与 `_staging/`）。
- 内置敏感文件防护：自动屏蔽 .env、*.key、*.pem、id_rsa* 等凭据文件。
- 纯出站 HTTPS (443)：无需配置路由器端口映射或公网 IP。

日志、更新与卸载 / 日誌、更新與解除安裝：
- 自动更新：默认关闭（按需开启，保障企业/受管电脑安全）；可随时在本地终端运行
            `%LOCALAPPDATA%\kb-rag-agent\kb-rag-agent.exe update`
            （SHA-256 校验、无 SmartScreen 重复提示、启动异常自动回滚）；如需开启空闲及
            Vault Health 远程自动更新，请添加 `--auto-update` 或在 config.json 中设置
            `"auto_update": true`。
- 运行日志：%LOCALAPPDATA%\kb-rag-agent\logs\agent.log
- 版本下载：https://github.com/knowledge-base-rag/kb-rag-agent/releases
- 问题反馈：https://github.com/knowledge-base-rag/kb-rag-agent/issues
           （切勿粘贴机密笔记、令牌或 API Key）
- 卸载方式：运行 uninstall-windows.ps1（仅停止服务并移除自启任务，绝不触碰您的知识库文件）。
