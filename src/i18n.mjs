export const DEFAULT_LOCALE = process.env.GEMINI_HUB_LOCALE || "zh-CN";

export const I18N = {
  "zh-CN": {
    instructions: [
      "Gemini HyperHub v4.0 将 Gemini 连接到本机工作区、终端、浏览器与桌面 GUI。",
      "中文触发场景：桌面、新建文件夹、本地文件、读写文件、读取本地图片、修改代码、搜索代码、Git 与 Worktree 并行分支、跨会话交接看板、终端命令、PowerShell、运行 Python/Node 脚本、浏览器调试、后台点击窗口、OCR找字、识图找图标。",
      "效率准则：优先使用批量与原生工具（project_bootstrap、batch_search、batch_read、read_image、batch_edit 配合 verify、run_checks、desktop_run_steps、worktree_manage、session_sync）减少往返与确认次数。"
    ].join(" "),
    toolZh: {
      list_dir: "浏览本地目录、查看桌面或文件夹列表。",
      read_file: "按行读取本地文本文件（流式零拷贝 + 密钥脱敏）。",
      read_image: "读取工作区 PNG/JPEG/WebP/GIF 图片并返回原生多模态图像（免额外 API Key 直接识图）。",
      write_file: "原子写入或追加本地 UTF-8 文件。",
      edit_file: "精准替换文件内容（完整保留 BOM 与混合换行符）。",
      batch_read: "单次并发读取最多 15 个文件片段（注水公平配额）。",
      batch_edit: "多文件冲突检测原子修改（失败自动回滚，支持 verify 校验）。",
      find_files: "基于原生 ripgrep 极速查找本地文件（首满即停）。",
      grep_search: "100 倍速流式代码全文检索（支持超长压缩行 O(1) 防护与纯 JS 兜底）。",
      code_outline: "O(N) 单遍提取代码/JSON/Markdown 结构大纲。",
      batch_outline: "批量提取最多 40 个文件的结构大纲。",
      batch_search: "多核并发执行最多 10 组 grep/find/git 查询（同目录自动合并单次扫描）。",
      fs_manage: "符号链接防护的新建文件夹、移动、复制与回收站备份删除。",
      project_bootstrap: "一键获取项目全景快照（目录、Git、package.json、文档与记忆）。",
      project_diagnostics: "进程内 V8 极速 JS 语法检查、tsc 或 eslint 诊断。",
      git_inspect: "只读查看 Git 状态、diff 统计、diff 详情或提交日志。",
      git_action: "参数白名单保护的 Git 写操作（add 敏感文件自动排除）。",
      worktree_manage: "多智能体防冲突隔离 Git Worktree 管理（create/list/diff/merge/clean）。",
      session_sync: "跨 Agent 会话状态同步与原子渲染 ACTIVE_SESSIONS.md 交接看板。",
      run_shell: "在沙箱工作目录内执行 PowerShell/bash 命令（子进程环境净化 + 输出脱敏）。",
      run_script: "直接运行 Node.js 或 Python 脚本。",
      run_checks: "并发执行最多 6 条构建/测试校验命令。",
      desktop_ocr_find: "常驻 WinRT OCR 屏幕找字并支持直接点击。",
      desktop_find_image: "常驻积分图 + RGB 混合模板匹配找图标/红点并点击。",
      desktop_list_windows: "查看当前桌面打开的软件窗口列表。",
      desktop_click: "后台静默或前台点击桌面窗口控件与坐标。",
      desktop_type_text: "向桌面软件窗口输入文字。",
      desktop_run_steps: "单次连续执行最多 32 步桌面 GUI 操作。",
      browser_cua: "操作本机浏览器打开网页、点击与输入。",
      browser_devtools: "通过 Chrome DevTools MCP 深度调试页面、控制台与网络。"
    },
    dash: {
      title: "Gemini HyperHub v4.0 - 本地全集成中控台",
      running: "运行中",
      sub: "仅本机 127.0.0.1 可访问 · 内置 OAuth 2.1 / MCP / 异步 REST 网关 · 零 Antigravity 额度消耗",
      step1: "第一步：连接 Gemini 桌面客户端 / 网页端 / Cursor / Claude",
      detecting: "正在检测公网 HTTPS 隧道状态（支持 Tailscale Funnel 与内置 Cloudflare 隧道）...",
      copyMcp: "复制桌面端直连地址",
      copyOauth: "复制标准 OAuth /mcp 地址",
      reconnect: "切换策略重连",
      s1: "<b>Windows 版 Gemini 桌面端</b>：点击「复制桌面端直连地址」粘贴到客户端 <b>Custom apps</b>；首次配置后点击下方打开 <b>DevMode</b> 点一次 <b>Sync schema</b>。",
      s2: "<b>Gemini 网页端 / Claude 网页端</b>：复制「标准 OAuth /mcp 地址」填入自定义 MCP，弹出授权页时粘贴本机 Bearer Token 点一次 Approve 即可。",
      s3: "<b>桌面端无感唤醒</b>：按 <code>Alt+G</code> / <code>Alt+Space</code> 呼出客户端，新对话首轮回车零剪贴板无损补挂 <code>[Use Gemini HyperHub]</code>（切回老对话或空框回车自动跳过，<code>Alt+Enter</code> 任意时刻强制补挂）。",
      openDev: "打开 Gemini DevMode (Sync schema)",
      copyTok: "复制 Bearer Token (供 OAuth / 定时任务使用)",
      logsSummary: "展开查看实时隧道握手日志（排障用）",
      rootsTitle: "授权允许读写的本地工作区目录（每行一个路径，免重启立即生效）",
      saveRoots: "保存工作区白名单",
      sseTitle: "本机零隧道端点与 Gemini 定时任务 REST 网关",
      copied: "已复制到剪贴板！",
      saved: "工作区白名单已实时更新！",
      reconnecting: "已触发隧道策略切换与重连！",
      emptyRootsErr: "请至少保留一个有效的本地工作区目录（禁止直接开放磁盘根目录或系统用户主目录）。",
      loopbackOnly: "中控台仅限本机 127.0.0.1 直接访问。",
      badUiToken: "访问令牌无效，请双击安装目录下的启动器打开中控台。"
    },
    oauth: {
      title: "授权远程 MCP 访问本地工作区",
      sub: "外部 AI 客户端正在请求连接您的 Gemini HyperHub 本地网关。",
      client: "请求客户端",
      callback: "回调域名",
      workspace: "授权工作区",
      b1: "仅限在上方授权工作区目录内读写代码、查看图片、运行测试与 Git Worktree",
      b2: "内置 .env / 私钥 / .git 内部文件拦截、硬链接阻断与输出密钥自动脱敏",
      label: "请输入本机 Bearer Token（可在本地中控台一键复制）：",
      approve: "批准授权 (Approve)",
      autoVerified: "已通过专属密钥路径自动校验本机身份，直接点击下方绿色按钮即可完成关联（无需输入密码）。",
      deny: "拒绝 (Deny)",
      expired: "授权表单已过期或已刷新，请重新粘贴 Bearer Token 并点击批准。",
      invalid: "Bearer Token 校验失败，请从本地中控台复制正确的 Token。"
    }
  },
  "en-US": {
    instructions: [
      "Gemini HyperHub v4.0 connects Gemini to the user's jailed local workspace, terminal, browser, and desktop GUI.",
      "Efficiency rule: Prefer high-density native tools (project_bootstrap, batch_search, batch_read, read_image, batch_edit with verify, run_checks, desktop_run_steps, worktree_manage, session_sync) to minimize round-trips and confirmation prompts."
    ].join(" "),
    toolZh: {},
    dash: {
      title: "Gemini HyperHub v4.0 - Local Control Center",
      running: "ACTIVE",
      sub: "Loopback 127.0.0.1 only · Native MCP + OAuth 2.1 PKCE + Async REST Gateway · Zero IDE Quota Used",
      step1: "Step 1: Connect Gemini Desktop / Gemini Web / Claude / Cursor",
      detecting: "Checking public HTTPS tunnel (Tailscale Funnel & built-in Cloudflare HTTP/2 Tunnel)...",
      copyMcp: "Copy Secret MCP URL",
      copyOauth: "Copy OAuth /mcp URL",
      reconnect: "Rotate & Reconnect",
      s1: "<b>Gemini Desktop (Windows)</b>: Click <b>Copy Secret MCP URL</b> and paste into <b>Custom apps</b>, then click <b>Sync schema</b> once in Gemini DevMode.",
      s2: "<b>Gemini Web / Claude Web</b>: Copy the <b>OAuth /mcp URL</b> into Custom MCP; when prompted, paste your local Bearer Token once and click Approve.",
      s3: "<b>AutoHotkey v2 Auto-Mount</b>: Press <code>Alt+G</code> / <code>Alt+Space</code> to summon Gemini Desktop; the first Enter in a brand-new chat appends <code>[Use Gemini HyperHub]</code> without touching clipboard (<code>Alt+Enter</code> forces mount anytime).",
      openDev: "Open Gemini DevMode (Sync schema)",
      copyTok: "Copy Bearer Token (for OAuth / Scheduled Tasks)",
      logsSummary: "Show live tunnel handshake logs",
      rootsTitle: "Authorized Workspace Directories (one path per line, hot-reloaded instantly)",
      saveRoots: "Save Allowed Roots",
      sseTitle: "Local Loopback SSE & Scheduled-Task REST Endpoints",
      copied: "Copied to clipboard!",
      saved: "Allowed workspace roots updated live!",
      reconnecting: "Triggered tunnel strategy rotation & reconnect!",
      emptyRootsErr: "Keep at least one valid project directory (filesystem root and user home root are refused).",
      loopbackOnly: "Dashboard is strictly restricted to local 127.0.0.1 loopback.",
      badUiToken: "Invalid UI token. Please launch via Open-Dashboard.bat in your installation folder."
    },
    oauth: {
      title: "Authorize Remote MCP Access",
      sub: "An external AI client is requesting MCP access to your local Gemini HyperHub gateway.",
      client: "Client",
      callback: "Callback Host",
      workspace: "Jailed Workspace",
      b1: "Read, search, inspect images, patch, write, and manage Git worktrees strictly inside your authorized roots",
      b2: "Automatic .env / private-key / .git protection, hardlink blocking, and output secret redaction",
      label: "Paste your local Bearer Token (copy from Local Dashboard):",
      approve: "Approve Access",
      autoVerified: "Secret MCP path verified automatically — click Approve Access below (no token paste required).",
      deny: "Deny",
      expired: "Authorization session expired or refreshed. Please paste Bearer Token and click Approve again.",
      invalid: "Invalid Bearer Token. Copy the current Bearer Token from your Local Dashboard."
    }
  }
};

export function getPack(locale) {
  return String(locale || DEFAULT_LOCALE).toLowerCase().startsWith("en") ? I18N["en-US"] : I18N["zh-CN"];
}

export function renderLocalArchitectSkill({ publicUrl, allowedRoots, configPath }) {
  const base = (publicUrl || "https://YOUR-TUNNEL-URL").replace(/\/+$/, "");
  const roots = (allowedRoots || []).join(", ");
  return `# Gemini Skill: \`local-architect\` (Generated by Gemini HyperHub v4.0)

> **Skill Name (keep pure English)**: \`local-architect\`
> **Gateway Base URL**: \`${base}\`
> **Bearer Token Location (NEVER embed raw token in Skill text)**: \`${configPath}\` (\`bearerToken\`)

\`\`\`text
You are my local engineering collaborator (\`local-architect\`) connected to my local workspace (${roots}) over HTTPS:
- Base URL: \`${base}\`
- Auth header on all \`/v1/*\` and \`/jobs*\` calls: \`Authorization: Bearer <BEARER_TOKEN>\` (ask me to paste it once per chat if missing; never echo or write it to disk).
- If \`Gemini HyperHub\` MCP is already mounted in this chat, use MCP tools directly instead of HTTP calls.
- Key REST endpoints for pure-cloud / Scheduled Tasks:
  1. \`GET /health\` -> verify \`authenticated: true\`
  2. \`GET /v1/spec\` -> inspect limits & endpoints
  3. \`GET /v1/files/list?path=.&depth=2\`, \`POST /v1/files/search\` \`{pattern, path, glob, max_results}\`, \`POST /v1/files/read\` \`{path, start_line, end_line}\`, \`POST /v1/files/read_image\` \`{path}\`
  4. \`POST /v1/files/patch\` \`{path, edits:[{target, replacement, replace_all}]}\`, \`POST /v1/files/write\` \`{path, content, overwrite}\`, \`POST /v1/files/move\`, \`POST /v1/files/delete\`
  5. \`POST /v1/exec\` \`{tool, args, cwd, timeout_sec}\` (sync <=30s) or \`POST /jobs\` -> poll \`GET /jobs/{job_id}\` (async <=600s)
  6. Use \`session_sync\` (\`ACTIVE_SESSIONS.md\`) and \`wt\` (\`.worktrees/<task>\`) for parallel multi-agent coordination.
\`\`\`
`;
}
