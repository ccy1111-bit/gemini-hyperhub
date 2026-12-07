# Gemini HyperHub v4.0

[简体中文](README.md) | [English](README.en.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D18.18.0-brightgreen.svg)](https://nodejs.org/)
[![MCP Tools](https://img.shields.io/badge/MCP%20Tools-51-blue.svg)](#51-项内置工具总览)
[![CI](https://github.com/ccy1111-bit/gemini-hyperhub/actions/workflows/ci.yml/badge.svg)](https://github.com/ccy1111-bit/gemini-hyperhub/actions/workflows/ci.yml)

**将 Gemini 桌面端 / 网页端订阅能力直接接入你的本地代码仓库、终端、浏览器与 Windows 桌面 GUI。**

`Gemini HyperHub v4.0` 将核心运行时精简至轻量高性能架构，完整内置 **51 项原生 MCP 工具**、**OAuth 2.1 + Streamable HTTP / SSE 网关**、**Cloudflare Worker Durable Object 反向 WebSocket 直连隧道**与 **AutoHotkey v2 零剪贴板首轮自动补挂引擎**。

---

## 核心特性

1. **彻底根治 `trycloudflare.com` 429 限流与 530 断连**：
   - 支持 **Cloudflare Worker DO 反向 WebSocket 直连**（HMAC-SHA256 签名认证、SQLite Durable Object Hibernation、HTTP Keep-Alive 连接池、510KiB 分块传输与系统 HTTP 代理自动穿透），免域名、零 429 限流。
   - 同时提供 **Tailscale Funnel（完全无需 Cloudflare 账号与任何 API Key）**、**Cloudflare 命名隧道**与**免配置临时隧道**，覆盖不同网络与权限需求。
2. **全新 AutoHotkey v2 桌面端无感自动补挂（零剪贴板触碰）**：
   - 自动读取官方客户端 `%APPDATA%\Gemini\settings.json` 自定义快捷键，原生监听 `Alt+G` / `Alt+Space` / `Ctrl+Shift+O` / `Ctrl+N` / `Ctrl+R`；
   - 采用**纯单窗口真实 DPI 几何分区识别**（`GetDpiForWindow`）区分“发起新对话”与“历史对话列表”，彻底规避跨进程 COM 崩溃；
   - 内置 `InputHook` 空输入框防误发、Windows 10/11 跨进程 TSF 中文输入法候选窗避让与 `SendText` 零剪贴板补挂（`Alt+Enter` 任意时刻强制补挂）。
3. **100x+ 实测提速与纵深沙箱护栏**：
   - 进程内 `vm.SourceTextModule` + CJS 语法诊断、64KiB SIMD 采样换行检测 + 字节跳行读取、`AuditLogger` 浅层截断、事件驱动异步任务调度；
   - `PathSandbox` 工作区与 `~/.gemini-hyperhub` 控制面双向隔离、软硬链接越界拦截、递归 `guardBridgeArgs` 参数校验、单遍密钥脱敏以及防活锁 `AuthAndOAuthGuard`。

---

## 30 秒快速开始（双安装路径）

### 方式 A：GitHub Releases 全集成离线包（Windows 零配置推荐）

离线包已内置 `@vscode/ripgrep`、`chrome-devtools-mcp`、`cua-driver`、`cloudflared.exe` 与 `AutoHotkey64.exe`：
1. 确保已安装 **Node.js 18.18+**（推荐 LTS）。
2. 从 [GitHub Releases](https://github.com/ccy1111-bit/gemini-hyperhub/releases/latest) 下载中文版（`gemini-hyperhub-v4.0-zh-CN.zip`）或英文版（`gemini-hyperhub-v4.0-en-US.zip`）并解压。
3. 双击 **`一键安装部署.bat`**，选择允许 Gemini 操作的工作区目录即可；复制自动生成的 MCP 地址粘贴到 Gemini 客户端 **Custom apps**。

### 方式 B：`git clone` 轻量纯源码安装

适合开发者、Linux / macOS 用户或自定义构建场景（Windows 若需桌面自动补挂，可额外安装 [AutoHotkey v2](https://www.autohotkey.com/)）：

```bash
git clone https://github.com/ccy1111-bit/gemini-hyperhub.git
cd gemini-hyperhub
npm install
npm test
```

Windows 下直接双击 **`一键安装部署.bat`** 即可完成初始化与启动（Linux / macOS 可使用 `npm run start` 或 `npm run daemon`）。

---

## 4 种公网通道模式对比（解决 429 限流与固定地址）

> **开源自托管（BYOC）说明**：每位用户均使用自己的免费 Cloudflare 账号、Tailscale 账号或自有域名部署独立入口，**不经过任何第三方共享公共中继服务器**，彻底避免他人流量消耗你的额度或引发安全隔离问题。

| 通道模式 | 是否需要域名 | 是否需要提前获取 API Key | 限流与稳定性 | 推荐人群 |
| :--- | :---: | :---: | :--- | :--- |
| **1. Cloudflare Worker DO 直连（推荐）** | **否** | **否**（支持浏览器 OAuth 一键授权或预填权限链接） | **零 429 限流**，持久固定 `*.workers.dev` | 绝大多数个人用户（免费 Plan 支持 SQLite DO） |
| **2. Tailscale Funnel** | **否** | **否**（完全不依赖 Cloudflare） | **零 Cloudflare 限制**，固定 `*.ts.net` | 已使用 Tailscale 或不想注册 Cloudflare 的用户 |
| **3. Cloudflare 命名隧道** | **是** | **否**（浏览器 `cloudflared tunnel login`） | **无临时隧道 429**，不占用 Workers 请求额度 | 拥有 Cloudflare 托管域名、需要高带宽直连用户 |
| **4. 默认快速临时隧道** | **否** | **否**（开箱即用） | 重启会换地址；内置 429 抖动退避（30s~120s） | 首次体验、临时测试 |

### 一键配置永久直连隧道

双击 **`配置永久固定域名(可选).bat`**（或执行 `npm run setup:relay`）：
- 选择 **`[1]` Cloudflare Worker DO 直连**，内部提供 3 种零门槛方式：
  - **`[1]` 浏览器 OAuth 一键授权（默认）**：自动调用 `npx wrangler login` 拉起浏览器授权并在内存中完成部署，**临时 OAuth 凭证不写入本地配置文件**；
  - **`[2]` 预填权限链接生成 Token**：纯离线无 `npx` 网络时自动回退到此模式，打开已勾选好 `workers_scripts` / `workers_kv_storage` / `account_settings` 权限的 Cloudflare 页面，直接点击生成粘贴即可；
  - **`[3]` 手动绑定已有 Worker**：配合下方 `Deploy to Cloudflare` 按钮或 `cd cloudflare-worker && npx wrangler deploy` 使用。

#### 一键部署独立 Worker 模板（可选）

> 点击下方按钮可将独立 Worker 模板一键克隆并部署到你自己的 Cloudflare 账号（或直接在本地运行模式 [1] 浏览器 OAuth 自动部署）：

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/ccy1111-bit/gemini-hyperhub/tree/main/cloudflare-worker)

部署后设置 `SYNC_SECRET`（至少 16 位随机字符）：
```bash
cd cloudflare-worker
npx wrangler secret put SYNC_SECRET
```
然后在根目录执行 `npm run setup:relay` 并选择模式 `[3]` 绑定地址与密钥。

---

## 51 项内置工具总览

- **工作区文件与代码分析**：`list_dir`, `read_file`, `read_image`, `batch_read`, `write_file`, `edit_file`, `batch_edit`, `fs_manage`, `find_files`, `grep_search`, `code_outline`, `batch_outline`, `batch_search`, `project_bootstrap`, `project_diagnostics`, `git_inspect`, `git_worktree_manage`
- **命令执行与异步任务**：`run_command`, `get_task_status`, `wait_task`, `stop_task`, `list_tasks`, `managed_build`, `cocos_build`
- **多 Agent 协作与会话管理**：`session_sync`, `list_antigravity_conversations`, `read_conversation_transcript`, `manage_local_service`
- **浏览器自动化与 DevTools**：`browser_cua`, `browser_devtools`
- **Windows 原生视觉、OCR 与桌面 GUI**：`desktop_ocr_find`, `desktop_find_image`, `vision_inspect`, `desktop_list_windows`, `desktop_get_window_state`, `desktop_get_desktop_state`, `desktop_bring_to_front`, `desktop_click`, `desktop_type_text`, `desktop_scroll`, `desktop_drag`, `desktop_run_steps`, `desktop_hotkey`, `desktop_clipboard`, `desktop_window_control`

---

## 安全与常见问题

- **本地控制台**：双击 **`打开本地控制台.bat`**（或访问 `http://127.0.0.1:28790/dashboard?token=<uiToken>`）可随时调整授权工作目录、查看实时隧道状态并一键重连。
- **沙箱边界**：详细安全模型请参阅 [SECURITY.md](SECURITY.md)。`allowedRoots` 严禁指向磁盘根目录、用户主目录或 `~/.gemini-hyperhub` 控制面目录。
- **为什么提示 `npx wrangler login` 需要手动回退到模式 [2]？**：部分系统启用了 OS Keyring 或离线环境无法拉取 `wrangler`，脚本会自动无缝切换到“预填权限链接”，点两下创建 Token 即可完成同等部署。

---

## License

基于 [MIT License](LICENSE) 开源。欢迎查看 [CONTRIBUTING.md](CONTRIBUTING.md) 参与贡献。
