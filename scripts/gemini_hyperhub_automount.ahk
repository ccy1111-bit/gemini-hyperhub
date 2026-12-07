#Requires AutoHotkey v2.0
#SingleInstance Force
#NoTrayIcon
InstallKeybdHook()
InstallMouseHook()
SendMode "Input"
SetTitleMatchMode 2

global needMount := true
global hasTyped := false
global lastGeminiHwnd := 0
global lastGeminiTitle := ""

ArmMount() {
    global needMount, hasTyped
    needMount := true
    hasTyped := false
}

IsGeminiHwnd(hwnd) {
    if !hwnd
        return false
    proc := ""
    try proc := StrLower(WinGetProcessName(hwnd))
    if (proc = "gemini.exe")
        return true
    if (proc = "code.exe" || proc = "windowsterminal.exe" || proc = "explorer.exe" || proc = "notepad.exe" || proc = "cmd.exe" || proc = "powershell.exe" || proc = "pwsh.exe" || proc = "chrome.exe" || proc = "msedge.exe" || proc = "firefox.exe")
        return false
    title := ""
    try title := WinGetTitle(hwnd)
    return InStr(title, "Gemini") > 0
}

IsGeminiActive() {
    return IsGeminiHwnd(WinExist("A"))
}

; 透传输入追踪：仅在有真实输入或粘贴后再回车才触发首轮补挂，防止空输入框误发
ih := InputHook("V L0")
ih.OnChar := OnCharTyped
ih.Start()

OnCharTyped(hook, char) {
    global hasTyped
    if (Ord(char) >= 32 && IsGeminiActive())
        hasTyped := true
}

; 动态读取 Gemini 桌面客户端真实配置的呼出热键（如 Alt+G / 自定义 minichatShortcut）
ConvertAccelToAhk(acc) {
    s := Trim(String(acc))
    if (!s || StrLower(s) = "none")
        return ""
    parts := StrSplit(s, "+")
    mods := ""
    key := ""
    for p in parts {
        lp := StrLower(Trim(p))
        if (lp = "alt")
            mods .= "!"
        else if (lp = "shift")
            mods .= "+"
        else if (lp = "ctrl" || lp = "control" || lp = "commandorcontrol" || lp = "cmdorctrl")
            mods .= "^"
        else if (lp = "win" || lp = "super" || lp = "meta")
            mods .= "#"
        else
            key := (StrLen(Trim(p)) = 1) ? StrLower(Trim(p)) : Trim(p)
    }
    return key ? (mods . key) : ""
}

OnDynamicSummon(*) {
    if !IsGeminiActive()
        ArmMount()
}

RegisterCustomShortcuts() {
    cfgFile := EnvGet("APPDATA") . "\Gemini\settings.json"
    if !FileExist(cfgFile)
        return
    try {
        raw := FileRead(cfgFile, "UTF-8")
        for field in ["shortcut", "minichatShortcut"] {
            if RegExMatch(raw, '"' . field . '"\s*:\s*"([^"]+)"', &m) {
                hk := ConvertAccelToAhk(m[1])
                if hk {
                    try Hotkey("~*" . hk, OnDynamicSummon)
                }
            }
        }
    }
}
RegisterCustomShortcuts()

; 后台轮询监测新建/切换窗口状态（当回到空白 "Gemini" 主页时自动置为待挂载）
CheckGeminiState() {
    global lastGeminiHwnd, lastGeminiTitle
    hwnd := WinExist("A")
    if !IsGeminiHwnd(hwnd)
        return
    title := ""
    try title := Trim(WinGetTitle(hwnd))
    if (hwnd != lastGeminiHwnd) {
        lastGeminiHwnd := hwnd
        lastGeminiTitle := title
        if (title = "Gemini")
            ArmMount()
        return
    }
    if (title != lastGeminiTitle) {
        if (title = "Gemini")
            ArmMount()
        lastGeminiTitle := title
    }
}
SetTimer(CheckGeminiState, 300)

; 跨进程检测 Windows 10/11 中文输入法候选窗（兼容微软拼音、搜狗、QQ拼音、小狼毫等 TSF 输入法）
IsImeComposing() {
    for cls in ["Microsoft.IME.UIManager.CandidateWindow.Host", "SoPY_Comp", "Sogou_Composition", "QQPinyinCompWndTSF", "WeaselPanel"] {
        hwnd := WinExist("ahk_class " . cls)
        if hwnd {
            try {
                WinGetPos(&cx, &cy, &cw, &ch, hwnd)
                if (cw > 10 && ch > 10)
                    return true
            }
        }
    }
    hwnd := WinExist("A")
    if !hwnd
        return false
    hImc := DllCall("imm32\ImmGetContext", "Ptr", hwnd, "Ptr")
    if !hImc
        return false
    len := DllCall("imm32\ImmGetCompositionStringW", "Ptr", hImc, "UInt", 0x0008, "Ptr", 0, "Int", 0)
    DllCall("imm32\ImmReleaseContext", "Ptr", hwnd, "Ptr", hImc)
    return len > 0
}

; 零剪贴板无损注入：直接通过 SendText 追加挂载标记并发送
InjectAndSend() {
    Send "^{End}"
    Sleep 30
    SendText " [Use Gemini HyperHub]"
    Sleep 80
    Send "{Enter}"
}

; 监听官方默认及常用全局呼出热键（Alt+G / Alt+Space / 组合键）
~*!g::
~*!+g::
~*!Space::
~*!+Space::
~*#!Space::
~*#+g:: {
    if !IsGeminiActive()
        ArmMount()
}

; 鼠标左键纯 DPI 几何分区识别（避免在底层鼠标钩子内同步调用跨进程 MSAA COM 导致内存访问异常）
~*LButton:: {
    global needMount
    CoordMode "Mouse", "Screen"
    MouseGetPos(&sx, &sy, &hoverHwnd)
    if !IsGeminiHwnd(hoverHwnd)
        return
    try {
        WinGetPos(&wx, &wy, &ww, &wh, hoverHwnd)
        rx := sx - wx
        ry := sy - wy
        dpi := 0
        try dpi := DllCall("user32\GetDpiForWindow", "Ptr", hoverHwnd, "UInt")
        scale := (dpi > 0 ? dpi : A_ScreenDPI) / 96.0

        ; 1) 避开顶部标题栏(0..36)及折叠菜单按钮，精准命中“发起新对话 / +”区域或 MiniChat 紧凑窗口
        if (rx >= 0 && rx <= 320 * scale && ry > 88 * scale && ry <= 215 * scale && !(rx <= 68 * scale && ry <= 92 * scale)) || (wh <= 260 * scale || (ww <= 560 * scale && ry <= 105 * scale)) {
            ArmMount()
            return
        }
        ; 2) 展开侧边栏的宽窗口左侧中部历史对话列表 -> 取消补挂
        if (ww >= 720 * scale && rx >= 0 && rx <= 285 * scale && ry > 225 * scale && ry < (wh - 160 * scale)) {
            needMount := false
            return
        }
    }
}

#HotIf IsGeminiActive()

~^+o::
~^+n::
~^n::
~^r::
~^+r:: {
    ArmMount()
}

~^v::
~+Insert:: {
    global hasTyped := true
}

$Enter:: {
    global needMount, hasTyped
    if IsImeComposing() {
        Send "{Enter}"
        return
    }
    if (needMount && hasTyped) {
        needMount := false
        hasTyped := false
        InjectAndSend()
    } else {
        Send "{Enter}"
    }
}

; 备用热键：任何时候按 Alt + Enter 均可强制补挂一次
!Enter:: {
    global needMount := false, hasTyped := false
    InjectAndSend()
}

#HotIf