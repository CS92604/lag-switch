// Hotkey lag switch: firewall block (both, in, out), process freeze, window UI, overlay, ini config.
#include <windows.h>
#include <commdlg.h>
#include <netfw.h>
#include <tlhelp32.h>
#include <cwchar>
#include <string>
#include <vector>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "comdlg32.lib")

enum Kind { BOTH, INBOUND, OUTBOUND, FREEZE, KINDS };
enum { ID_STATUS = 100, ID_KEY = 200, ID_MODE = 300, ID_BROWSE = 400, ID_USEPROGRAM, ID_SECONDS, ID_HELP };

struct Preset {
    const wchar_t* name;
    const wchar_t* label;
    const wchar_t* defKey;
    int vk = 0;
    bool hold = false, on = false, was = false;
    ULONGLONG since = 0;
    std::vector<HANDLE> frozen;
};

static Preset g_presets[KINDS] = {
    {L"both", L"Block both directions", L"F8"}, {L"inbound", L"Block inbound", L"F9"},
    {L"outbound", L"Block outbound", L"F10"}, {L"freeze", L"Freeze process", L"F11"}};
static std::wstring g_ini, g_program;   // full exe path, used only when g_useProgram
static bool g_useProgram = false;
static int g_maxSeconds = 10;
static INetFwRules* g_rules = nullptr;
static HWND g_win, g_overlay, g_target, g_seconds, g_message;
static std::wstring g_text;
static int g_capture = -1;              // preset being rebound, -1 = none
static bool g_prevDown[256];
static HFONT g_font, g_iconFont;
static int g_dpi = 96;

using NtProc = LONG(NTAPI*)(HANDLE);
static NtProc g_suspend, g_resume;

static int S(int v) { return MulDiv(v, g_dpi, 96); }
static void Say(const wchar_t* s) { SetWindowTextW(g_message, s); }

static void RemoveRules(const wchar_t* name) {
    BSTR n = SysAllocString(name);
    g_rules->Remove(n);                 // missing rule is not an error for us
    SysFreeString(n);
}

static bool AddRule(const wchar_t* name, NET_FW_RULE_DIRECTION dir) {
    INetFwRule* r = nullptr;
    if (FAILED(CoCreateInstance(__uuidof(NetFwRule), nullptr, CLSCTX_INPROC_SERVER,
                                __uuidof(INetFwRule), (void**)&r)))
        return false;
    BSTR n = SysAllocString(name), g = SysAllocString(L"LagSwitch");
    BSTR app = g_useProgram ? SysAllocString(g_program.c_str()) : nullptr;
    HRESULT hr = r->put_Name(n);
    if (SUCCEEDED(hr)) hr = r->put_Grouping(g);
    if (SUCCEEDED(hr) && app) hr = r->put_ApplicationName(app);
    if (SUCCEEDED(hr)) hr = r->put_Direction(dir);
    if (SUCCEEDED(hr)) hr = r->put_Action(NET_FW_ACTION_BLOCK);
    if (SUCCEEDED(hr)) hr = r->put_Profiles(NET_FW_PROFILE2_ALL);
    if (SUCCEEDED(hr)) hr = r->put_Enabled(VARIANT_TRUE);
    if (SUCCEEDED(hr)) hr = g_rules->Add(r);
    SysFreeString(n); SysFreeString(g); SysFreeString(app);
    r->Release();
    return SUCCEEDED(hr);
}

static bool Freeze(Preset& p) {
    if (!g_useProgram) { Say(L"Freeze works on one program only. Tick the checkbox."); return false; }
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W e = {sizeof(e)};
    for (BOOL ok = Process32FirstW(snap, &e); ok; ok = Process32NextW(snap, &e)) {
        if (e.th32ProcessID == GetCurrentProcessId()) continue;
        HANDLE h = OpenProcess(PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
                               FALSE, e.th32ProcessID);
        if (!h) continue;
        wchar_t path[MAX_PATH];
        DWORD len = MAX_PATH;
        if (QueryFullProcessImageNameW(h, 0, path, &len) &&
            _wcsicmp(path, g_program.c_str()) == 0 && g_suspend(h) >= 0)
            p.frozen.push_back(h);
        else
            CloseHandle(h);
    }
    CloseHandle(snap);
    if (p.frozen.empty()) Say(L"Freeze: program not running or access denied.");
    return !p.frozen.empty();
}

static void Thaw(Preset& p) {
    for (HANDLE h : p.frozen) { g_resume(h); CloseHandle(h); }
    p.frozen.clear();
}

static void Refresh() {
    g_text.clear();
    for (int i = 0; i < KINDS; ++i) {
        const Preset& p = g_presets[i];
        if (p.on) g_text += std::wstring(g_text.empty() ? L"LAG: " : L" + ") + p.name;
        InvalidateRect(GetDlgItem(g_win, ID_STATUS + i), nullptr, TRUE);
    }
    ShowWindow(g_overlay, g_text.empty() ? SW_HIDE : SW_SHOWNOACTIVATE);
    InvalidateRect(g_overlay, nullptr, TRUE);
}

static std::wstring RuleName(int kind, const wchar_t* dir) {
    return std::wstring(L"LagSwitch-") + g_presets[kind].name + dir;
}

static void Set(int kind, bool on) {
    Preset& p = g_presets[kind];
    std::wstring in = RuleName(kind, L"-in"), out = RuleName(kind, L"-out");
    bool ok = true;
    if (on) Say(L"");
    if (on && g_useProgram && g_program.empty()) {    // never fall back to all traffic
        Say(L"Pick a program with Browse first.");
        return;
    }
    if (kind == FREEZE) {
        if (on) ok = Freeze(p); else Thaw(p);
    } else if (on) {
        if (kind != OUTBOUND) ok = AddRule(in.c_str(), NET_FW_RULE_DIR_IN);
        if (ok && kind != INBOUND) ok = AddRule(out.c_str(), NET_FW_RULE_DIR_OUT);
        if (!ok) { RemoveRules(in.c_str()); Say(L"Could not add firewall rule."); }
    } else {
        RemoveRules(in.c_str());
        RemoveRules(out.c_str());
    }
    p.on = on && ok;
    p.since = GetTickCount64();
    if (ok) Beep(on ? 400 : 900, 60);
    Refresh();
}

static void Cleanup() {
    for (int i = 0; i < KINDS; ++i) {
        Thaw(g_presets[i]);
        g_presets[i].on = false;
        if (i == FREEZE) continue;
        RemoveRules(RuleName(i, L"-in").c_str());
        RemoveRules(RuleName(i, L"-out").c_str());
    }
}

// Accepts F1-F24, a single letter or digit, Pause, Mouse4, Mouse5, or a 0x.. virtual key code.
static int ParseKey(const std::wstring& s) {
    if (s.empty()) return 0;
    if (s.size() == 1 && iswalnum(s[0])) return towupper(s[0]);
    if (_wcsicmp(s.c_str(), L"Pause") == 0) return VK_PAUSE;
    if (_wcsicmp(s.c_str(), L"Mouse4") == 0) return VK_XBUTTON1;
    if (_wcsicmp(s.c_str(), L"Mouse5") == 0) return VK_XBUTTON2;
    if (towupper(s[0]) == L'F') {
        int n = _wtoi(s.c_str() + 1);
        return (n >= 1 && n <= 24) ? VK_F1 + n - 1 : 0;
    }
    long v = wcstol(s.c_str(), nullptr, 16);
    return (v > 0 && v < 255) ? (int)v : 0;
}

static std::wstring KeyName(int vk) {   // the inverse of ParseKey, used for the ini file
    if (!vk) return L"none";
    if (vk >= VK_F1 && vk <= VK_F24) return L"F" + std::to_wstring(vk - VK_F1 + 1);
    if ((vk >= '0' && vk <= '9') || (vk >= 'A' && vk <= 'Z')) return std::wstring(1, (wchar_t)vk);
    if (vk == VK_PAUSE) return L"Pause";
    if (vk == VK_XBUTTON1) return L"Mouse4";
    if (vk == VK_XBUTTON2) return L"Mouse5";
    wchar_t buf[8];
    swprintf_s(buf, L"0x%02X", vk);
    return buf;
}

static std::wstring KeyLabel(int vk) {  // friendlier text for the button
    std::wstring s = KeyName(vk);
    if (s.rfind(L"0x", 0) != 0) return s;
    LONG scan = MapVirtualKeyW(vk, MAPVK_VK_TO_VSC_EX);
    LONG lp = (scan & 0xFF) << 16 | ((scan & 0xFF00) ? 1 << 24 : 0);
    wchar_t buf[32];
    return GetKeyNameTextW(lp, buf, 32) ? std::wstring(buf) : s;
}

static std::wstring Ini(const wchar_t* section, const wchar_t* key, const wchar_t* def) {
    wchar_t buf[MAX_PATH];
    GetPrivateProfileStringW(section, key, def, buf, MAX_PATH, g_ini.c_str());
    return buf;
}

static void Save(const wchar_t* section, const wchar_t* key, const std::wstring& value) {
    if (!WritePrivateProfileStringW(section, key, value.c_str(), g_ini.c_str()))
        Say(L"Could not save lagswitch.ini.");
}

static void LoadConfig() {
    wchar_t exe[MAX_PATH];
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    g_ini = exe;
    g_ini = g_ini.substr(0, g_ini.find_last_of(L'\\') + 1) + L"lagswitch.ini";
    g_program = Ini(L"general", L"program", L"");
    g_useProgram = Ini(L"general", L"use_program", g_program.empty() ? L"0" : L"1") == L"1";
    g_maxSeconds = _wtoi(Ini(L"general", L"max_seconds", L"10").c_str());
    for (Preset& p : g_presets) {
        p.vk = ParseKey(Ini(p.name, L"key", p.defKey));
        p.hold = _wcsicmp(Ini(p.name, L"mode", L"toggle").c_str(), L"hold") == 0;
    }
}

static void SetCaptions() {
    for (int i = 0; i < KINDS; ++i) {
        const Preset& p = g_presets[i];
        std::wstring key = g_capture == i ? std::wstring(L"Press a key...") : KeyLabel(p.vk);
        SetDlgItemTextW(g_win, ID_KEY + i, key.c_str());
        SetDlgItemTextW(g_win, ID_MODE + i, p.hold ? L"Hold" : L"Toggle");
    }
    CheckDlgButton(g_win, ID_USEPROGRAM, g_useProgram ? BST_CHECKED : BST_UNCHECKED);
    SetWindowTextW(g_target, !g_useProgram ? L"Affects all traffic"
                             : g_program.empty() ? L"No program picked" : g_program.c_str());
    EnableWindow(GetDlgItem(g_win, ID_BROWSE), g_useProgram);
}

static void StartCapture(int i) {
    g_capture = i;
    for (int vk = 1; vk < 255; ++vk) g_prevDown[vk] = (GetAsyncKeyState(vk) & 0x8000) != 0;
    Say(L"Press a key or mouse side button. Esc cancels, Delete unbinds.");
    SetCaptions();
}

static void PollCapture() {
    for (int vk = 3; vk < 255; ++vk) {  // 1 and 2 are the left and right mouse buttons
        bool down = (GetAsyncKeyState(vk) & 0x8000) != 0;
        bool pressed = down && !g_prevDown[vk];
        g_prevDown[vk] = down;
        if (!pressed) continue;
        Preset& p = g_presets[g_capture];
        if (vk != VK_ESCAPE) {
            p.vk = vk == VK_DELETE ? 0 : vk;
            p.was = true;               // do not fire until the key is released
            Save(p.name, L"key", KeyName(p.vk));
            for (Preset& other : g_presets)
                if (&other != &p && p.vk && other.vk == p.vk) {
                    other.vk = 0;
                    Save(other.name, L"key", L"none");
                }
        }
        g_capture = -1;
        Say(L"");
        SetCaptions();
        return;
    }
}

static void Poll() {
    if (g_capture >= 0) { PollCapture(); return; }
    bool typing = GetForegroundWindow() == g_win && GetFocus() == g_seconds;
    for (int i = 0; i < KINDS; ++i) {
        Preset& p = g_presets[i];
        bool down = !typing && p.vk && (GetAsyncKeyState(p.vk) & 0x8000) != 0;
        bool pressed = down && !p.was;
        bool released = !down && p.was;
        bool want = p.on;
        if (p.hold) { if (pressed) want = true; else if (released) want = false; }
        else if (pressed) want = !p.on;
        if (p.on && g_maxSeconds > 0 &&
            GetTickCount64() - p.since >= (ULONGLONG)g_maxSeconds * 1000)
            want = false;
        p.was = down;
        if (want != p.on) Set(i, want);
    }
}

static void Browse() {
    wchar_t path[MAX_PATH] = L"";
    OPENFILENAMEW o = {sizeof(o)};
    o.hwndOwner = g_win;
    o.lpstrFilter = L"Programs (*.exe)\0*.exe\0";
    o.lpstrFile = path;
    o.nMaxFile = MAX_PATH;
    o.Flags = OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetOpenFileNameW(&o)) return;
    Cleanup();                          // rules and frozen handles belong to the old target
    Refresh();
    g_program = path;
    Save(L"general", L"program", g_program);
    SetCaptions();
}

static HWND Make(const wchar_t* cls, const wchar_t* text, DWORD style, int x, int y, int w, int h,
                 int id) {
    HWND c = CreateWindowExW(0, cls, text, WS_CHILD | WS_VISIBLE | style, S(x), S(y), S(w), S(h),
                             g_win, (HMENU)(INT_PTR)id, GetModuleHandleW(nullptr), nullptr);
    SendMessageW(c, WM_SETFONT, (WPARAM)g_font, TRUE);
    return c;
}

static void Build() {
    for (int i = 0; i < KINDS; ++i) {
        int y = 16 + i * 44;
        Make(L"STATIC", g_presets[i].label, SS_CENTERIMAGE, 16, y, 150, 34, 0);
        Make(L"BUTTON", L"", BS_OWNERDRAW, 176, y, 90, 34, ID_STATUS + i);
        Make(L"BUTTON", L"", BS_PUSHBUTTON, 276, y, 130, 34, ID_KEY + i);
        Make(L"BUTTON", L"", BS_PUSHBUTTON, 416, y, 80, 34, ID_MODE + i);
    }
    Make(L"BUTTON", L"Only affect a specific program", BS_AUTOCHECKBOX, 16, 196, 300, 26,
         ID_USEPROGRAM);
    g_target = Make(L"STATIC", L"", SS_CENTERIMAGE | SS_PATHELLIPSIS, 16, 228, 390, 28, 0);
    Make(L"BUTTON", L"Browse...", BS_PUSHBUTTON, 416, 228, 80, 28, ID_BROWSE);
    Make(L"STATIC", L"Auto-restore after (seconds, 0 = never)", SS_CENTERIMAGE, 16, 266, 250, 26, 0);
    g_seconds = Make(L"EDIT", std::to_wstring(g_maxSeconds).c_str(), WS_BORDER | ES_NUMBER, 276,
                     268, 70, 22, ID_SECONDS);
    HWND book = Make(L"BUTTON", L"\xE736", BS_PUSHBUTTON, 456, 262, 40, 34, ID_HELP);
    SendMessageW(book, WM_SETFONT, (WPARAM)g_iconFont, TRUE);
    g_message = Make(L"STATIC", L"", SS_LEFT, 16, 304, 480, 22, 0);
    SetCaptions();
}

static void ShowHelp() {
    MessageBoxW(g_win,
        L"How a typical online game with a server reacts. Each game differs.\n\n"
        L"ALL OFF\nNormal play. You and the server stay in sync.\n\n"
        L"BLOCK BOTH\nOn: others stop moving on your screen. You can often still walk around. "
        L"Others see you stand still.\nOff: the world jumps forward and you snap back to where "
        L"the server has you. A long block can disconnect you.\n\n"
        L"BLOCK INBOUND\nOn: your screen stops getting updates, but your actions can still reach "
        L"the server. Others see you move.\nOff: everyone jumps to their current positions. You "
        L"may find you were hit while blind.\n\n"
        L"BLOCK OUTBOUND\nOn: you still see others move. They see you stand still.\n"
        L"Off: your game may resend queued actions such as shots. You usually snap back.\n\n"
        L"FREEZE PROCESS\nOn: your whole game stops, picture and input included. "
        L"Others see you stand still.\nOff: the game stutters while it catches up, or "
        L"disconnects.",
        L"How games behave", MB_OK);
}

static void DrawStatus(const DRAWITEMSTRUCT* d) {
    bool on = g_presets[d->CtlID - ID_STATUS].on;
    HBRUSH b = CreateSolidBrush(on ? RGB(30, 150, 60) : RGB(180, 35, 35));
    FillRect(d->hDC, &d->rcItem, b);
    DeleteObject(b);
    SetBkMode(d->hDC, TRANSPARENT);
    SetTextColor(d->hDC, RGB(255, 255, 255));
    RECT rc = d->rcItem;
    DrawTextW(d->hDC, on ? L"ON" : L"OFF", -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
}

static LRESULT CALLBACK MainProc(HWND w, UINT m, WPARAM wp, LPARAM lp) {
    switch (m) {
    case WM_TIMER: Poll(); return 0;
    case WM_DRAWITEM: DrawStatus((const DRAWITEMSTRUCT*)lp); return TRUE;
    case WM_COMMAND: {
        int id = LOWORD(wp), code = HIWORD(wp);
        if (id == ID_SECONDS) {
            if (code == EN_CHANGE && g_seconds) {
                wchar_t buf[8] = L"";
                GetWindowTextW(g_seconds, buf, 8);
                g_maxSeconds = _wtoi(buf);
                Save(L"general", L"max_seconds", std::to_wstring(g_maxSeconds));
            }
            return 0;
        }
        if (code != BN_CLICKED) return 0;
        SetFocus(w);                    // stops Space or Enter from re-pressing a button
        if (id >= ID_STATUS && id < ID_STATUS + KINDS) {
            Set(id - ID_STATUS, !g_presets[id - ID_STATUS].on);
        } else if (id >= ID_KEY && id < ID_KEY + KINDS) {
            StartCapture(id - ID_KEY);
        } else if (id >= ID_MODE && id < ID_MODE + KINDS) {
            Preset& p = g_presets[id - ID_MODE];
            if (p.on) Set(id - ID_MODE, false);
            p.hold = !p.hold;
            Save(p.name, L"mode", p.hold ? L"hold" : L"toggle");
            SetCaptions();
        } else if (id == ID_BROWSE) {
            Browse();
        } else if (id == ID_USEPROGRAM) {
            Cleanup();                  // rules and frozen handles belong to the old target
            Refresh();
            g_useProgram = IsDlgButtonChecked(w, ID_USEPROGRAM) == BST_CHECKED;
            Save(L"general", L"use_program", g_useProgram ? L"1" : L"0");
            SetCaptions();
        } else if (id == ID_HELP) {
            ShowHelp();
        }
        return 0;
    }
    case WM_ENDSESSION: if (wp) Cleanup(); return 0;
    case WM_DESTROY: Cleanup(); PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

static LRESULT CALLBACK OverlayProc(HWND w, UINT m, WPARAM wp, LPARAM lp) {
    if (m != WM_PAINT) return DefWindowProcW(w, m, wp, lp);
    PAINTSTRUCT ps;
    HDC dc = BeginPaint(w, &ps);
    RECT rc;
    GetClientRect(w, &rc);
    HBRUSH green = CreateSolidBrush(RGB(30, 150, 60));
    FillRect(dc, &rc, green);
    DeleteObject(green);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, RGB(255, 255, 255));
    SelectObject(dc, g_font);
    DrawTextW(dc, g_text.c_str(), -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    EndPaint(w, &ps);
    return 0;
}

static int Fail(const wchar_t* why) {
    MessageBoxW(nullptr, why, L"Lag Switch", MB_ICONERROR);
    return 1;
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int show) {
    CreateMutexW(nullptr, TRUE, L"Global\\LagSwitchApp");
    if (GetLastError() == ERROR_ALREADY_EXISTS) return Fail(L"Lag Switch is already running.");
    SetProcessDPIAware();
    HDC screen = GetDC(nullptr);
    g_dpi = GetDeviceCaps(screen, LOGPIXELSX);
    ReleaseDC(nullptr, screen);

    if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) return Fail(L"COM failed.");
    INetFwPolicy2* policy = nullptr;
    if (FAILED(CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER,
                                __uuidof(INetFwPolicy2), (void**)&policy)) ||
        FAILED(policy->get_Rules(&g_rules)))
        return Fail(L"Cannot open Windows Firewall.");
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    g_suspend = (NtProc)GetProcAddress(nt, "NtSuspendProcess");
    g_resume = (NtProc)GetProcAddress(nt, "NtResumeProcess");
    if (!g_suspend || !g_resume) return Fail(L"Process freeze is not available.");

    LoadConfig();
    g_font = CreateFontW(-S(14), 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0,
                         CLEARTYPE_QUALITY, 0, L"Segoe UI");
    g_iconFont = CreateFontW(-S(20), 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0,
                             CLEARTYPE_QUALITY, 0, L"Segoe MDL2 Assets");

    WNDCLASSW wc = {};
    wc.lpfnWndProc = MainProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"LagSwitchMain";
    RegisterClassW(&wc);
    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    RECT rc = {0, 0, S(512), S(332)};
    AdjustWindowRect(&rc, style, FALSE);
    g_win = CreateWindowExW(0, wc.lpszClassName, L"Lag Switch", style, CW_USEDEFAULT, CW_USEDEFAULT,
                            rc.right - rc.left, rc.bottom - rc.top, nullptr, nullptr, inst, nullptr);

    wc.lpfnWndProc = OverlayProc;
    wc.hbrBackground = nullptr;
    wc.lpszClassName = L"LagSwitchOverlay";
    RegisterClassW(&wc);
    g_overlay = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TRANSPARENT | WS_EX_LAYERED,
        wc.lpszClassName, L"", WS_POPUP, 10, 10, S(320), S(28), nullptr, nullptr, inst, nullptr);
    SetLayeredWindowAttributes(g_overlay, 0, 210, LWA_ALPHA);

    Build();
    Cleanup();                          // clear rules left by a killed session
    for (long t : {NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC}) {
        VARIANT_BOOL enabled = VARIANT_TRUE;
        policy->get_FirewallEnabled((NET_FW_PROFILE_TYPE2)t, &enabled);
        if (!enabled) { Say(L"Warning: Windows Firewall is off for a profile."); break; }
    }
    ShowWindow(g_win, show);
    SetTimer(g_win, 1, 10, nullptr);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
