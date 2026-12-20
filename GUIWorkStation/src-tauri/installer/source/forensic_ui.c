#include <windows.h>
#include <windowsx.h>
#include <stdio.h>
#include <stdlib.h>
#include <nsis/pluginapi.h>

/* Palette (matches GUIWorkStation/src/index.css) */
#define COL_INK_950 RGB(5,9,16)
#define COL_INK_900 RGB(7,14,24)
#define COL_INK_850 RGB(10,20,34)
#define COL_INK_800 RGB(13,26,43)
#define COL_INK_750 RGB(19,37,59)
#define COL_INK_700 RGB(27,51,78)
#define COL_BRONZE_100 RGB(251,240,215)
#define COL_BRONZE_200 RGB(240,217,168)
#define COL_BRONZE_300 RGB(226,194,131)
#define COL_BRONZE_400 RGB(207,165,94)
#define COL_PULSE_300 RGB(126,228,241)
#define COL_PULSE_400 RGB(78,210,228)
#define COL_MIST_100 RGB(231,238,248)
#define COL_MIST_200 RGB(201,215,233)
#define COL_MIST_300 RGB(159,178,203)
#define COL_MIST_400 RGB(116,137,165)
#define COL_MIST_500 RGB(84,103,128)
#define COL_MIST_600 RGB(60,76,98)
#define COL_CORAL_400 RGB(255,107,107)

#define MAX_SKINNED 128

typedef HRESULT (WINAPI *PFN_SetWindowTheme)(HWND, LPCWSTR, LPCWSTR);
static void apply_empty_theme(HWND hwnd) {
    HMODULE ux = LoadLibraryW(L"uxtheme.dll");
    if (ux) {
        PFN_SetWindowTheme fn = (PFN_SetWindowTheme)(void*)GetProcAddress(ux, "SetWindowTheme");
        if (fn) fn(hwnd, L"", L"");
    }
}
typedef struct {
    HWND hwnd;
    WNDPROC oldProc;
    int kind;
    int bg;
    int fg;
    int hover;
    int hot;
} SkinEntry;

static SkinEntry g_entries[MAX_SKINNED];
static HINSTANCE g_hInst = NULL;
static HMODULE g_pinned = NULL;

static void pin_self(void) {
    HMODULE h = NULL;
    if (g_pinned) return;
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                           (LPCWSTR)(const void *)&pin_self, &h)) {
        g_pinned = h;
    }
}

BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_hInst = hInst;
        DisableThreadLibraryCalls(hInst);
    }
    return TRUE;
}

static SkinEntry *find_entry(HWND hwnd) {
    int i;
    for (i = 0; i < MAX_SKINNED; i++) {
        if (g_entries[i].hwnd == hwnd) return &g_entries[i];
    }
    return NULL;
}

static SkinEntry *add_entry(HWND hwnd, WNDPROC oldProc, int kind, COLORREF bg) {
    int i;
    SkinEntry *freeEntry = NULL;
    for (i = 0; i < MAX_SKINNED; i++) {
        if (g_entries[i].hwnd == hwnd) return &g_entries[i];
        if (!g_entries[i].hwnd && !freeEntry) freeEntry = &g_entries[i];
    }
    if (!freeEntry) return NULL;
    freeEntry->hwnd = hwnd;
    freeEntry->oldProc = oldProc;
    freeEntry->kind = kind;
    freeEntry->bg = (int)bg;
    freeEntry->fg = (int)COL_MIST_100;
    freeEntry->hover = 0;
    freeEntry->hot = 0;
    return freeEntry;
}

static void remove_entry(HWND hwnd) {
    int i;
    for (i = 0; i < MAX_SKINNED; i++) {
        if (g_entries[i].hwnd == hwnd) {
            g_entries[i].hwnd = NULL;
            g_entries[i].oldProc = NULL;
            return;
        }
    }
}

static int scale_for_hwnd(HWND hwnd, int value) {
    HDC dc = GetDC(hwnd);
    int dpi = 96;
    if (dc) {
        dpi = GetDeviceCaps(dc, LOGPIXELSX);
        ReleaseDC(hwnd, dc);
    }
    if (dpi < 96) dpi = 96;
    return MulDiv(value, dpi, 96);
}

static COLORREF parse_hex_color(const wchar_t *s, COLORREF fallback) {
    unsigned long v;
    wchar_t *end = NULL;
    if (!s || !s[0]) return fallback;
    v = wcstoul(s, &end, 16);
    if (end == s) return fallback;
    return RGB((v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF);
}

static void fill_rect_color(HDC dc, const RECT *rc, COLORREF color) {
    HBRUSH brush = CreateSolidBrush(color);
    if (brush) {
        FillRect(dc, rc, brush);
        DeleteObject(brush);
    }
}

static void fill_gradient_round(HDC dc, const RECT *rc, COLORREF top, COLORREF bottom, int radius) {
    HDC mem = CreateCompatibleDC(dc);
    RECT r = *rc;
    int w = r.right - r.left;
    int h = r.bottom - r.top;
    HBITMAP bmp;
    HBRUSH brush;
    HRGN rgn;
    TRIVERTEX vert[2];
    GRADIENT_RECT grad;
    if (w <= 0 || h <= 0) { if (mem) DeleteDC(mem); return; }
    bmp = CreateCompatibleBitmap(dc, w, h);
    if (!mem || !bmp) {
        if (bmp) DeleteObject(bmp);
        if (mem) DeleteDC(mem);
        return;
    }
    SelectObject(mem, bmp);
    brush = CreateSolidBrush(top);
    if (brush) { FillRect(mem, &(RECT){0,0,w,h}, brush); DeleteObject(brush); }
    vert[0].x = 0; vert[0].y = 0;
    vert[0].Red = (COLOR16)(GetRValue(top) << 8);
    vert[0].Green = (COLOR16)(GetGValue(top) << 8);
    vert[0].Blue = (COLOR16)(GetBValue(top) << 8);
    vert[0].Alpha = 0;
    vert[1].x = w; vert[1].y = h;
    vert[1].Red = (COLOR16)(GetRValue(bottom) << 8);
    vert[1].Green = (COLOR16)(GetGValue(bottom) << 8);
    vert[1].Blue = (COLOR16)(GetBValue(bottom) << 8);
    vert[1].Alpha = 0;
    grad.UpperLeft = 0; grad.LowerRight = 1;
    GradientFill(mem, vert, 2, &grad, 1, GRADIENT_FILL_RECT_V);
    rgn = CreateRoundRectRgn(0, 0, w + 1, h + 1, radius * 2, radius * 2);
    if (rgn) {
        SelectClipRgn(dc, NULL);
        IntersectClipRect(dc, r.left, r.top, r.right, r.bottom);
        SelectClipRgn(dc, rgn);
        BitBlt(dc, r.left, r.top, w, h, mem, 0, 0, SRCCOPY);
        SelectClipRgn(dc, NULL);
        DeleteObject(rgn);
    }
    DeleteObject(bmp);
    DeleteDC(mem);
}

static void draw_round_border(HDC dc, const RECT *rc, COLORREF color, int width, int radius) {
    HPEN pen = CreatePen(PS_SOLID, width, color);
    HGDIOBJ oldPen = SelectObject(dc, pen);
    HGDIOBJ oldBrush = SelectObject(dc, GetStockObject(HOLLOW_BRUSH));
    RoundRect(dc, rc->left, rc->top, rc->right, rc->bottom, radius * 2, radius * 2);
    SelectObject(dc, oldBrush);
    SelectObject(dc, oldPen);
    DeleteObject(pen);
}

static void paint_button(HWND hwnd, SkinEntry *e) {
    PAINTSTRUCT ps;
    HDC dc = BeginPaint(hwnd, &ps);
    RECT rc;
    RECT rcText;
    int w, h, radius, kind, disabled, focused, pressed;
    COLORREF bg, top, bottom, border, text;
    wchar_t label[512];
    HFONT font;
    HGDIOBJ oldFont;
    HDC mem;
    HBITMAP bmp;
    int dpi;

    GetClientRect(hwnd, &rc);
    w = rc.right - rc.left;
    h = rc.bottom - rc.top;
    if (w <= 0 || h <= 0) { EndPaint(hwnd, &ps); return; }

    dpi = scale_for_hwnd(hwnd, 100);
    radius = MulDiv(6, dpi, 100);
    kind = e ? e->kind : 1;
    disabled = !IsWindowEnabled(hwnd);
    focused = (GetFocus() == hwnd);
    pressed = ((SendMessageW(hwnd, BM_GETSTATE, 0, 0) & BST_PUSHED) != 0);

    if (disabled) {
        top = COL_INK_800; bottom = COL_INK_850; border = RGB(25,42,62); text = COL_MIST_500;
    } else if (kind == 2) { /* danger */
        if (pressed) { top = RGB(90,30,38); bottom = RGB(64,20,27); border = RGB(255,156,156); }
        else if (e && e->hover) { top = RGB(96,34,42); bottom = RGB(64,22,29); border = RGB(255,156,156); }
        else { top = RGB(72,27,35); bottom = RGB(48,19,26); border = RGB(229,72,77); }
        text = RGB(255,214,214);
    } else if (kind == 0) { /* secondary */
        if (pressed) { top = COL_INK_850; bottom = COL_INK_900; border = COL_MIST_500; }
        else if (e && e->hover) { top = RGB(23,45,71); bottom = COL_INK_750; border = RGB(115,160,205); }
        else { top = RGB(17, 34, 55); bottom = COL_INK_800; border = RGB(38,69,102); }
        text = COL_MIST_100;
    } else { /* primary */
        if (pressed) { top = COL_INK_750; bottom = COL_INK_800; border = COL_BRONZE_400; }
        else if (e && e->hover) { top = RGB(30,55,83); bottom = RGB(17,34,55); border = COL_BRONZE_300; }
        else { top = RGB(24,45,71); bottom = RGB(15,30,49); border = COL_BRONZE_400; }
        text = COL_BRONZE_100;
    }
    if (focused && !disabled) border = COL_PULSE_400;

    bg = e ? (COLORREF)e->bg : COL_INK_950;

    mem = CreateCompatibleDC(dc);
    bmp = CreateCompatibleBitmap(dc, w, h);
    if (mem && bmp) {
        RECT local = {0, 0, w, h};
        HRGN rgn;
        HPEN pen;
        HGDIOBJ oldPen, oldBrush;
        SelectObject(mem, bmp);
        fill_rect_color(mem, &local, bg);
        fill_gradient_round(mem, &local, top, bottom, radius);
        rgn = CreateRoundRectRgn(0, 0, w + 1, h + 1, radius * 2, radius * 2);
        pen = CreatePen(PS_SOLID, 1, border);
        oldPen = SelectObject(mem, pen);
        oldBrush = SelectObject(mem, GetStockObject(HOLLOW_BRUSH));
        if (rgn) { SelectClipRgn(mem, rgn); }
        RoundRect(mem, 0, 0, w, h, radius * 2, radius * 2);
        SelectClipRgn(mem, NULL);
        if (rgn) DeleteObject(rgn);
        SelectObject(mem, oldBrush);
        SelectObject(mem, oldPen);
        DeleteObject(pen);

        GetWindowTextW(hwnd, label, 512);
        font = (HFONT)SendMessageW(hwnd, WM_GETFONT, 0, 0);
        oldFont = font ? SelectObject(mem, font) : NULL;
        SetBkMode(mem, TRANSPARENT);
        SetTextColor(mem, text);
        rcText = local;
        rcText.left += scale_for_hwnd(hwnd, 8);
        rcText.right -= scale_for_hwnd(hwnd, 8);
        if (pressed) rcText.top += 1;
        DrawTextW(mem, label, -1, &rcText, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        if (oldFont) SelectObject(mem, oldFont);
        BitBlt(dc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
    }
    if (bmp) DeleteObject(bmp);
    if (mem) DeleteDC(mem);
    EndPaint(hwnd, &ps);
}

static void paint_toggle(HWND hwnd, SkinEntry *e) {
    PAINTSTRUCT ps;
    HDC dc = BeginPaint(hwnd, &ps);
    RECT rc;
    int w, h, dpi, box, x, y, checked, disabled, focused, isRadio;
    COLORREF bg, border, boxFill, textColor, checkColor;
    wchar_t label[512];
    HFONT font;
    HGDIOBJ oldFont;
    int textX;
    RECT textRect;

    GetClientRect(hwnd, &rc);
    w = rc.right; h = rc.bottom;
    if (w <= 0 || h <= 0) { EndPaint(hwnd, &ps); return; }
    dpi = scale_for_hwnd(hwnd, 100);
    box = MulDiv(15, dpi, 100);
    if (box > h - 2) box = h - 2;
    if (box < 8) box = h;
    isRadio = e && (e->kind == 11);
    checked = ((SendMessageW(hwnd, BM_GETCHECK, 0, 0) & BST_CHECKED) != 0);
    disabled = !IsWindowEnabled(hwnd);
    focused = (GetFocus() == hwnd);
    bg = e ? (COLORREF)e->bg : COL_INK_850;

    fill_rect_color(dc, &rc, bg);

    x = MulDiv(2, dpi, 100);
    y = (h - box) / 2;
    if (isRadio) {
        HBRUSH brush;
        HPEN pen;
        HGDIOBJ oldBrush, oldPen;
        int penW = MulDiv(1, dpi, 100); if (penW < 1) penW = 1;
        border = disabled ? RGB(42,58,78) : ((e && e->hover) ? COL_PULSE_400 : RGB(92,118,150));
        if (focused && !disabled) border = COL_PULSE_400;
        boxFill = disabled ? RGB(13,26,43) : RGB(11,24,40);
        brush = CreateSolidBrush(boxFill);
        pen = CreatePen(PS_SOLID, penW, border);
        oldBrush = SelectObject(dc, brush);
        oldPen = SelectObject(dc, pen);
        Ellipse(dc, x, y, x + box + 1, y + box + 1);
        SelectObject(dc, oldPen);
        SelectObject(dc, oldBrush);
        DeleteObject(pen);
        DeleteObject(brush);
        if (checked) {
            int inset = box * 4 / 15;
            HBRUSH dot = CreateSolidBrush(disabled ? COL_MIST_500 : COL_BRONZE_300);
            oldBrush = SelectObject(dc, dot);
            oldPen = SelectObject(dc, GetStockObject(NULL_PEN));
            Ellipse(dc, x + inset, y + inset, x + box + 1 - inset, y + box + 1 - inset);
            SelectObject(dc, oldPen);
            SelectObject(dc, oldBrush);
            DeleteObject(dot);
        }
        if (focused && !disabled) {
            HPEN fpen = CreatePen(PS_DOT, 1, COL_PULSE_400);
            HGDIOBJ op = SelectObject(dc, fpen);
            HGDIOBJ ob = SelectObject(dc, GetStockObject(HOLLOW_BRUSH));
            Ellipse(dc, x - 3, y - 3, x + box + 4, y + box + 4);
            SelectObject(dc, ob); SelectObject(dc, op); DeleteObject(fpen);
        }
    } else {
        int radius = MulDiv(3, dpi, 100);
        HBRUSH brush;
        HPEN pen;
        HGDIOBJ oldBrush, oldPen;
        border = disabled ? RGB(42,58,78) : ((e && e->hover) ? COL_PULSE_400 : RGB(84,112,146));
        if (focused && !disabled) border = COL_PULSE_400;
        boxFill = checked ? (disabled ? RGB(70,98,110) : COL_PULSE_400) : (disabled ? RGB(13,26,43) : RGB(9,20,35));
        brush = CreateSolidBrush(boxFill);
        pen = CreatePen(PS_SOLID, 1, border);
        oldBrush = SelectObject(dc, brush);
        oldPen = SelectObject(dc, pen);
        RoundRect(dc, x, y, x + box + 1, y + box + 1, radius * 2, radius * 2);
        SelectObject(dc, oldPen);
        SelectObject(dc, oldBrush);
        DeleteObject(pen);
        DeleteObject(brush);
        if (checked) {
            int penW = box / 7; if (penW < 2) penW = 2;
            pen = CreatePen(PS_SOLID, penW, COL_INK_950);
            oldPen = SelectObject(dc, pen);
            {
                POINT pts[3];
                pts[0].x = x + box * 20 / 100; pts[0].y = y + box * 53 / 100;
                pts[1].x = x + box * 40 / 100; pts[1].y = y + box * 73 / 100;
                pts[2].x = x + box * 80 / 100; pts[2].y = y + box * 27 / 100;
                Polyline(dc, pts, 3);
            }
            SelectObject(dc, oldPen);
            DeleteObject(pen);
        }
    }

    GetWindowTextW(hwnd, label, 512);
    font = (HFONT)SendMessageW(hwnd, WM_GETFONT, 0, 0);
    oldFont = font ? SelectObject(dc, font) : NULL;
    SetBkMode(dc, TRANSPARENT);
    textColor = disabled ? COL_MIST_500 : COL_MIST_100;
    SetTextColor(dc, textColor);
    textX = x + box + MulDiv(8, dpi, 100);
    textRect.left = textX;
    textRect.top = 0;
    textRect.right = w;
    textRect.bottom = h;
    DrawTextW(dc, label, -1, &textRect, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    if (oldFont) SelectObject(dc, oldFont);
    EndPaint(hwnd, &ps);
}

#ifndef PBM_SETRANGE
#define PBM_SETRANGE (WM_USER + 1)
#define PBM_SETPOS (WM_USER + 2)
#define PBM_SETRANGE32 (WM_USER + 6)
#define PBM_GETRANGE (WM_USER + 7)
#define PBM_GETPOS (WM_USER + 8)
#define PBM_SETSTATE (WM_USER + 16)
#endif

static void paint_progress(HWND hwnd, SkinEntry *e) {
    PAINTSTRUCT ps;
    HDC dc = BeginPaint(hwnd, &ps);
    RECT rc;
    int w, h, low, high, pos, pct, radius, pad, fillW;
    COLORREF bg, border;
    HDC mem;
    HBITMAP bmp;

    GetClientRect(hwnd, &rc);
    w = rc.right - rc.left;
    h = rc.bottom - rc.top;
    if (w <= 0 || h <= 0) { EndPaint(hwnd, &ps); return; }
    bg = e ? (COLORREF)e->bg : COL_INK_900;
    radius = h / 2;
    pad = 1;

    mem = CreateCompatibleDC(dc);
    bmp = CreateCompatibleBitmap(dc, w, h);
    if (mem && bmp) {
        RECT local = {0, 0, w, h};
        RECT track;
        HRGN rgn;
        HPEN pen;
        HGDIOBJ oldPen, oldBrush;
        SelectObject(mem, bmp);
        fill_rect_color(mem, &local, bg);
        rgn = CreateRoundRectRgn(0, 0, w + 1, h + 1, radius * 2, radius * 2);
        if (rgn) SelectClipRgn(mem, rgn);
        fill_rect_color(mem, &local, RGB(8, 20, 33));
        border = IsWindowEnabled(hwnd) ? RGB(31, 58, 88) : RGB(22, 40, 60);
        pen = CreatePen(PS_SOLID, 1, border);
        oldPen = SelectObject(mem, pen);
        oldBrush = SelectObject(mem, GetStockObject(HOLLOW_BRUSH));
        RoundRect(mem, 0, 0, w, h, radius * 2, radius * 2);
        SelectObject(mem, oldBrush);
        SelectObject(mem, oldPen);
        DeleteObject(pen);

        /* PBM_GETRANGE: wParam TRUE returns the low limit, FALSE the high limit. */
        low = (int)SendMessageW(hwnd, PBM_GETRANGE, TRUE, 0);
        high = (int)SendMessageW(hwnd, PBM_GETRANGE, FALSE, 0);
        pos = (int)SendMessageW(hwnd, PBM_GETPOS, 0, 0);
        if (high <= low) high = low + 100;
        pct = (pos - low) * 100 / (high - low);
        if (pct < 0) pct = 0;
        if (pct > 100) pct = 100;
        fillW = (w - pad * 2) * pct / 100;
        if (fillW > 0 && IsWindowEnabled(hwnd)) {
            int fh = h - pad * 2;
            int frad = fh / 2;
            int i;
            HDC fmem = CreateCompatibleDC(mem);
            HBITMAP fbmp = CreateCompatibleBitmap(mem, fillW, fh);
            if (fmem && fbmp) {
                HRGN frgn;
                SelectObject(fmem, fbmp);
                for (i = 0; i < fh; i++) {
                    int t = fh > 1 ? i * 255 / (fh - 1) : 0;
                    COLORREF c = RGB((226 * (255 - t) + 207 * t) / 255,
                                     (194 * (255 - t) + 165 * t) / 255,
                                     (131 * (255 - t) + 94 * t) / 255);
                    HBRUSH b = CreateSolidBrush(c);
                    RECT line = {0, i, fillW, i + 1};
                    FillRect(fmem, &line, b);
                    DeleteObject(b);
                }
                frgn = CreateRoundRectRgn(0, 0, fillW + 1, fh + 1, frad * 2, frad * 2);
                if (frgn) {
                    SelectClipRgn(mem, frgn);
                    BitBlt(mem, pad, pad, fillW, fh, fmem, 0, 0, SRCCOPY);
                    SelectClipRgn(mem, rgn);
                    DeleteObject(frgn);
                } else {
                    BitBlt(mem, pad, pad, fillW, fh, fmem, 0, 0, SRCCOPY);
                }
                DeleteObject(fbmp);
                DeleteDC(fmem);
            }
        }
        SelectClipRgn(mem, NULL);
        if (rgn) DeleteObject(rgn);
        BitBlt(dc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
    }
    if (bmp) DeleteObject(bmp);
    if (mem) DeleteDC(mem);
    EndPaint(hwnd, &ps);
}

static void paint_groupbox(HWND hwnd, SkinEntry *e) {
    PAINTSTRUCT ps;
    HDC dc = BeginPaint(hwnd, &ps);
    RECT rc;
    int w, h, top, radius;
    COLORREF bg, border;
    HDC mem;
    HBITMAP bmp;

    GetClientRect(hwnd, &rc);
    w = rc.right - rc.left;
    h = rc.bottom - rc.top;
    if (w <= 0 || h <= 0) { EndPaint(hwnd, &ps); return; }
    bg = e ? (COLORREF)e->bg : COL_INK_850;
    border = RGB(30, 55, 82);
    top = scale_for_hwnd(hwnd, 12);
    radius = scale_for_hwnd(hwnd, 8);

    mem = CreateCompatibleDC(dc);
    bmp = CreateCompatibleBitmap(dc, w, h);
    if (mem && bmp) {
        RECT local = {0, 0, w, h};
        RECT frame = {0, top, w, h};
        HRGN rgn;
        HPEN pen;
        HGDIOBJ oldPen, oldBrush;
        wchar_t label[256];
        HFONT font;
        HGDIOBJ oldFont;
        RECT tr;
        int pad;

        SelectObject(mem, bmp);
        fill_rect_color(mem, &local, bg);

        pen = CreatePen(PS_SOLID, 1, border);
        oldPen = SelectObject(mem, pen);
        oldBrush = SelectObject(mem, GetStockObject(HOLLOW_BRUSH));
        RoundRect(mem, frame.left, frame.top, frame.right, frame.bottom, radius * 2, radius * 2);
        SelectObject(mem, oldBrush);
        SelectObject(mem, oldPen);
        DeleteObject(pen);

        label[0] = 0;
        GetWindowTextW(hwnd, label, 256);
        font = (HFONT)SendMessageW(hwnd, WM_GETFONT, 0, 0);
        oldFont = font ? SelectObject(mem, font) : NULL;
        SetBkMode(mem, TRANSPARENT);
        SetTextColor(mem, COL_MIST_300);
        if (font) {
            SIZE sz;
            if (GetTextExtentPoint32W(mem, label, lstrlenW(label), &sz)) {
                pad = scale_for_hwnd(hwnd, 14);
                RECT clear = {pad - 3, 0, pad + sz.cx + 4, top + 1};
                fill_rect_color(mem, &clear, bg);
                tr.left = pad;
                tr.top = 0;
                tr.right = pad + sz.cx + 2;
                tr.bottom = top + 4;
                DrawTextW(mem, label, -1, &tr, DT_LEFT | DT_TOP | DT_SINGLELINE);
            }
        }
        if (oldFont) SelectObject(mem, oldFont);
        BitBlt(dc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
    }
    if (bmp) DeleteObject(bmp);
    if (mem) DeleteDC(mem);
    EndPaint(hwnd, &ps);
}

static void paint_edit_frame(HWND hwnd, SkinEntry *e) {
    HDC dc = GetWindowDC(hwnd);
    if (!dc) return;
    {
        RECT r;
        int w, h;
        COLORREF bg = e ? (COLORREF)e->bg : COL_INK_850;
        COLORREF border;
        HPEN pen;
        HGDIOBJ oldPen, oldBrush;
        HBRUSH fill;

        GetWindowRect(hwnd, &r);
        w = r.right - r.left;
        h = r.bottom - r.top;
        if (w <= 0 || h <= 0) { ReleaseDC(hwnd, dc); return; }

        if (!IsWindowEnabled(hwnd)) border = RGB(25, 42, 62);
        else if (GetFocus() == hwnd) border = COL_PULSE_400;
        else border = RGB(38, 69, 102);

        fill = CreateSolidBrush(bg);
        if (fill) {
            RECT local = {0, 0, w, h};
            FillRect(dc, &local, fill);
            DeleteObject(fill);
        }
        pen = CreatePen(PS_SOLID, 1, border);
        oldPen = SelectObject(dc, pen);
        oldBrush = SelectObject(dc, GetStockObject(HOLLOW_BRUSH));
        Rectangle(dc, 0, 0, w, h);
        SelectObject(dc, oldBrush);
        SelectObject(dc, oldPen);
        DeleteObject(pen);
    }
    ReleaseDC(hwnd, dc);
}

static void paint_brand(HWND hwnd, SkinEntry *e) {
    PAINTSTRUCT ps;
    HDC dc = BeginPaint(hwnd, &ps);
    RECT rc;
    int w, h;
    COLORREF bg = e ? (COLORREF)e->bg : COL_INK_950;
    COLORREF fg = e ? (COLORREF)e->fg : COL_MIST_400;
    HDC mem;
    HBITMAP bmp;

    GetClientRect(hwnd, &rc);
    w = rc.right - rc.left;
    h = rc.bottom - rc.top;
    if (w > 0 && h > 0) {
        mem = CreateCompatibleDC(dc);
        bmp = CreateCompatibleBitmap(dc, w, h);
        if (mem && bmp) {
            RECT local = {0, 0, w, h};
            RECT tr;
            wchar_t label[256];
            HFONT font;
            HGDIOBJ oldFont;
            SelectObject(mem, bmp);
            fill_rect_color(mem, &local, bg);
            label[0] = 0;
            GetWindowTextW(hwnd, label, 256);
            font = (HFONT)SendMessageW(hwnd, WM_GETFONT, 0, 0);
            oldFont = font ? SelectObject(mem, font) : NULL;
            SetBkMode(mem, TRANSPARENT);
            SetTextColor(mem, fg);
            tr = local;
            tr.left += scale_for_hwnd(hwnd, 8);
            tr.right -= scale_for_hwnd(hwnd, 8);
            DrawTextW(mem, label, -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            if (oldFont) SelectObject(mem, oldFont);
            BitBlt(dc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
        }
        if (bmp) DeleteObject(bmp);
        if (mem) DeleteDC(mem);
    }
    EndPaint(hwnd, &ps);
}

static LRESULT CALLBACK skin_proc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    SkinEntry *e = find_entry(hwnd);
    WNDPROC oldProc = e ? e->oldProc : NULL;

    if (!e) return DefWindowProcW(hwnd, msg, wParam, lParam);

    if (msg == WM_TIMER && wParam == 0x51) {
        KillTimer(hwnd, 0x51);
        InvalidateRect(hwnd, NULL, TRUE);
        return 0;
    }

    if (e->kind == 50) {
        switch (msg) {
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT:
            paint_brand(hwnd, e);
            return 0;
        case WM_SETFONT:
        case WM_SETTEXT:
        case WM_ENABLE:
        case WM_SHOWWINDOW: {
            LRESULT r = oldProc ? CallWindowProcW(oldProc, hwnd, msg, wParam, lParam) : 0;
            InvalidateRect(hwnd, NULL, FALSE);
            return r;
        }
        case WM_NCDESTROY: {
            LRESULT r = oldProc ? CallWindowProcW(oldProc, hwnd, msg, wParam, lParam) : 0;
            remove_entry(hwnd);
            return r;
        }
        default:
            break;
        }
        return oldProc ? CallWindowProcW(oldProc, hwnd, msg, wParam, lParam) : DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    if (e->kind == 40 || e->kind == 60) {
        switch (msg) {
        case WM_NCPAINT:
            paint_edit_frame(hwnd, e);
            return 0;
        case WM_SETFOCUS:
        case WM_KILLFOCUS:
        case WM_ENABLE: {
            LRESULT r = oldProc ? CallWindowProcW(oldProc, hwnd, msg, wParam, lParam) : 0;
            RedrawWindow(hwnd, NULL, NULL, RDW_FRAME | RDW_INVALIDATE);
            return r;
        }
        case WM_NCDESTROY: {
            LRESULT r = oldProc ? CallWindowProcW(oldProc, hwnd, msg, wParam, lParam) : 0;
            remove_entry(hwnd);
            return r;
        }
        default:
            break;
        }
        return oldProc ? CallWindowProcW(oldProc, hwnd, msg, wParam, lParam) : DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    if (e->kind == 20) {
        switch (msg) {
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT:
            paint_progress(hwnd, e);
            return 0;
        case PBM_SETPOS:
        case PBM_SETRANGE:
        case PBM_SETRANGE32:
        case PBM_SETSTATE:
        case WM_ENABLE: {
            LRESULT r = oldProc ? CallWindowProcW(oldProc, hwnd, msg, wParam, lParam) : 0;
            InvalidateRect(hwnd, NULL, FALSE);
            return r;
        }
        case WM_NCDESTROY: {
            LRESULT r = oldProc ? CallWindowProcW(oldProc, hwnd, msg, wParam, lParam) : 0;
            remove_entry(hwnd);
            return r;
        }
        default:
            break;
        }
        return oldProc ? CallWindowProcW(oldProc, hwnd, msg, wParam, lParam) : DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    switch (msg) {
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT:
        if (e->kind == 30) paint_groupbox(hwnd, e);
        else if (e->kind < 10) paint_button(hwnd, e);
        else paint_toggle(hwnd, e);
        return 0;
    case WM_MOUSEMOVE: {
        if (!e->hover) {
            TRACKMOUSEEVENT tme;
            e->hover = 1;
            InvalidateRect(hwnd, NULL, FALSE);
            tme.cbSize = sizeof(tme);
            tme.dwFlags = TME_LEAVE;
            tme.hwndTrack = hwnd;
            tme.dwHoverTime = 0;
            TrackMouseEvent(&tme);
        }
        break;
    }
    case WM_MOUSELEAVE:
        if (e->hover) {
            e->hover = 0;
            InvalidateRect(hwnd, NULL, FALSE);
        }
        break;
    case WM_LBUTTONDOWN:
    case WM_LBUTTONUP:
    case WM_LBUTTONDBLCLK:
    case WM_SETFOCUS:
    case WM_KILLFOCUS:
    case WM_ENABLE:
    case WM_SETTEXT:
    case WM_SETFONT:
    case WM_KEYDOWN:
    case WM_KEYUP:
    case BM_SETCHECK:
    case BM_SETSTATE:
        if (oldProc) {
            LRESULT r = CallWindowProcW(oldProc, hwnd, msg, wParam, lParam);
            InvalidateRect(hwnd, NULL, FALSE);
            return r;
        }
        break;
    case WM_NCDESTROY: {
        LRESULT r = oldProc ? CallWindowProcW(oldProc, hwnd, msg, wParam, lParam) : 0;
        remove_entry(hwnd);
        return r;
    }
    }
    return oldProc ? CallWindowProcW(oldProc, hwnd, msg, wParam, lParam) : DefWindowProcW(hwnd, msg, wParam, lParam);
}

static void skin_window(HWND hwnd, int kind, COLORREF bg) {
    SkinEntry *e;
    LONG_PTR old;
    if (!IsWindow(hwnd)) return;
    e = find_entry(hwnd);
    if (e) { e->kind = kind; e->bg = (int)bg; e->hover = 0; InvalidateRect(hwnd, NULL, TRUE); return; }
    if (kind == 30) {
        LONG_PTR style = GetWindowLongPtrW(hwnd, GWL_STYLE);
        SetWindowLongPtrW(hwnd, GWL_STYLE, style | WS_CLIPSIBLINGS);
        SetWindowPos(hwnd, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    }
    if (kind == 40) {
        LONG_PTR style = GetWindowLongPtrW(hwnd, GWL_STYLE);
        SetWindowLongPtrW(hwnd, GWL_STYLE, style | WS_BORDER | WS_CLIPSIBLINGS);
        SetWindowPos(hwnd, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
    }
    if (kind == 60) {
        LONG_PTR style = GetWindowLongPtrW(hwnd, GWL_STYLE);
        LONG_PTR ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        ex &= ~WS_EX_CLIENTEDGE;
        SetWindowLongPtrW(hwnd, GWL_EXSTYLE, ex);
        SetWindowLongPtrW(hwnd, GWL_STYLE, (style & ~WS_DLGFRAME) | WS_BORDER | WS_CLIPSIBLINGS);
        SetWindowPos(hwnd, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
    }
    old = SetWindowLongPtrW(hwnd, GWLP_WNDPROC, (LONG_PTR)skin_proc);
    if (!old) return;
    add_entry(hwnd, (WNDPROC)old, kind, bg);
    if (kind != 40 && kind != 20) apply_empty_theme(hwnd);
    InvalidateRect(hwnd, NULL, TRUE);
    if (kind == 30 || kind == 40) RedrawWindow(hwnd, NULL, NULL, RDW_FRAME | RDW_INVALIDATE | RDW_ERASE);
    SetTimer(hwnd, 0x51, 40, NULL);
}

void __declspec(dllexport) SkinButton(HWND hwndParent, int string_size, LPTSTR variables, stack_t **stacktop, extra_parameters *extra, ...) {
    EXDLL_INIT();
    pin_self();
    {
        wchar_t hwndStr[64] = {0}, kindStr[64] = {0}, bgStr[64] = {0};
        HWND hwnd;
        int kind = 1;
        COLORREF bg = COL_INK_950;
        if (popstring(hwndStr)) return;
        if (popstring(kindStr)) return;
        popstring(bgStr);
        hwnd = (HWND)(UINT_PTR)wcstoul(hwndStr, NULL, 10);
        if (kindStr[0] == L'0' || lstrcmpiW(kindStr, L"secondary") == 0) kind = 0;
        else if (kindStr[0] == L'2' || lstrcmpiW(kindStr, L"danger") == 0) kind = 2;
        else kind = 1;
        bg = parse_hex_color(bgStr, COL_INK_950);
        skin_window(hwnd, kind, bg);
    }
}

void __declspec(dllexport) SkinGroup(HWND hwndParent, int string_size, LPTSTR variables, stack_t **stacktop, extra_parameters *extra, ...) {
    EXDLL_INIT();
    pin_self();
    {
        wchar_t hwndStr[64] = {0}, bgStr[64] = {0};
        HWND hwnd;
        COLORREF bg = COL_INK_850;
        if (popstring(hwndStr)) return;
        popstring(bgStr);
        hwnd = (HWND)(UINT_PTR)wcstoul(hwndStr, NULL, 10);
        bg = parse_hex_color(bgStr, COL_INK_850);
        skin_window(hwnd, 30, bg);
    }
}

void __declspec(dllexport) SkinBrand(HWND hwndParent, int string_size, LPTSTR variables, stack_t **stacktop, extra_parameters *extra, ...) {
    EXDLL_INIT();
    pin_self();
    {
        wchar_t hwndStr[64] = {0}, bgStr[64] = {0}, fgStr[64] = {0};
        HWND hwnd;
        COLORREF bg = COL_INK_950, fg = COL_MIST_400;
        SkinEntry *entry;
        if (popstring(hwndStr)) return;
        if (popstring(bgStr)) return;
        popstring(fgStr);
        hwnd = (HWND)(UINT_PTR)wcstoul(hwndStr, NULL, 10);
        bg = parse_hex_color(bgStr, bg);
        fg = parse_hex_color(fgStr, fg);
        skin_window(hwnd, 50, bg);
        entry = find_entry(hwnd);
        if (entry) {
            entry->fg = (int)fg;
            InvalidateRect(hwnd, NULL, FALSE);
        }
    }
}

void __declspec(dllexport) SkinEdit(HWND hwndParent, int string_size, LPTSTR variables, stack_t **stacktop, extra_parameters *extra, ...) {
    EXDLL_INIT();
    pin_self();
    {
        wchar_t hwndStr[64] = {0}, bgStr[64] = {0};
        HWND hwnd;
        COLORREF bg = COL_INK_850;
        if (popstring(hwndStr)) return;
        popstring(bgStr);
        hwnd = (HWND)(UINT_PTR)wcstoul(hwndStr, NULL, 10);
        bg = parse_hex_color(bgStr, COL_INK_850);
        skin_window(hwnd, 40, bg);
    }
}

void __declspec(dllexport) SkinToggle(HWND hwndParent, int string_size, LPTSTR variables, stack_t **stacktop, extra_parameters *extra, ...) {
    EXDLL_INIT();
    pin_self();
    {
        wchar_t hwndStr[64] = {0}, kindStr[64] = {0}, bgStr[64] = {0};
        HWND hwnd;
        int kind = 10;
        COLORREF bg = COL_INK_850;
        if (popstring(hwndStr)) return;
        if (popstring(kindStr)) return;
        popstring(bgStr);
        hwnd = (HWND)(UINT_PTR)wcstoul(hwndStr, NULL, 10);
        if (lstrcmpiW(kindStr, L"radio") == 0) kind = 11;
        else kind = 10;
        bg = parse_hex_color(bgStr, COL_INK_850);
        skin_window(hwnd, kind, bg);
    }
}

void __declspec(dllexport) SkinProgress(HWND hwndParent, int string_size, LPTSTR variables, stack_t **stacktop, extra_parameters *extra, ...) {
    EXDLL_INIT();
    pin_self();
    {
        wchar_t hwndStr[64] = {0}, bgStr[64] = {0};
        HWND hwnd;
        COLORREF bg = COL_INK_950;
        if (popstring(hwndStr)) return;
        popstring(bgStr);
        hwnd = (HWND)(UINT_PTR)wcstoul(hwndStr, NULL, 10);
        bg = parse_hex_color(bgStr, COL_INK_950);
        skin_window(hwnd, 20, bg);
    }
}

static int window_dpi(HWND hwnd) {
    typedef UINT (WINAPI *PFN_GetDpiForWindow)(HWND);
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if (user32) {
        PFN_GetDpiForWindow fn = (PFN_GetDpiForWindow)(void*)GetProcAddress(user32, "GetDpiForWindow");
        if (fn) {
            UINT dpi = fn(hwnd);
            if (dpi >= 96) return (int)dpi;
        }
    }
    {
        HDC dc = GetDC(hwnd);
        int dpi = 96;
        if (dc) {
            dpi = GetDeviceCaps(dc, LOGPIXELSX);
            ReleaseDC(hwnd, dc);
        }
        return dpi < 96 ? 96 : dpi;
    }
}

#define LVM_SETBKCOLOR 0x1001
#define LVM_SETTEXTCOLOR 0x1024
#define LVM_SETTEXTBKCOLOR 0x1026
#define LVM_GETHEADER 0x101F

void __declspec(dllexport) SkinLog(HWND hwndParent, int string_size, LPTSTR variables, stack_t **stacktop, extra_parameters *extra, ...) {
    EXDLL_INIT();
    pin_self();
    {
        wchar_t hwndStr[64] = {0}, bgStr[64] = {0}, fgStr[64] = {0};
        HWND hwnd, header;
        COLORREF bg = RGB(5, 9, 16), fg = RGB(201, 215, 233);
        HFONT font;
        LOGFONTW lf;
        if (popstring(hwndStr)) return;
        if (popstring(bgStr)) return;
        popstring(fgStr);
        hwnd = (HWND)(UINT_PTR)wcstoul(hwndStr, NULL, 10);
        if (!IsWindow(hwnd)) return;
        bg = parse_hex_color(bgStr, bg);
        fg = parse_hex_color(fgStr, fg);
        SendMessageW(hwnd, LVM_SETBKCOLOR, 0, (LPARAM)bg);
        SendMessageW(hwnd, LVM_SETTEXTBKCOLOR, 0, (LPARAM)bg);
        SendMessageW(hwnd, LVM_SETTEXTCOLOR, 0, (LPARAM)fg);
        ZeroMemory(&lf, sizeof(lf));
        lf.lfHeight = -MulDiv(11, window_dpi(hwnd), 96);
        lf.lfWeight = FW_MEDIUM;
        lf.lfCharSet = DEFAULT_CHARSET;
        lstrcpynW(lf.lfFaceName, L"JetBrains Mono Medium", LF_FACESIZE);
        font = CreateFontIndirectW(&lf);
        if (font) {
            SendMessageW(hwnd, WM_SETFONT, (WPARAM)font, TRUE);
            header = (HWND)SendMessageW(hwnd, LVM_GETHEADER, 0, 0);
            if (header) SendMessageW(header, WM_SETFONT, (WPARAM)font, TRUE);
        }
        skin_window(hwnd, 60, bg);
    }
}

static void load_font_file(const wchar_t *dir, const wchar_t *name) {
    wchar_t path[1024];
    wsprintfW(path, L"%s\\%s", dir, name);
    AddFontResourceExW(path, FR_PRIVATE, 0);
}

void __declspec(dllexport) LoadFonts(HWND hwndParent, int string_size, LPTSTR variables, stack_t **stacktop, extra_parameters *extra, ...) {
    EXDLL_INIT();
    pin_self();
    {
        wchar_t dir[1024] = {0};
        if (popstring(dir)) return;
        load_font_file(dir, L"Cinzel-SemiBold.ttf");
        load_font_file(dir, L"Manrope-Regular.ttf");
        load_font_file(dir, L"Manrope-Medium.ttf");
        load_font_file(dir, L"Manrope-SemiBold.ttf");
        load_font_file(dir, L"Manrope-Bold.ttf");
        load_font_file(dir, L"JetBrainsMono-Regular.ttf");
        load_font_file(dir, L"JetBrainsMono-Medium.ttf");
    }
}

void __declspec(dllexport) DarkTitlebar(HWND hwndParent, int string_size, LPTSTR variables, stack_t **stacktop, extra_parameters *extra, ...) {
    EXDLL_INIT();
    pin_self();
    {
        wchar_t hwndStr[64] = {0};
        HWND hwnd;
        HMODULE dwm;
        typedef HRESULT (WINAPI *PFN_DwmSetWindowAttribute)(HWND, DWORD, LPCVOID, DWORD);
        PFN_DwmSetWindowAttribute fn;
        if (popstring(hwndStr)) return;
        hwnd = (HWND)(UINT_PTR)wcstoul(hwndStr, NULL, 10);
        if (!IsWindow(hwnd)) return;
        dwm = LoadLibraryW(L"dwmapi.dll");
        if (!dwm) return;
        fn = (PFN_DwmSetWindowAttribute)(void*)GetProcAddress(dwm, "DwmSetWindowAttribute");
        if (fn) {
            BOOL dark = TRUE;
            HRESULT hr;
            hr = fn(hwnd, 20, &dark, sizeof(dark));
            if (FAILED(hr)) fn(hwnd, 19, &dark, sizeof(dark));
            SetWindowPos(hwnd, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
            RedrawWindow(hwnd, NULL, NULL, RDW_FRAME | RDW_INVALIDATE | RDW_UPDATENOW);
        }
        FreeLibrary(dwm);
    }
}


