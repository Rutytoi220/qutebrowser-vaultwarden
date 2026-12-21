"""Zero-click domain/host autofill & opt-in auto-save for qutebrowser.

Security design:
- Runs only when rbw is already unlocked (never pops up pinentry).
- Matches base domain (Bitwarden default) for public hostnames and exact
  (hostname, port) for IP addresses and localhost.
- Never stores credentials in sessionStorage, localStorage, or page-accessible JS.
- Runs detection/capture in QtWebEngine's isolated application JS world
  (usertypes.JsWorld.application) so page scripts cannot inspect or hijack it.
- Keeps any pending auto-save candidate strictly in Python memory keyed by tab id,
  and pops it immediately on the next navigation/load.
- Never overwrites non-empty fields and never auto-submits.
"""

from __future__ import annotations

import ipaddress
import json
import os
import subprocess
from urllib.parse import urlparse

from qutebrowser.qt.core import QTimer
from qutebrowser.utils import objreg, usertypes

_RBW = os.path.expanduser("~/.local/bin/rbw")
_HOOKED_TABS: set[int] = set()
_HOOKED_WINS: set[int] = set()
_PENDING_SAVES: dict[int, tuple[str, str, str]] = {}
_TAB_GEN: dict[int, int] = {}
_FILLED_URLS: dict[int, str] = {}
_PROMPTED_URLS: dict[int, str] = {}
_ACTIVE_PROMPT: set[int] = set()
_INSTALLED = False

_JS_WORLD = usertypes.JsWorld.application
_RETRY_DELAYS_MS = (250, 900, 2000, 4000)

_DOM_HELPERS_JS = """
const queryInputsDeep = (root = document) => {
    const out = [];
    const walk = (node) => {
        if (!node || !node.querySelectorAll) return;
        for (const el of node.querySelectorAll('input')) out.push(el);
        for (const el of node.querySelectorAll('*')) {
            if (el.shadowRoot) walk(el.shadowRoot);
        }
    };
    walk(root);
    return out;
};

const isVisible = (el) => {
    if (!el || el.disabled || el.readOnly) return false;
    const style = window.getComputedStyle(el);
    if (!style || style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) === 0) {
        return false;
    }
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
};

const isPasswordField = (el) => {
    const t = (el.getAttribute('type') || '').toLowerCase();
    return t === 'password';
};

const fieldMeta = (el) => (
    (el.type || '') + ' ' +
    (el.name || '') + ' ' +
    (el.id || '') + ' ' +
    (el.placeholder || '') + ' ' +
    (el.getAttribute('aria-label') || '') + ' ' +
    (el.getAttribute('autocomplete') || '')
).toLowerCase();

const findContainer = (pw) => (
    pw.closest('form') ||
    pw.closest('[role="dialog"], dialog, main, section, article') ||
    document
);

const scorePasswordField = (el) => {
    const container = findContainer(el);
    const ctx = (
        (container.textContent || '').slice(0, 600) + ' ' +
        (container.id || '') + ' ' +
        (container.className || '') + ' ' +
        (container.getAttribute ? (container.getAttribute('action') || '') : '')
    ).toLowerCase();
    const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
    const pwCount = queryInputsDeep(container).filter(isPasswordField).length;
    let s = 0;
    if (ac === 'current-password') s += 12;
    if (ac === 'new-password') s -= 12;
    if (pwCount === 1) s += 3;
    if (pwCount > 1) s -= 8;
    if (/sign[ -]?in|log[ -]?in|login|signin|connexion|se connecter/.test(ctx)) s += 5;
    if (/register|sign[ -]?up|signup|create account|inscription|s'inscrire/.test(ctx)) s -= 6;
    if (/forgot|reset password|change password/.test(ctx)) s -= 2;
    return s;
};

const isUserCandidate = (el, pw) => {
    if (el === pw || isPasswordField(el)) return false;
    const t = (el.getAttribute('type') || 'text').toLowerCase();
    if (!['text', 'email', 'tel', 'search', 'url'].includes(t)) return false;
    const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
    if (ac === 'username' || ac === 'email') return true;
    const meta = fieldMeta(el);
    if (t === 'email' || t === 'tel') return true;
    return /user|email|mail|phone|login|ident|account|pseudo|handle/.test(meta) || t === 'text';
};

const scoreUserField = (el) => {
    const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
    const meta = fieldMeta(el);
    let s = 0;
    if (ac === 'username' || ac === 'email') s += 12;
    if ((el.type || '').toLowerCase() === 'email') s += 7;
    if (/email|mail/.test(meta)) s += 5;
    if (/user|login|ident|account|pseudo/.test(meta)) s += 4;
    if (/phone|tel/.test(meta)) s += 2;
    if (/search|coupon|promo|captcha|otp|totp|2fa|code/.test(meta)) s -= 15;
    return s;
};
"""

_DETECT_JS = f"""
(() => {{
    {_DOM_HELPERS_JS}
    const inputs = queryInputsDeep(document);
    if (inputs.some(el => isPasswordField(el) && isVisible(el) && !el.value)) {{
        return 'pw';
    }}
    const urlStr = (location.pathname + ' ' + location.search).toLowerCase();
    const authUrl = /(^|[/_?&-])(login|log-in|signin|sign-in|auth|authorize|oauth|sso|identifier|account)([/_?&-]|$)/.test(urlStr);
    const hasExplicitUser = inputs.some(el => {{
        if (!isVisible(el) || el.value) return false;
        const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
        return ac === 'username' || ac === 'email';
    }});
    if (!authUrl && !hasExplicitUser) return '';
    const hasUser = inputs.some(el => isVisible(el) && !el.value && isUserCandidate(el, null) && scoreUserField(el) >= 4);
    return hasUser ? 'user' : '';
}})()
"""

_CAPTURE_FORM_JS = f"""
(() => {{
    {_DOM_HELPERS_JS}
    const pws = queryInputsDeep(document).filter(el => isPasswordField(el) && el.value);
    if (pws.length === 0) return '';
    pws.sort((a, b) => scorePasswordField(b) - scorePasswordField(a));
    const pw = pws[0];
    let uEl = null;
    for (const scope of [pw.closest('form'), pw.closest('[role="dialog"], dialog, main, section, article'), document]) {{
        if (!scope) continue;
        const cands = queryInputsDeep(scope).filter(el => el.value && isUserCandidate(el, pw));
        if (cands.length > 0) {{
            cands.sort((a, b) => scoreUserField(b) - scoreUserField(a));
            uEl = cands[0];
            break;
        }}
    }}
    return JSON.stringify({{
        url: location.href,
        user: uEl ? uEl.value : '',
        pw: pw.value,
    }});
}})()
"""


def _fill_js(username: str, password: str) -> str:
    u = json.dumps(username)
    p = json.dumps(password)
    return f"""
(() => {{
    {_DOM_HELPERS_JS}

    const setVal = (el, val) => {{
        try {{ el.focus(); }} catch (_e) {{}}
        const proto = Object.getPrototypeOf(el);
        const desc = Object.getOwnPropertyDescriptor(proto, 'value')
            || Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
        if (desc && desc.set) {{
            desc.set.call(el, val);
        }} else {{
            el.value = val;
        }}
        try {{
            el.dispatchEvent(new InputEvent('input', {{ bubbles: true, inputType: 'insertText', data: val }}));
        }} catch (_e) {{
            el.dispatchEvent(new Event('input', {{ bubbles: true }}));
        }}
        el.dispatchEvent(new Event('change', {{ bubbles: true }}));
        el.dispatchEvent(new Event('blur', {{ bubbles: true }}));
    }};

    const pws = queryInputsDeep(document).filter(el => isPasswordField(el) && isVisible(el) && !el.value);
    if (pws.length === 0) {{
        // Two-step login page (step 1: username/email/phone only, no password input yet)
        if (!{u}) return false;
        const cands = queryInputsDeep(document)
            .filter(el => isVisible(el) && !el.value && isUserCandidate(el, null));
        if (cands.length === 0) return false;
        cands.sort((a, b) => scoreUserField(b) - scoreUserField(a));
        if (scoreUserField(cands[0]) < 4) return false;
        setVal(cands[0], {u});
        return 'user';
    }}

    pws.sort((a, b) => scorePasswordField(b) - scorePasswordField(a));
    const pw = pws[0];

    let uEl = null;
    for (const scope of [pw.closest('form'), pw.closest('[role="dialog"], dialog, main, section, article'), document]) {{
        if (!scope) continue;
        const cands = queryInputsDeep(scope)
            .filter(el => isVisible(el) && !el.value && isUserCandidate(el, pw));
        if (cands.length > 0) {{
            cands.sort((a, b) => scoreUserField(b) - scoreUserField(a));
            if (scoreUserField(cands[0]) > -5) {{
                uEl = cands[0];
                break;
            }}
        }}
    }}

    if (uEl && {u}) {{
        setVal(uEl, {u});
    }}
    if ({p}) {{
        setVal(pw, {p});
    }}
    return 'pw';
}})()
"""


def _norm_host(url: str) -> tuple[str, int]:
    try:
        p = urlparse(url)
        host = (p.hostname or "").lower()
        if host.startswith("www."):
            host = host[4:]
        port = p.port or (443 if p.scheme == "https" else 80)
        # Keep exact IP+port for self-hosted services (e.g. 192.0.2.10:5000 vs :2283)
        try:
            ipaddress.ip_address(host)
            return host, port
        except ValueError:
            pass
        if host == "localhost":
            return host, port
        # Base domain matching (Bitwarden default): accounts.google.com == myaccount.google.com
        parts = host.split(".")
        if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "gov", "ac"):
            base = ".".join(parts[-3:])
        elif len(parts) >= 2:
            base = ".".join(parts[-2:])
        else:
            base = host
        return base, port
    except Exception:
        return "", 0


def _rbw_env() -> dict[str, str]:
    return dict(os.environ, PATH=f"{os.path.expanduser('~/.local/bin')}:/usr/local/bin:/usr/bin")


def _find_matching_entries(page_url: str) -> list[tuple[str, str, str]]:
    """Return list of (id, name, username) where rbw is unlocked and host+port matches."""
    host, port = _norm_host(page_url)
    if not host or not os.path.exists(_RBW):
        return []
    env = _rbw_env()
    try:
        chk = subprocess.run([_RBW, "unlocked"], env=env, capture_output=True, timeout=2)
        if chk.returncode != 0:
            return []
        res = subprocess.run([_RBW, "list", "--raw"], env=env, capture_output=True, text=True, timeout=5)
        if res.returncode != 0:
            return []
        entries = json.loads(res.stdout)
    except Exception:
        return []

    matches: list[tuple[str, str, str]] = []
    for entry in entries:
        if (entry.get("type") or "").lower() != "login":
            continue
        for u in entry.get("uris") or []:
            uri_str = u.get("uri") if isinstance(u, dict) else str(u)
            if _norm_host(uri_str) == (host, port):
                eid = str(entry.get("id") or "")
                if eid:
                    matches.append((eid, str(entry.get("name") or host), str(entry.get("user") or "")))
                break
    return matches


def _find_unique_entry(page_url: str) -> tuple[str, str] | None:
    """Return (id, username) for single match, or ask via rofi if multiple match."""
    matches = _find_matching_entries(page_url)
    if not matches:
        return None
    if len(matches) == 1:
        return matches[0][0], matches[0][2]
    host, _port = _norm_host(page_url)
    theme = os.path.expanduser("~/.config/rofi/menu.rasi")
    lines = "\n".join(f"{name} ({user})" if user else name for _eid, name, user in matches) + "\n"
    rofi_cmd = ["rofi", "-dmenu", "-format", "i", "-p", f"󰌾 {host}", "-theme-str", f"listview {{ lines: {min(6, len(matches))}; }}"]
    if os.path.exists(theme):
        rofi_cmd.extend(["-theme", theme])
    try:
        pick = subprocess.run(rofi_cmd, input=lines, text=True, capture_output=True, timeout=30)
        if pick.returncode == 0 and pick.stdout.strip().isdigit():
            idx = int(pick.stdout.strip())
            if 0 <= idx < len(matches):
                return matches[idx][0], matches[idx][2]
    except Exception:
        pass
    return None


def _get_password(entry_id: str) -> str:
    try:
        res = subprocess.run([_RBW, "get", entry_id], env=_rbw_env(), capture_output=True, text=True, timeout=5)
        if res.returncode == 0:
            return res.stdout.splitlines()[0] if res.stdout else ""
    except Exception:
        pass
    return ""


def _entry_exists(page_url: str, username: str) -> bool:
    """Return True if rbw already has a login for this host+port and username."""
    host, port = _norm_host(page_url)
    try:
        res = subprocess.run([_RBW, "list", "--raw"], env=_rbw_env(), capture_output=True, text=True, timeout=5)
        if res.returncode != 0:
            return True
        for entry in json.loads(res.stdout):
            if (entry.get("type") or "").lower() != "login":
                continue
            for u in entry.get("uris") or []:
                uri_str = u.get("uri") if isinstance(u, dict) else str(u)
                if _norm_host(uri_str) == (host, port):
                    existing_user = str(entry.get("user") or "").lower()
                    if not username or existing_user == username.lower():
                        return True
    except Exception:
        return True
    return False


def _save_to_rbw(page_url: str, username: str, password: str) -> None:
    """Ask via rofi, then save new login to Vaultwarden via rbw add."""
    host, _port = _norm_host(page_url)
    if not host or not password:
        return
    env = _rbw_env()
    try:
        chk = subprocess.run([_RBW, "unlocked"], env=env, capture_output=True, timeout=2)
        if chk.returncode != 0 or _entry_exists(page_url, username):
            return
    except Exception:
        return

    label = f"{host} ({username})" if username else host
    theme = os.path.expanduser("~/.config/rofi/menu.rasi")
    rofi_cmd = [
        "rofi", "-dmenu", "-format", "i",
        "-p", f"󰌾 Save {label}?",
        "-theme-str", "listview { lines: 2; }",
    ]
    if os.path.exists(theme):
        rofi_cmd.extend(["-theme", theme])
    try:
        pick = subprocess.run(
            rofi_cmd,
            input="Save to Vaultwarden\nSkip\n",
            text=True,
            capture_output=True,
            timeout=30,
        )
        if pick.returncode != 0 or pick.stdout.strip() != "0":
            return
    except Exception:
        return

    writer = os.path.expanduser("~/.local/bin/rbw-pw-editor")
    add_env = dict(env, EDITOR=writer, VISUAL=writer, _QB_PW=password)
    cmd = [_RBW, "add", "--uri", page_url, host]
    if username:
        cmd.append(username)
    try:
        r = subprocess.run(cmd, env=add_env, capture_output=True, text=True, timeout=10)
        if r.returncode != 0:
            err = (r.stderr or r.stdout or f"exit {r.returncode}").strip()
            print(f"[autofill] rbw add failed: {err}", flush=True)
            subprocess.run(["hyprctl", "notify", "3", "5000", "0xFFf38ba8", f"Vaultwarden save failed: {err}"], capture_output=True)
            return
        subprocess.run([_RBW, "sync"], env=env, capture_output=True, timeout=10)
        subprocess.run(["hyprctl", "notify", "0", "3500", "0xFFa6e3a1", f"Saved {label} to Vaultwarden"], capture_output=True)
    except Exception as exc:
        print(f"[autofill] rbw add error: {exc}", flush=True)


def _capture_pending(tab) -> None:
    """Capture any non-empty password form strictly into Python memory before unload."""
    try:
        url = tab.url().toString()
    except Exception:
        return
    if not url.startswith(("http://", "https://")):
        return

    tid = id(tab)

    def _on_captured(raw: str) -> None:
        if not raw:
            return
        try:
            data = json.loads(raw)
        except Exception:
            return
        pw = str(data.get("pw") or "")
        if pw:
            _PENDING_SAVES[tid] = (
                str(data.get("url") or url),
                str(data.get("user") or ""),
                pw,
            )

    try:
        tab.run_js_async(_CAPTURE_FORM_JS, callback=_on_captured, world=_JS_WORLD)
    except Exception as exc:
        print(f"[autofill] capture error: {exc}", flush=True)


def _try_autofill(tab, gen: int | None = None) -> None:
    tid = id(tab)
    if gen is not None and _TAB_GEN.get(tid) != gen:
        return

    # Always pop any pending save immediately from Python memory
    pending = _PENDING_SAVES.pop(tid, None)
    if pending is not None:
        p_url, p_user, p_pw = pending
        QTimer.singleShot(150, lambda: _save_to_rbw(p_url, p_user, p_pw))

    try:
        url = tab.url().toString()
    except Exception:
        return
    if not url.startswith(("http://", "https://")):
        return

    if tid in _ACTIVE_PROMPT:
        return
    if _FILLED_URLS.get(tid) == f"pw:{url}":
        return

    def _on_detect(mode: object) -> None:
        if gen is not None and _TAB_GEN.get(tid) != gen:
            return
        if not mode or tid in _ACTIVE_PROMPT:
            return
        mode_str = str(mode)
        # Allow upgrading from 'user' (step 1) -> 'pw' (step 2) on the exact same URL
        prev = _FILLED_URLS.get(tid)
        if prev == f"pw:{url}" or (mode_str == "user" and prev == f"user:{url}"):
            return
        # Never re-prompt via rofi on retry timers for the same URL + mode
        if _PROMPTED_URLS.get(tid) == f"{mode_str}:{url}":
            return
        _ACTIVE_PROMPT.add(tid)
        try:
            match = _find_unique_entry(url)
        finally:
            _ACTIVE_PROMPT.discard(tid)
        _PROMPTED_URLS[tid] = f"{mode_str}:{url}"
        if match is None:
            return
        entry_id, username = match
        password = _get_password(entry_id) if mode_str == "pw" else ""
        if mode_str == "pw" and not password:
            return
        if mode_str == "user" and not username:
            return

        def _on_filled(filled_mode: object) -> None:
            if filled_mode:
                _FILLED_URLS[tid] = f"{filled_mode}:{url}"

        try:
            tab.run_js_async(_fill_js(username, password), callback=_on_filled, world=_JS_WORLD)
        except Exception as exc:
            print(f"[autofill] fill error: {exc}", flush=True)

    try:
        tab.run_js_async(_DETECT_JS, callback=_on_detect, world=_JS_WORLD)
    except Exception as exc:
        print(f"[autofill] detect error: {exc}", flush=True)


def _schedule_autofill(tab) -> None:
    tid = id(tab)
    gen = _TAB_GEN.get(tid, 0) + 1
    _TAB_GEN[tid] = gen
    for delay in _RETRY_DELAYS_MS:
        QTimer.singleShot(delay, lambda g=gen: _try_autofill(tab, g))


def _hook_tab(tab) -> None:
    tid = id(tab)
    if tid in _HOOKED_TABS:
        return
    _HOOKED_TABS.add(tid)

    def _on_load_started() -> None:
        _FILLED_URLS.pop(tid, None)
        _PROMPTED_URLS.pop(tid, None)
        _capture_pending(tab)

    def _on_load_finished(ok: bool) -> None:
        if ok:
            _schedule_autofill(tab)

    def _on_url_changed(_url) -> None:
        _FILLED_URLS.pop(tid, None)
        _PROMPTED_URLS.pop(tid, None)
        _schedule_autofill(tab)

    try:
        tab.load_started.connect(_on_load_started)
        tab.load_finished.connect(_on_load_finished)
        tab.url_changed.connect(_on_url_changed)
    except Exception:
        pass


def _scan_windows() -> None:
    try:
        win_ids = list(objreg.window_registry)
    except Exception:
        return
    for wid in win_ids:
        if wid in _HOOKED_WINS:
            continue
        try:
            tb = objreg.get("tabbed-browser", scope="window", window=wid)
            _HOOKED_WINS.add(wid)
            tb.new_tab.connect(lambda tab, _idx: _hook_tab(tab))
            for tab in tb.widgets():
                _hook_tab(tab)
        except Exception:
            pass


def install() -> None:
    """Hook TabbedBrowser.tabopen (safe before QApplication exists, idempotent)."""
    global _INSTALLED
    if _INSTALLED:
        return
    _INSTALLED = True

    from qutebrowser.mainwindow import tabbedbrowser

    orig_tabopen = tabbedbrowser.TabbedBrowser.tabopen

    def _wrapped_tabopen(self, *args, **kwargs):
        tab = orig_tabopen(self, *args, **kwargs)
        _hook_tab(tab)
        return tab

    tabbedbrowser.TabbedBrowser.tabopen = _wrapped_tabopen  # type: ignore[method-assign]

    try:
        _scan_windows()
    except Exception:
        pass
