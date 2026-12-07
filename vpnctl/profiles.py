"""Per-user onboarding package: import text, AmneziaWG files, QR codes, Persian messages.

Output goes to <state>/out/users/<name>/ (never into the git repo). These files contain
credentials: send them only to the person they belong to, through a private channel.
"""
from __future__ import annotations

import html
import shutil
import subprocess
from pathlib import Path

from . import render
from .state import State, StateError


def qr_svg(data: str) -> str | None:
    try:
        import segno  # optional dependency
        return segno.make(data, error="m").svg_inline(scale=4, dark="#000", light="#fff")
    except ImportError:
        pass
    if shutil.which("qrencode"):
        r = subprocess.run(["qrencode", "-t", "SVG", "-l", "M", "-o", "-", data], capture_output=True, text=True)
        if r.returncode == 0:
            return r.stdout[r.stdout.find("<svg"):]
    return None


def message_ios_fa() -> str:
    return """سلام 🌷
این راهنمای وصل شدن است. فقط ۴ قدم دارد:

۱) برنامه «Hiddify» را از App Store نصب کنید.
(اسم کامل: Hiddify Proxy & VPN)

۲) پیام بعدی من را (که با vless شروع می‌شود) کپی کنید:
انگشتتان را روی آن پیام نگه دارید و «Copy» (کپی) را بزنید.

۳) برنامه Hiddify را باز کنید.
اگر چیزی پرسید: کشور «Iran» را انتخاب کنید و دکمه پایین را بزنید.
بعد دکمه «+» را بزنید و «Add from clipboard» (افزودن از کلیپ‌بورد) را انتخاب کنید.

۴) دکمه بزرگ وسط صفحه را بزنید.
آیفون می‌پرسد: «Allow» را بزنید و رمز گوشی (یا Face ID) را بزنید.
وقتی سبز شد یا نوشت Connected، وصل هستید ✅

بعد از وصل شدن: روی لینک تست (پیام سوم من) بزنید و ۱ دقیقه صبر کنید. نتیجه خودکار برای من می‌آید.

اگر کار نکرد: فقط از صفحه Hiddify عکس (اسکرین‌شات) بگیرید و برای من بفرستید. لازم نیست کار دیگری بکنید.
"""


def message_android_fa() -> str:
    return """سلام 🌷
این راهنمای وصل شدن است. فقط ۴ قدم دارد:

۱) برنامه «Hiddify» را از Google Play نصب کنید.
(اگر Google Play ندارید، فایل نصب را از من بگیرید.)

۲) پیام بعدی من را (که با vless شروع می‌شود) کپی کنید:
انگشتتان را روی پیام نگه دارید و «کپی» را بزنید.

۳) برنامه Hiddify را باز کنید.
اگر چیزی پرسید: کشور «Iran» را انتخاب کنید و دکمه پایین را بزنید.
بعد دکمه «+» را بزنید و «Add from clipboard» (افزودن از کلیپ‌بورد) را انتخاب کنید.

۴) دکمه بزرگ وسط صفحه را بزنید.
گوشی می‌پرسد اجازه VPN بدهید: «OK» یا «تأیید» را بزنید.
وقتی سبز شد یا نوشت Connected، وصل هستید ✅

بعد از وصل شدن: روی لینک تست (پیام سوم من) بزنید و ۱ دقیقه صبر کنید.

اگر کار نکرد: فقط از صفحه Hiddify عکس (اسکرین‌شات) بگیرید و برای من بفرستید.
"""


def message_sub_fa(url: str | None = None) -> str:
    """The one message to send. The link page has App Store / Google Play buttons, Add, and Test."""
    return ("""سلام 🌷
این لینک را باز کنید و دکمه‌ها را به ترتیب بزنید:
۱) نصب Hiddify (اگر ندارید)
۲) «افزودن به Hiddify»، بعد دکمه بزرگ وسط و «Allow»
۳) «تست اتصال»

این پیام را نگه دارید؛ هر وقت خواستید تست کنید، دوباره لینک را باز کنید.
""" + (f"\n{url}\n" if url else ""))


def message_test_fa(url: str) -> str:
    return f"""لینک تست (فقط وقتی Hiddify وصل است بزنید):
{url}

صفحه باز می‌شود و یک سؤال می‌پرسد (اینترنت سیم‌کارت یا وای‌فای). جواب بدهید و ۱ دقیقه صبر کنید تا تیک سبز ✅ بیاید.
اگر صفحه نوشت «Not Secure» یا «ناامن»، اشکالی ندارد؛ «ادامه» را بزنید.
"""


def build(st: State, user_name: str) -> Path:
    u = st.user(user_name)
    if u["status"] != "active":
        raise StateError(f"User '{user_name}' is {u['status']}")
    if not st.servers:
        raise StateError("Add servers first")
    d = st.out_dir("users", user_name)
    links = render.vless_links(st, user_name)
    import_text = "\n".join(link for _, link in links) + "\n"
    (d / "1-instructions-ios-fa.txt").write_text(message_ios_fa(), encoding="utf-8")
    (d / "1-instructions-android-fa.txt").write_text(message_android_fa(), encoding="utf-8")
    (d / "2-config-import.txt").write_text(import_text)
    (d / "3-test-link-fa.txt").write_text(message_test_fa(render.diag_url(u)), encoding="utf-8")
    sub = render.subscription_url(st, user_name)
    if sub:
        (d / "0-one-link-fa.txt").write_text(message_sub_fa(sub), encoding="utf-8")
    awg_files = []
    for srv in sorted(st.servers.values(), key=lambda s: s["index"]):
        conf = render.awg_client_conf(st, user_name, srv["name"])
        f = d / f"awg-S{srv['index']}.conf"
        f.write_text(conf)
        awg_files.append((f"S{srv['index']}-AWG", f.name, conf))
    for p in d.iterdir():
        p.chmod(0o600)

    # admin onboarding sheet (local only; contains credentials)
    parts = [f"<h1>Onboarding: {html.escape(user_name)}</h1>",
             "<p class=warn>Contains private credentials. Do not upload, publish or commit this file. "
             "Send each part only to this user via a private chat.</p>",
             "<h2>Step A - send message 1 (instructions)</h2><pre dir=rtl>" + html.escape(message_ios_fa()) + "</pre>",
             "<h2>Step B - send message 2 (configuration, copy as-is)</h2><pre class=cfg>" + html.escape(import_text) + "</pre>"]
    svg = qr_svg(import_text)
    if svg:
        parts.append("<p>Same configuration as QR (Hiddify: + &rarr; Scan QR code), for in-person setup:</p>" + svg)
    parts.append("<h2>Step C - send message 3 (test link)</h2><pre dir=rtl>"
                 + html.escape(message_test_fa(render.diag_url(u))) + "</pre>")
    parts.append("<h2>Secondary method: AmneziaWG (only if both REALITY servers fail)</h2>"
                 "<p>Send the .conf file; the user taps it and chooses <b>Hiddify</b> (or the AmneziaWG app). "
                 "Import requires Hiddify 5.5.5 or newer.</p>")
    for label, fname, conf in awg_files:
        parts.append(f"<h3>{label} ({fname})</h3>")
        s = qr_svg(conf)
        if s:
            parts.append(s)
    parts.append("<h2>Configs included</h2><ul>" + "".join(f"<li>{html.escape(r)}</li>" for r, _ in links) + "</ul>")
    page = ("<!doctype html><meta charset=utf-8><title>onboarding " + html.escape(user_name) + "</title>"
            "<style>body{font-family:system-ui;max-width:860px;margin:2em auto;padding:0 1em}"
            "pre{white-space:pre-wrap;background:#f4f4f4;padding:1em;border-radius:8px}"
            ".cfg{word-break:break-all;font-size:12px}.warn{background:#fde7e9;padding:.8em;border-radius:8px}"
            "svg{max-width:320px;height:auto}</style>" + "".join(parts))
    (d / "onboarding.html").write_text(page, encoding="utf-8")
    (d / "onboarding.html").chmod(0o600)
    return d
