# Android onboarding (admin notes + English user steps)

## Admin preparation

1. Run `vpnctl user add <label>`. The package is in `~/.vpnctl/out/users/<label>/`.
2. Send these, in order, over a private chat:
   - `1-instructions-android-fa.txt` (Persian instructions; the English equivalent is below)
   - `2-config-import.txt` (the 4 `vless://` lines, sent as **one** message, unedited)
   - `3-test-link-fa.txt` (the personal test link)
3. If Google Play isn't available to the user, send the signed APK from the official Hiddify GitHub releases page (`hiddify/hiddify-app`, file `Hiddify-Android-universal.apk`). Download it yourself and check the release page before forwarding it. Never forward APKs from third-party sites.

## User steps (English)

1. Install **Hiddify** from Google Play, or tap the APK you received → Install → allow installing from this source if asked.
2. Long-press message 2 (it starts with `vless://`) → Copy.
3. Open Hiddify. If a welcome screen appears, choose region **Iran** and continue. Tap **+** → **Add from clipboard**.
4. Tap the big button in the middle → accept the Android VPN prompt (**OK**). It turns green / "Connected".
5. While connected, tap the test link (message 3), choose **mobile data** or **Wi-Fi**, and wait about 1 minute for the green tick.
6. If it doesn't work: toggle off and on once. If it still fails, send a screenshot of Hiddify.

## Android-specific notes

- **Battery optimisation:** some brands (Xiaomi, Huawei, Samsung) kill background VPNs. If the connection drops when the screen is off: Settings → Apps → Hiddify → Battery → Unrestricted.
- **Always-on VPN (optional):** Settings → Network → VPN → Hiddify → Always-on. This reconnects after reboots.
- **AmneziaWG fallback:** send `awg-S1.conf`. The user opens it from the chat → Share/Open with → Hiddify (≥ 5.5.5), or imports it into the **AmneziaWG** app from Google Play.
