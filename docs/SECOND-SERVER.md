# Adding the second server (real failover)

With one server, a blocked IP or a provider outage takes everyone offline until you replace it. With
two servers at different providers, Hiddify switches automatically and users notice nothing.

## 1. Order (needs approval)

| Choice | Why |
|---|---|
| **netcup VPS nano G11.5s** (Nuremberg, DE), about €3.88 per month with a **6-month minimum** | Different company, network (AS197540) and country from Leaseweb Amsterdam |
| or **IONOS VPS Linux XS** (DE/ES), €1–2.50 per month plus a €10 setup fee | Cheapest, also a separate network (AS8560) |

When ordering:
- [ ] Choose **Ubuntu 24.04**.
- [ ] Add your laptop and phone **SSH public keys**. If the form doesn't offer that, set a temporary root password and add the keys before deploying.
- [ ] Note the IPv4 address and the **monthly price incl. VAT**.

## 2. Deploy (about 10 min, from the admin server as root)

```bash
cd ~/resilient-connect && . .venv/bin/activate && git pull
# the new server must trust the vpnctl deploy key: on the NEW server, append ~/.ssh/admin_keys.pub
# from the admin server to /root/.ssh/authorized_keys (paste it in via Termius)
cat ~/.ssh/admin_keys.pub          # copy this
vpnctl server add s2 --host <IP> --provider netcup --location Nuremberg --cost 3.88
vpnctl deploy s2
vpnctl server set-sni s2 www.samsung.com   # or run: vpnctl reality-scan s2
vpnctl push
vpnctl status --refresh            # s1 and s2 OK, peer probes s1<->s2 OK
```

## 3. Users

Re-send **message 2** to everyone (admin UI → person → Share). Hiddify then has
`S1-Main, S2-Main, (S1-CDN), S1-Backup, S2-Backup`, and AmneziaWG files exist for both servers.

## 4. Cost check

`vpnctl cost` should show about €10 per month in total, well under the €20 budget.
