# CDN route (Cloudflare): keeps working if the server IP is blocked

Censors usually block VPN servers by **IP address**. With the CDN route, phones connect to
**Cloudflare**, which shares its IP addresses with millions of ordinary websites, and Cloudflare forwards
the traffic to your server. Blocking it would mean blocking a large part of the web.

```
phone ──TLS 443/2053──▶ Cloudflare edge (shared IPs) ──TLS 2053──▶ your server (origin)
```

- **Protocol:** VLESS over XHTTP (HTTP/2 requests) with TLS, using a separate inbound on port 2053.
- **Same credentials:** each user's UUID is reused, so revoking or rotating a user covers this route too.
- **Origin hidden:** the server firewall accepts port 2053 **only from Cloudflare's IP ranges**, which are fetched at deploy time with a built-in fallback list. Scanners can't find the origin on that port.
- **Diagnostics:** test-page reports show transport `cdn-xhttp`. The operator (ASN) can't be seen on this route, because the server only sees Cloudflare. Reports say so instead of showing Cloudflare as the operator.
- **Health checks:** `cdn_origin_selfprobe` (local, critical) and `cdn_edge_probe` (through Cloudflare, from Europe).

Cost: free (Cloudflare Free plan). You only need a domain.

## Choosing the domain

| Option | Cost | Privacy | Effort |
|---|---|---|---|
| **New, neutral domain** (recommended) | a few EUR per year, **needs approval** | Not linked to you | Register it and point its nameservers to Cloudflare |
| Subdomain of a domain you already own | free | **Linked to you and your website.** Moving the domain's DNS to Cloudflare also affects your website and email records. | Import the existing DNS records into Cloudflare carefully |

Use a boring hostname such as `static.<domain>` or `img.<domain>`.

## Setup (about 15 minutes)

1. Create a free account at cloudflare.com, then **Add a domain** and change the domain's nameservers at the registrar to the two that Cloudflare shows. Wait until Cloudflare says "Active".
2. **DNS → Add record:** type `A`, name `static`, IPv4 = the server IP, **Proxy status: Proxied (orange cloud)**.
3. **SSL/TLS → Overview:** set the mode to **Full**. Don't use "Flexible". "Full (strict)" doesn't work with the self-signed origin certificate.
4. **Network:** make sure **WebSockets** and **gRPC** are on. They are the defaults, and they help with HTTP/2 streams.
5. On the server:
   ```bash
   vpnctl server set-cdn s1 static.<domain>
   vpnctl push
   vpnctl status --refresh        # cdn_origin_selfprobe and cdn_edge_probe should be OK
   ```
6. Re-send **message 2** to every user, or use **Share** in the admin UI. Their Hiddify then has an extra `S1-CDN` config that it switches to automatically.

To switch the route off: `vpnctl server set-cdn s1 off && vpnctl push`.

## Notes

- Speeds through the CDN are usually somewhat lower than the direct route, and Hiddify prefers the faster direct configs while they work.
- Iran sometimes throttles parts of Cloudflare's address space. If the CDN route is slow from MCI, Hiddify's "clean IP" scanner can help, and we can add a fixed clean Cloudflare IP to the link later.
- The same hostname also serves the personal subscription links on port **2083** (another Cloudflare HTTPS port), using the same origin certificate. Nothing extra to set up in Cloudflare.
- Port 2053 is one of Cloudflare's supported HTTPS ports, so no Origin Rules (paid or otherwise) are needed.

## Real certificate for Hysteria2 (removes Hiddify's «ناامن» label)

By default `S1-H2` uses a self-signed certificate, so Hiddify marks it "insecure"; the traffic itself is still
encrypted and password-protected. With the domain on Cloudflare you can give it a free Let's Encrypt
certificate instead:

1. Cloudflare → My Profile → API Tokens → Create Token → template **Edit zone DNS** →
   Zone Resources: *Specific zone* = your domain → Create. Copy the token (free).
2. On the server, as root (the token is typed, never stored in git or in vpnctl state):
   ```
   install -d -m700 /etc/vpn-acme && read -rsp 'Token: ' T && printf '%s' "$T" > /etc/vpn-acme/cloudflare.token && chmod 600 /etc/vpn-acme/cloudflare.token && unset T && echo saved
   ```
3. `vpnctl server set-hy2-domain s1 h2.<your-domain>` then `vpnctl push`.

No DNS record is created for `h2.<your-domain>`: Let's Encrypt checks ownership with a temporary TXT
record, and phones still connect by IP. So the name is not publicly linked to the server's address (it does
appear in public certificate-transparency logs, but without the IP). A daily timer renews the certificate
30 days before expiry and restarts Xray only when it actually changed (at night, Iran time).
Undo: `vpnctl server set-hy2-domain s1 off`.
