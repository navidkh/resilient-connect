# Provider selection and budget

> **Nothing has been purchased.** Every order below needs the administrator's explicit approval.
> Prices were checked on 2 December 2026 from provider pages and price trackers. 2026 brought large price changes (Hetzner and netcup both raised prices), so **confirm the final price at checkout**.

## Requirements

- 2 providers, each with its own company, network (ASN) and country, so that a block or outage at one provider does not affect the other.
- Ubuntu 24.04, KVM (needed for the AmneziaWG kernel module), a dedicated IPv4, at least 1 GB RAM.
- Unmetered or large traffic allowance. 15 users of mixed mobile traffic is roughly 0.5–1.5 TB per month in total.
- Monthly billing, or a short minimum term.
- Preferably **not** a host that is heavily associated with commercial VPNs. Censors block whole provider ranges that are known for VPN use, and Hetzner, DigitalOcean and Vultr are the most affected.

## Recommendation

| Role | Provider / plan | Spec | Traffic | Term | Price (as listed) | Est. for a Swedish private customer* |
|---|---|---|---|---|---|---|
| **S1** | **netcup VPS nano G11.5s**, Nuremberg (DE) | 2 vCore, 2 GB RAM, 60 GB SSD | included (fair use) | **6-month minimum** | €3.69/mo incl. 19% DE VAT | **≈ €3.88/mo** (≈ €23.3 committed for 6 months) |
| **S2** | **OVHcloud VPS-1**, Warsaw (PL) or Gravelines (FR) | 2 vCore, 4 GB RAM, 40 GB NVMe | unlimited, 500 Mbit/s | monthly, no setup fee | from $4.54/mo; EUR price must be checked in the configurator | **≈ €4.8/mo** |
| | | | | | **Total** | **≈ €8.7 / month** (budget €20) |

\* EU VAT for consumers follows the customer's country, so Swedish VAT of 25% applies. Net prices are converted at 25%. If you buy through a VAT-registered company, the net price applies.

Why this pair:

- The providers are independent: netcup GmbH (AS197540) and OVH SAS (AS16276), in Germany and Poland/France.
- Both are mainstream European hosts that sit in the same routes as everyday websites and CDNs.
- Both cost little, have generous traffic, use KVM, offer Ubuntu 24.04, and have good network quality to the Middle East via Frankfurt and Warsaw.
- The total leaves more than €10 per month of headroom. That headroom can pay for an emergency replacement server if one IP gets blocked.

### Alternatives (pre-checked)

| Provider | Plan | Price | Notes |
|---|---|---|---|
| **Leaseweb** | VPS 1, Amsterdam (NL) or Frankfurt (DE) | €4.99/mo for new contracts from 1 Aug 2026 (≈ €6.24 with 25% VAT if the listed price is ex-VAT; confirm at checkout) | 4 vCPU, 6 GB RAM, 100 GB NVMe, **30 TB** outgoing traffic, 10 Gbit/s, monthly billing. The strongest specs per euro, and a good **S2 in Amsterdam** (another country from netcup DE). Risk: Leaseweb ranges are widely used by commercial VPNs and hosting, so they are more likely to be blocked at ASN level. Field reports will show whether this happens. |
| IONOS | VPS Linux XS (DE/ES/UK) | €1–2.50/mo incl. VAT, **€10 setup**, cheapest with a 24-month term | 1 vCore/1 GB is enough for 15 users. Unlimited traffic at 1 Gbit/s. A good **third server or emergency replacement** at a separate ASN (AS8560). |
| OVHcloud | VPS-1 in a second region | ≈ €4.8/mo | Same provider, so it doesn't give provider independence. Use it only if netcup is unavailable. |
| Hetzner | CX23 | €5.49 net + IPv4 | **Not recommended.** The cost-optimised plans are often listed as unavailable after the 2026 price rises, and Hetzner ranges are heavily used (and blocked) for VPNs. |

### Things to verify at order time

1. The plan is KVM, Ubuntu 24.04 is offered (or a custom ISO), and a dedicated IPv4 is included.
2. Paste the admin SSH public key at creation if the provider allows it. Otherwise set a strong temporary root password; it is disabled during bootstrap.
3. The provider's AUP allows a private VPN for your own family. Mainstream EU providers do. BitTorrent and outbound SMTP are blocked server-side anyway.
4. Note the **actual monthly price incl. VAT** and record it with `vpnctl server add ... --cost <EUR>`. `vpnctl cost` then reports the real recurring total.

## Budget controls

- `vpnctl cost` prints the recurring total and exits non-zero above €20.
- The software has no paid dependencies. Alerts use Telegram, ntfy.sh or a webhook (all free). Backups are local files encrypted with `age`.
- The only recurring costs are the two VPS. Never enable provider extras such as paid backups, snapshots, extra IPs or monitoring without an explicit decision. They aren't needed, because backup and monitoring are built in.
