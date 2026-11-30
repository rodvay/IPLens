<p align="center">
  <img src="assets/banner.png" alt="IPLens Banner" width="100%"/>
</p>

<p align="center">
  <strong>English</strong> | <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="https://rodvay.github.io/IPLens/"><img src="assets/badges/web-en.svg" alt="Online Web App"></a>
  <a href="https://github.com/rodvay/IPLens/releases/latest"><img src="assets/badges/release-en.svg" alt="Release"></a>
  <img src="assets/badges/size-en.svg" alt="Size">
  <img src="assets/badges/platform-en.svg" alt="Platform">
  <img src="assets/badges/deps-en.svg" alt="Zero API Keys">
  <a href="LICENSE"><img src="assets/badges/license-en.svg" alt="MIT License"></a>
  <a href="https://linux.do"><img src="assets/badges/linuxdo-en.svg" alt="LINUX DO Community"></a>
</p>

<p align="center">
  🌐 <strong>Try Online Instantly (Mac / Linux / Mobile / Browser):</strong> <a href="https://rodvay.github.io/IPLens/"><strong>https://rodvay.github.io/IPLens/</strong></a>
</p>

---

**IPLens** is an ultra-lightweight (**~177 KB**), zero-API-key, single-file native Windows 10/11 **Dual-Stack (IPv4 & IPv6) IP Forensic, IANA Genesis Pedigree, Purity, BGP/RPKI, RDAP/WHOIS, Live Banner, Shodan, DNSBL, Route & SOCKS5 Proxy Suite**.

Instead of opening 8 websites, fighting Cloudflare CAPTCHAs, or getting tricked by Clash TUN Fake-IP (`198.18.0.0/15`), drop `IPLens.exe` anywhere and trace any IPv4, IPv6, domain, or proxy node **all the way back to its original IANA `/8` · `/12` genesis block** in ~1–2 seconds — with **transparent zero-black-box risk scoring**, **native RFC 1928 SOCKS5 & HTTP proxy probing**, and **3 clean UI themes (`Native Fluent Dark`, `Clean Light`, `Midnight Slate`)**.

## Screenshots

<p align="center">
  <img src="assets/screenshot-overview-en.png" alt="IPLens Overview & Purity (Native Fluent Dark)" width="49%"/>
  <img src="assets/screenshot-light-tr.png" alt="IPLens Factory Genesis, BGP & RDAP (Clean Light)" width="49%"/>
</p>

## 5 Deep Forensic Layers (Zero API Keys Required)

1. **Overview, Purity & 8–9 Database GeoIP Cross-Check:**
   - Queries **`ipquery.io`**, **`ip-api.com`**, **`proxycheck.io`**, **`freeipapi.com`**, **`ipapi.is`**, **`my.ippure.com`**, **`ipwho.is`**, **`ipinfo.io`**, and **`api.ip.sb`** in parallel (routed automatically through your entered proxy with direct fallback).
   - Detects **Residential ISP vs Datacenter / Hosting**, **Anycast vs Unicast**, **VPN / Proxy / Tor / Mobile / Bogon**, **Clash Fake-IP (`198.18.0.0/15` → auto-resolved via DoH!)**, and **Native IP vs Broadcast IP** (official RIR registered country vs consensus GeoIP & IPPure).
   - Displays a **100% transparent Composite Risk Score (`0–100`, Grade `A+`–`F`)** listing every exact penalty & source — zero invented heuristics.
2. **IANA Factory Origin (Genesis), Historical Allocation Chain, BGP/RPKI & RDAP/WHOIS:**
   - **IANA Genesis Pedigree:** Original `/8` (IPv4) or `/12` (IPv6) block allocation date (e.g. `1992-12 LEGACY` vs `2010-01 APNIC`), chronological **`allocation-history` timeline**, bit-level **Integer / Hex / Binary**, **Reverse ARPA (`.in-addr.arpa` / `.ip6.arpa`)**, and exact **Subnet Netmask & Host Capacity**.
   - **RIPE Stat BGP & RPKI:** Live **BGP Prefix (CIDR)**, **BGP First-Seen & Last-Seen dates**, **Global RIS Peer Visibility (`%`)**, **RPKI ROA Validity (`VALID / INVALID / UNKNOWN`)**, **IRR Route Registries (`ARIN / RIPE / RADB`)**, and **Upstream / Downstream / Peer ASN topology**.
   - **Fused RDAP + Authoritative WHOIS:** `NetName`, `Handle`, `Allocation Status` (`ASSIGNED PORTABLE`, `DIRECT ALLOCATION`, `LEGACY`), `Maintainer (mnt-by)`, registration/update dates, and official **Abuse Contacts**.
3. **Security, Live TCP/SSH/HTTP Service Banners, Shodan InternetDB & 14 Live DNSBLs:**
   - **Real-Time Active Port & Banner Probe:** Inspects newly provisioned VPS nodes not yet crawled by Shodan — captures live **SSH OS/OpenSSH banners**, **HTTP/HTTPS `Server:` headers**, and open ports (`21, 22, 25, 53, 80, 443, 3389, 8080, 8443`) alongside **Shodan InternetDB** open ports, CPEs & **CVE vulnerabilities**.
   - **14 Live UDP DNSBL Blacklists (IPv4 + IPv6 Nibble):** Built-in **Spamhaus `127.255.255.252/254/255` Open-Resolver Guard** (zero false positives on public DNS!), plus **Reverse PTR** & **Forward-Confirmed rDNS (`FCrDNS`)**.
4. **Dual-Stack Native Win32 ICMPv4/v6 Ping, Parallel ASN Traceroute (`CN2 GIA / AS9929 / CMIN2`) & TLS :443:**
   - Direct `iphlpapi.dll` `IcmpSendEcho` & `Icmp6SendEcho2` (**Min / Avg / Max / Jitter / Packet Loss / TTL**).
   - **18-Hop Parallel IPv4 & IPv6 Traceroute** (~1–2s!) with parallel ASN & city enrichment and automatic backbone badges (**`CN2 GIA (AS4809)`**, **`CUII (AS9929)`**, **`CMIN2 (AS58807)`**, **`ChinaNet 163`**, **`China169 (4837)`**, **`CMI`**, **`NTT`**, **`Cloudflare`**, **`Cogent`**, **`Arelion/Telia`**, **`Lumen`**), plus live **Dual-Stack TCP :443 TLS 1.3/1.2 Certificate & Server Inspector**.
5. **Pure-C# Dual-Stack RFC 1928 SOCKS5 / HTTP Proxy Tester & 10 AI/Streaming Probes:**
   - Built-in **RFC 1928 SOCKS5** (`ATYP=0x01/0x03/0x04` + RFC 1929 auth) and **HTTP Proxy** client — test `socks5://127.0.0.1:7890` or `socks5://[::1]:7890` without touching Windows system proxy!
   - Probes **10 AI & Streaming platforms**: **OpenAI / ChatGPT**, **Anthropic Claude**, **Google Gemini**, **Netflix (Full Library vs Originals Only vs Blocked)**, **Disney+**, **YouTube**, **TikTok**, **GitHub**, **Reddit**, and **Cloudflare Edge Trace**, plus **IPv6 Split-Tunnel & Timezone Leak** checks and 1-click **Copy IP / Markdown / JSON** export.

## Download & Build from Source

1. Grab **`IPLens.exe`** (`~177 KB`) from [GitHub Releases](https://github.com/rodvay/IPLens/releases/latest) or install it with 1 click inside [**ZeroBox**](https://github.com/rodvay/ZeroBox).
2. Double-click to run — **no installer, no admin privileges, no API keys required**.

```bat
build.bat
```

## Türkçe Özet

**IPLens**, Windows 10/11 için yalnızca **~177 KB** boyutunda, sıfır API anahtarlı, tek dosya yerel **Çift Yığın (IPv4 & IPv6) IP Fabrika Çıkışı (IANA Genesis), Saflık, BGP/RPKI, RDAP/WHOIS, Canlı Servis Banner, Shodan, DNSBL, Rota ve SOCKS5 Proxy** analiz paketi:
- Herhangi bir IPv4, IPv6 veya domain girildiğinde **IANA ilk `/8` · `/12` fabrika tahsis tarihinden** (`1992 LEGACY` / `2010 APNIC` vb.) **kronolojik tahsis geçmişine**, **BGP ilk görülme tarihi ve küresel görünürlüğüne**, **8–9 GeoIP/risk kaynağına**, **canlı SSH/HTTP sunucu banner izlerine** ve **14 gerçek zamanlı kara listeye** kadar tüm şeceresini ~1–2 saniyede çıkarır; Clash Fake-IP (`198.18.0.0/15`) adreslerini otomatik DoH ile aşar.

## Community & Links

- Built for & shared with the **[LINUX DO](https://linux.do)** open-source community — Thank you for all the feedback (including the Native Fluent Dark & Clean Light themes)!

## License

[MIT License](LICENSE) © 2026 [rodvay](https://github.com/rodvay)
