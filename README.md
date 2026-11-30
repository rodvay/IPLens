<p align="center">
  <img src="assets/banner.png" alt="IPLens Banner" width="100%"/>
</p>

<p align="center">
  <strong>English</strong> | <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="https://github.com/rodvay/IPLens/releases/latest"><img src="assets/badges/release-en.svg" alt="Release"></a>
  <img src="assets/badges/size-en.svg" alt="Size">
  <img src="assets/badges/platform-en.svg" alt="Platform">
  <img src="assets/badges/deps-en.svg" alt="Zero API Keys">
  <a href="LICENSE"><img src="assets/badges/license-en.svg" alt="MIT License"></a>
  <a href="https://linux.do"><img src="assets/badges/linuxdo-en.svg" alt="LINUX DO Community"></a>
</p>

---

**IPLens** is an ultra-lightweight (**~138 KB**), zero-API-key, single-file native Windows 10/11 **IP Forensic, Purity, BGP/RPKI, Shodan, DNSBL, Route & SOCKS5 Proxy Checkup Suite**.

Instead of opening 6 websites, fighting Cloudflare CAPTCHAs, or switching your system proxy just to inspect a VPS or proxy node, drop `IPLens.exe` anywhere and get a complete multi-source forensic breakdown in ~1–2 seconds — with **transparent zero-black-box risk scoring**, **native RFC 1928 SOCKS5 & HTTP proxy probing**, and **3 clean UI themes (`Native Fluent Dark`, `Clean Light`, `Midnight Slate`)**.

## Screenshots

<p align="center">
  <img src="assets/screenshot-overview-en.png" alt="IPLens Overview & Purity (Native Fluent Dark)" width="49%"/>
  <img src="assets/screenshot-light-tr.png" alt="IPLens Clean Light Theme (Turkish)" width="49%"/>
</p>

## 5 Deep Forensic Layers (Zero API Keys Required)

1. **Overview, Purity & 6-Database GeoIP Cross-Check:**
   - Queries **`ipquery.io`**, **`ip-api.com`**, **`proxycheck.io`**, **`my.ippure.com`**, **`ipwho.is`**, **`ipinfo.io`**, and **`api.ip.sb`** in parallel.
   - Detects **Residential ISP vs Datacenter / Hosting**, **VPN / Proxy / Tor / Mobile / Bogon**, and **Native IP vs Broadcast IP** (comparing official RDAP RIR registered country against consensus GeoIP & IPPure).
   - Displays a **100% transparent Composite Risk Score (`0–100`, Grade `A+`–`F`)** listing every exact penalty & source — zero invented heuristics.
2. **Official RIPE Stat BGP, RPKI ROA & IANA/RIR RDAP Registry:**
   - Live **BGP Announced Prefix (CIDR)**, **RPKI ROA Validity (`VALID / INVALID / UNKNOWN`)**, **Upstream / Downstream / Peer ASN counts & top neighbor ASNs**, **Authoritative RIR**, **IP Allocation Range**, registration dates, and official **Abuse Contacts**.
3. **Security, Shodan InternetDB, PTR/FCrDNS & 14 Live DNSBL Blacklists:**
   - Fetches **Shodan InternetDB** indexed **Open Ports**, **Passive Hostnames**, **Threat/Service Tags**, **CPEs**, and **Known CVE Vulnerabilities**.
   - Runs **14 live UDP DNSBL blacklists** in parallel with an explicit **Spamhaus `127.255.255.252/254/255` Open-Resolver Guard** (zero false positives on public DNS!), plus **Reverse PTR** & **Forward-Confirmed rDNS (`FCrDNS`)**.
4. **Native Win32 ICMP Ping, Parallel ASN Traceroute (`CN2 GIA / AS9929 / CMIN2`) & Live TLS :443:**
   - Direct `iphlpapi.dll` ICMP Ping (**Min / Avg / Max / Jitter / Packet Loss / TTL + OS Hint**).
   - **18-Hop Parallel ICMP Traceroute** (~1–2s!) with parallel ASN & city enrichment and automatic backbone badges (**`CN2 GIA (AS4809)`**, **`CUII (AS9929)`**, **`CMIN2 (AS58807)`**, **`ChinaNet 163`**, **`China169 (4837)`**, **`CMI`**, **`NTT`**, **`Cloudflare`**, **`Cogent`**, **`Arelion/Telia`**, **`Lumen`**).
   - Live **TCP :443 TLS/SSL Certificate Inspector** (TLS 1.2/1.3, Trust Chain, Subject, Issuer, Days Remaining, SANs).
5. **Pure-C# RFC 1928 SOCKS5 / HTTP Proxy Tester, AI & Streaming Probes & Privacy Leak Audit:**
   - Built-in **RFC 1928 SOCKS5** (with RFC 1929 user/pass auth & remote DNS resolution `ATYP=0x03`) and **HTTP Proxy** client — test `socks5://127.0.0.1:7890` or `http://host:port` directly without touching Windows system proxy!
   - Probes **OpenAI / ChatGPT**, **Anthropic Claude**, **Google Gemini**, **GitHub**, **YouTube**, **Netflix (Full Library vs Originals Only vs Blocked)**, **Reddit**, and **Cloudflare Edge Trace (`Colo / WARP / TLS / HTTP`)**.
   - Checks **IPv6 Split-Tunnel Country Leak**, **Windows Timezone vs Exit IP Timezone Mismatch**, and **Local Windows DNS Servers**, with 1-click **Copy Markdown Report** & **Export JSON**.

## Download & Build from Source

1. Grab **`IPLens.exe`** (`~138 KB`) from [GitHub Releases](https://github.com/rodvay/IPLens/releases/latest) or install it with 1 click inside [**ZeroBox**](https://github.com/rodvay/ZeroBox).
2. Double-click to run — **no installer, no admin privileges, no API keys required**.

```bat
build.bat
```

## Türkçe Özet

**IPLens**, Windows 10/11 için yalnızca **~138 KB** boyutunda, sıfır API anahtarlı, tek dosya yerel **IP Adli Analiz, Saflık, BGP/RPKI, Shodan, DNSBL, Rota ve SOCKS5 Proxy Test** aracıdır:
- 6 farklı GeoIP/risk veritabanını paralel sorgulayarak **Native / Broadcast IP**, **Datacenter / VPN / Proxy / Tor** ve şeffaf **0–100 Risk Puanı** çıkarır.
- **RIPE Stat BGP/RPKI**, **RDAP**, **Shodan InternetDB (açık portlar & CVE)**, **14 canlı DNSBL**, **18-hop paralel ASN Traceroute**, **TLS :443 sertifika denetimi** ve yerleşik saf C# **SOCKS5 / HTTP Proxy** üzerinden **ChatGPT / Claude / Gemini / Netflix / IPv6 / Saat Dilimi Sızıntı** testlerini tek pencerede sunar; **Fluent Koyu / Açık / Slate** 3 tema ve tek tık **Markdown/JSON** rapor aktarımı içerir.

## Community & Links

- Built for & shared with the **[LINUX DO](https://linux.do)** open-source community — Thank you for all the feedback (including the Native Fluent Dark & Clean Light themes)!

## License

[MIT License](LICENSE) © 2026 [rodvay](https://github.com/rodvay)
