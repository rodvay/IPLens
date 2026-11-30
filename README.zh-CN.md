<p align="center">
  <img src="assets/banner-zh.png" alt="IPLens 横幅" width="100%"/>
</p>

<p align="center">
  <a href="README.md">English</a> | <strong>简体中文</strong>
</p>

<p align="center">
  <a href="https://rodvay.github.io/IPLens/"><img src="assets/badges/web-zh.svg" alt="在线即用版"></a>
  <a href="https://github.com/rodvay/IPLens/releases/latest"><img src="assets/badges/release-zh.svg" alt="最新版本"></a>
  <img src="assets/badges/size-zh.svg" alt="体积">
  <img src="assets/badges/platform-zh.svg" alt="平台">
  <img src="assets/badges/deps-zh.svg" alt="零 API Key">
  <a href="LICENSE"><img src="assets/badges/license-zh.svg" alt="MIT 协议"></a>
  <a href="https://linux.do"><img src="assets/badges/linuxdo-zh.svg" alt="LINUX DO 社区"></a>
</p>

<p align="center">
  🌐 <strong>免下载在线即用版（支持 Windows / Mac / Linux / 手机浏览器）：</strong> <a href="https://rodvay.github.io/IPLens/"><strong>https://rodvay.github.io/IPLens/</strong></a>
</p>

---

**IPLens** 是一款仅 **~177 KB**、免任何 API Key 的原生单文件 Windows 10/11 **IPv4/IPv6 双栈 IP 出厂溯源与全链路深度体检工具**：输入任意 IP、IPv6 或域名，一屏看透 **IANA 原始根块出厂分配、历史流转时间线、8–9 库纯净度、BGP 首次广播与全球可见度、RDAP/WHOIS 维护者档案、实时 TCP/SSH/HTTP 服务指纹、Shodan 漏洞、14 个实时黑名单、双栈 CN2/9929/CMIN2 路由追踪**，内置 **Clash Fake-IP 自动 DoH 穿透** 与 **纯 C# SOCKS5/HTTP 代理直测**！

## 界面预览

<p align="center">
  <img src="assets/screenshot-overview-zh.png" alt="IPLens 总览与纯净度" width="49%"/>
  <img src="assets/screenshot-genesis-zh.png" alt="IPLens IANA 出厂溯源与 BGP 历史" width="49%"/>
</p>
<p align="center">
  <img src="assets/screenshot-security-zh.png" alt="IPLens 实时服务指纹与黑名单" width="49%"/>
  <img src="assets/screenshot-proxy-zh.png" alt="IPLens 代理直测与 10 大 AI/流媒体探测" width="49%"/>
</p>

## 五大深度检测模块（零 API Key · 零黑箱）

1. **总览、纯净度与 8–9 库 GeoIP 交叉定位 + Fake-IP 自动穿透：**
   - 并发聚合 **`ipquery.io`**、**`ip-api.com`**、**`proxycheck.io`**、**`freeipapi.com`**、**`ipapi.is`**、**`my.ippure.com`**、**`ipwho.is`**、**`ipinfo.io`** 与 **`api.ip.sb`**（测代理时情报 API 自动优先走代理通道防阻断）。
   - 输入域名遇到 Clash / Mihomo / Sing-box TUN 模式的 `198.18.0.0/15` Fake-IP 时，**自动通过 DoH (`AliDNS / Cloudflare`) 穿透还原真实公网 IP**！
   - 对比官方 **RIR 注册国** 与共识 GeoIP / IPPure，精准区分 **原生 IP / 广播 IP**、**Anycast / 单播**、**住宅家宽 / 机房托管**、**VPN / Proxy / Tor**，逐条透明展示 `0–100` 风险扣分来源。
2. **IANA 出厂源头溯源 (Genesis) + 历史流转链 + RIPE BGP/RPKI + RDAP/WHOIS：**
   - **查到“出厂源头”：** 直查 **IANA `/8` (IPv4) / `/12` (IPv6) 原始根块分配年月**（如 `1992-12 LEGACY` 古老地址块或 `2010-01 APNIC`）、**`allocation-history` 历史流转时间线**，以及底层 **十进制 / 十六进制 / 二进制位图 / 反向 ARPA / 子网掩码与可用 IP 容量**。
   - **RIPE Stat 路由血统：** 实时查询 **BGP 广播前缀**、**BGP 首次现网广播日期 (`First Seen`)**、**全球 324+ RIS 节点路由可见度 (`%`)**、**RPKI ROA 签名**、**IRR 路由注册库 (`ARIN / RIPE / RADB`)** 与 **上下游/对等邻居 ASN**。
   - **RDAP + 权威 WHOIS 深度融合：** 完整呈现 `NetName`、`Handle`、**分配状态 (`ASSIGNED PORTABLE / DIRECT ALLOCATION / LEGACY`)**、**维护者句柄 (`mnt-by`)**、注册/更新日期与 Abuse 投诉邮箱。
3. **安全画像：实时 TCP/SSH/HTTP 服务指纹 + Shodan + 14 权威黑名单：**
   - **毫秒级实时服务指纹探测：** 刚买的新 VPS 即使 Shodan 还没收录，也能秒级探测常规端口并抓取 **SSH OpenSSH/系统发行版 Banner** 与 **HTTP/HTTPS `Server:` 头**；同时展示 **Shodan InternetDB** 暴露端口、CPE 与 **已知 CVE 漏洞**。
   - **14 个实时 DNSBL 黑名单（支持 IPv4 与 IPv6 Nibble）：** 内置 **Spamhaus `127.255.255.252/254/255` 公共 DNS 拒查防误报机制**，并验证 **反向 PTR 与 FCrDNS**。
4. **原生 Win32 双栈并发路由追踪（自动识别 CN2 / 9929 / CMIN2）与 TLS :443：**
   - 基于 `iphlpapi.dll` `IcmpSendEcho` 与 `Icmp6SendEcho2` 原生支持 **IPv4 与 IPv6 双栈 Ping 及 18 跳全并发路由追踪（1–2 秒完成）**，自动标注 **`CN2 GIA (AS4809)` / `CUII (AS9929)` / `CMIN2 (AS58807)` / `163` / `4837` / `CMI` / `NTT` / `Cloudflare`** 等骨干网徽章，并实测双栈 443 端口 **TLS 1.3/1.2 证书链**。
5. **纯 C# 双栈 RFC 1928 SOCKS5 / HTTP 代理直测 + 10 大 AI/流媒体探测：**
   - 无需修改系统代理，直接填入 `socks5://127.0.0.1:7890` 或 `socks5://[::1]:7890` 即可连续一键重测 **OpenAI / ChatGPT**、**Claude**、**Gemini**、**Netflix（全解锁 / 仅自制剧）**、**Disney+**、**YouTube**、**TikTok**、**GitHub**、**Reddit**、**Cloudflare Edge** 及 **IPv6/时区泄漏**；内置 **原生暗色 / 清爽浅色 / 深蓝** 三套主题，支持一键复制 IP 与导出完整 Markdown / JSON。

## 下载与自编译

1. 前往 [GitHub Releases](https://github.com/rodvay/IPLens/releases/latest) 下载 **`IPLens.exe`**（`~177 KB`），或通过 [**ZeroBox 工具箱**](https://github.com/rodvay/ZeroBox) 一键安装。
2. 绿色免安装、无需管理员权限、无需配置任何 API Key，双击即用。

```bat
build.bat
```

## 社区与友情链接

- 感谢 **[LINUX DO](https://linux.do)** 社区的开源分享精神与各位佬友对配色和功能的真诚建议！

## 开源协议

[MIT License](LICENSE) © 2026 [rodvay](https://github.com/rodvay)
