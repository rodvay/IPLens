<p align="center">
  <img src="assets/banner-zh.png" alt="IPLens 横幅" width="100%"/>
</p>

<p align="center">
  <a href="README.md">English</a> | <strong>简体中文</strong>
</p>

<p align="center">
  <a href="https://github.com/rodvay/IPLens/releases/latest"><img src="assets/badges/release-zh.svg" alt="最新版本"></a>
  <img src="assets/badges/size-zh.svg" alt="体积">
  <img src="assets/badges/platform-zh.svg" alt="平台">
  <img src="assets/badges/deps-zh.svg" alt="零 API Key">
  <a href="LICENSE"><img src="assets/badges/license-zh.svg" alt="MIT 协议"></a>
  <a href="https://linux.do"><img src="assets/badges/linuxdo-zh.svg" alt="LINUX DO 社区"></a>
</p>

---

**IPLens** 是一款仅 **~148 KB**、免任何 API Key 的原生单文件 Windows 10/11 **IP 全链路深度体检工具**：一站式整合 **7 库纯净度与风控、BGP/RPKI、RDAP、Shodan 暴露端口/CVE、14 个实时 DNSBL 黑名单、CN2/9929/CMIN2 路由追踪、TLS 证书指纹**，以及 **内置纯 C# RFC 1928 SOCKS5/HTTP 代理直测与 10 大 AI/流媒体平台可用性检测**！

## 界面预览

<p align="center">
  <img src="assets/screenshot-overview-zh.png" alt="IPLens 总览与纯净度" width="49%"/>
  <img src="assets/screenshot-route-zh.png" alt="IPLens 路由追踪与 CN2 标注" width="49%"/>
</p>
<p align="center">
  <img src="assets/screenshot-proxy-zh.png" alt="IPLens 代理直测与 AI/流媒体探测" width="49%"/>
  <img src="assets/screenshot-light-tr.png" alt="IPLens 清爽浅色主题" width="49%"/>
</p>

## 五大深度检测模块（零 API Key · 零黑箱）

1. **总览、纯净度与 7 库 GeoIP 交叉定位：**
   - 并发聚合 **`ipquery.io`**、**`ip-api.com`**、**`proxycheck.io`**、**`ipapi.is`**、**`my.ippure.com`**、**`ipwho.is`**、**`ipinfo.io`** 与 **`api.ip.sb`**（填写代理测节点时，情报 API 自动走代理通道防阻断并支持直连回退！）。
   - 对比官方 **RDAP RIR 注册国** 与共识 GeoIP / IPPure，精准区分 **原生 IP / 广播 IP**、**住宅家宽 / 机房托管**、**VPN / Proxy / Tor / Abuser / Mobile**。
   - **100% 透明扣分明细（`0–100` 风险分，`A+`–`F` 评级）：** 每一项扣分都标明具体原因与数据来源，绝不拍脑袋造假分。
2. **官方 RIPE Stat (BGP / RPKI) 与 IANA / RIR RDAP 档案：**
   - 实时查询 **BGP 广播前缀 (CIDR)**、**RPKI ROA 状态 (`VALID / INVALID / UNKNOWN`)**、**上游/下游/对等邻居 ASN 数量与核心上游**、**权威 RIR**、IP 分配范围、注册/更新日期与 Abuse 投诉邮箱。
3. **安全画像：Shodan InternetDB + PTR/FCrDNS + 14 权威 DNSBL 黑名单：**
   - 免 Key 查询 **Shodan InternetDB** 索引的 **开放端口**、**被动域名**、**风险标签**、**CPE 软件指纹** 与 **已知 CVE 漏洞**。
   - 并行直查 **14 个实时 DNSBL 黑名单**，内置 **Spamhaus `127.255.255.252/254/255` 公共 DNS 拒查防误报机制**（避免把公共 DNS 误判成黑名单命中！），同时验证 **反向 PTR 与前向确认 rDNS (`FCrDNS`)**。
4. **原生 Win32 并发 ICMP 路由追踪（自动识别 CN2 / 9929 / CMIN2）与 TLS :443：**
   - 原生 `iphlpapi.dll` ICMP 测量 **Min/Avg/Max 延迟、抖动、丢包率与 TTL**。
   - **18 跳全并发去程路由追踪（1–2 秒完成！）**，并行补全每跳 ASN 与城市并自动标注 **`CN2 GIA (AS4809)` / `CUII (AS9929)` / `CMIN2 (AS58807)` / `163` / `4837` / `CMI` / `NTT` / `Cloudflare` / `Cogent`** 骨干网徽章；同时实时探测 443 端口 **TLS 1.3 / Win10 TLS 1.2 证书链与剩余有效期**。
5. **纯 C# RFC 1928 SOCKS5 / HTTP 代理直测 + 10 大 AI/流媒体探测 + 泄漏审计：**
   - 无需修改 Windows 系统代理，直接填入 `socks5://127.0.0.1:7890`（支持用户名密码认证及代理端远端 DNS 解析 `ATYP=0x03`）或 `http://host:port` 即可实测节点出口，切换节点后一键连续重测！
   - 实时探测 **10 大平台**：**OpenAI / ChatGPT**、**Claude**、**Gemini**、**GitHub**、**YouTube**、**Netflix（完整库 / 仅自制剧 / 封锁）**、**Disney+**、**TikTok**、**Reddit** 与 **Cloudflare Edge Trace (`Colo / WARP / TLS`)**，同步检查 **IPv6 分流泄漏**、**系统时区与出口 IP 时区偏差** 及本地 DNS，支持一键 **复制 IP**、**复制 Markdown 评测报告** 与 **导出 JSON**。
   - 听取社区审美建议，内置 **「原生 Windows 11 暗色 / 清爽浅色 / 深蓝 Slate」三套主题**一键切换，全界面 100% 简体中文/英文/土文三语适配，告别刺眼霓虹！

## 下载与自编译

1. 前往 [GitHub Releases](https://github.com/rodvay/IPLens/releases/latest) 下载 **`IPLens.exe`**（`~148 KB`），或通过 [**ZeroBox 工具箱**](https://github.com/rodvay/ZeroBox) 一键安装。
2. 绿色免安装、无需管理员权限、无需配置任何 API Key，双击即用。

```bat
build.bat
```

## 社区与友情链接

- 感谢 **[LINUX DO](https://linux.do)** 社区的开源分享精神与各位佬友对配色和功能的真诚建议！

## 开源协议

[MIT License](LICENSE) © 2026 [rodvay](https://github.com/rodvay)
