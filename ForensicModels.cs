using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace IPLens
{
    internal sealed class GeoDbRow
    {
        public string Source = "";
        public string CountryCode = "";
        public string Country = "";
        public string Region = "";
        public string City = "";
        public string IspOrOrg = "";
        public string Flags = "";
        public bool Ok;
    }

    internal sealed class DnsblRow
    {
        public string Zone = "";
        public string Category = "";
        public string Status = "Clean"; // "Clean", "Listed", "Skipped", "IPv4Only", "Timeout"
        public string ReturnCode = "";
    }

    internal sealed class HopRow
    {
        public int Hop;
        public string Ip = "*";
        public int RttMs = -1;
        public string Ptr = "";
        public string AsnTag = "";
        public string BackboneBadge = ""; // e.g. "CN2 GIA", "AS9929", "CMIN2", "163", "Cloudflare"
    }

    internal sealed class PlatformProbeRow
    {
        public string Platform = "";
        public string Status = ""; // "Unlocked", "Originals", "Restricted", "Blocked", "Timeout"
        public string RegionOrDetail = "";
        public int LatencyMs = -1;
    }

    internal sealed class LiveServiceRow
    {
        public int Port;
        public string ServiceName = "";
        public string Banner = "";
    }

    internal sealed class ShodanInfo
    {
        public bool Available;
        public List<int> OpenPorts = new List<int>();
        public List<string> Hostnames = new List<string>();
        public List<string> Tags = new List<string>();
        public List<string> Cpes = new List<string>();
        public List<string> Vulns = new List<string>();
    }

    internal sealed class IanaGenesisInfo
    {
        public bool Available;
        public string Block = "";            // e.g. "1.0.0.0/8" or "2600::/12"
        public string Designation = "";      // e.g. "APNIC" or "Administered by ARIN"
        public string AllocationDate = "";   // e.g. "2010-01" or "1992-12"
        public string Status = "";           // e.g. "ALLOCATED" or "LEGACY"
        public string WhoisServer = "";      // e.g. "whois.apnic.net"
        public string AllocationChain = "";  // e.g. "IANA Reserved (2000) -> APNIC (2010-01) -> ASSIGNED (2010-01)"
    }

    internal sealed class RipeBgpInfo
    {
        public bool Available;
        public string Prefix = "";
        public bool Announced;
        public string OriginAsn = "";
        public string AsnHolder = "";
        public string IanaBlock = "";
        public string RpkiStatus = ""; // valid, invalid, unknown
        public string RpkiMaxLength = "";
        public string BgpFirstSeen = "";        // e.g. "2022-04-05"
        public string BgpLastSeen = "";         // e.g. "2026-11-30"
        public int RisPeersSeeing;              // e.g. 324
        public int RisPeersTotal;               // e.g. 324
        public string IrrRegistries = "";       // e.g. "ARIN, RADB"
        public int UpstreamsCount;
        public int DownstreamsCount;
        public int PeersTotalCount;
        public List<string> TopNeighbors = new List<string>();
        public string AuthoritativeRir = "";
        public List<string> AbuseContacts = new List<string>();
    }

    internal sealed class RdapInfo
    {
        public bool Available;
        public string NetName = "";
        public string Handle = "";
        public string IpRange = "";
        public string Cidr = "";
        public string RegisteredCountry = "";
        public string Status = "";
        public string Maintainer = "";
        public string Descr = "";
        public string RegDate = "";
        public string LastChanged = "";
        public string OrgName = "";
        public string AbuseEmail = "";
    }

    internal sealed class PacketIdentityInfo
    {
        public string IpVersion = "";       // "IPv4 (32-bit)" or "IPv6 (128-bit)"
        public string CanonicalForm = "";   // Expanded IPv6 or standard IPv4
        public string IntegerOrHex = "";    // "16843009 · 0x01010101"
        public string BinaryPrefix = "";    // First 32 bits grouped
        public string ReverseArpa = "";     // "1.1.1.1.in-addr.arpa" or "...ip6.arpa"
        public string SubnetGeometry = "";  // "104.28.214.0 - 104.28.214.255 (Mask 255.255.255.0 · 256 IPs)"
        public string RfcScope = "";        // "Global Unicast (RFC 791)" / "Anycast" / "Clash Fake-IP (RFC 2544)"
    }

    internal sealed class TlsCertInfo
    {
        public bool Reachable;
        public bool ChainValid;
        public string Protocol = "";
        public string Subject = "";
        public string Issuer = "";
        public string NotBefore = "";
        public string NotAfter = "";
        public int DaysRemaining;
        public string Thumbprint = "";
        public string SanSummary = "";
        public string HttpsServerBanner = "";
    }

    internal sealed class ScoreFactor
    {
        public string LabelEn = "";
        public string LabelTr = "";
        public string LabelZh = "";
        public int Delta;
        public string Source = "";
    }

    internal sealed class IpForensicReport
    {
        public DateTime ScannedAtUtc = DateTime.UtcNow;
        public string RawInput = "";
        public string ResolvedIp = "";
        public string ResolvedIpv6 = "";
        public bool BypassedFakeIpViaDoh;
        public string FakeIpIntercepted = "";
        public bool IsExitSelfScan;
        public string ProxyUsed = "";
        public string SystemProxyDetected = "";
        public int ScanDurationMs;

        // Primary Consensus Identity
        public string CountryCode = "";
        public string Country = "";
        public string Continent = "";
        public string Region = "";
        public string City = "";
        public string Postal = "";
        public string Coordinates = "";
        public string Timezone = "";
        public string Currency = "";
        public string Asn = "";
        public string AsName = "";
        public string Isp = "";
        public string Org = "";

        // Classification & Purity Flags
        public bool FlagDatacenter;
        public bool FlagVpn;
        public bool FlagProxy;
        public bool FlagTor;
        public bool FlagMobile;
        public bool FlagAnycast;
        public bool FlagBogon;
        public bool? IpPureResidential;
        public bool? IpPureBroadcast;
        public int? IpPureFraudScore;
        public int? IpQueryRiskScore;
        public int? ProxyCheckRiskScore;
        public string ProxyCheckType = "";
        public int ProxyCheckSubnetDevices;

        // Native vs Broadcast determination
        public bool IsBroadcastIp;
        public string NativeReason = "";

        // Transparent Composite Risk Score
        public int CompositeRiskScore;
        public string PurityGrade = "A";
        public List<ScoreFactor> ScoreFactors = new List<ScoreFactor>();

        // DNS & PTR
        public string ReversePtr = "";
        public bool ForwardConfirmedRdns;
        public List<string> LocalDnsServers = new List<string>();
        public bool TimezoneMismatch;
        public string WindowsTimezoneId = "";
        public bool Ipv6SplitLeak;
        public string ExitIpv6 = "";

        // Cloudflare Trace
        public string CfColo = "";
        public string CfWarp = "";
        public string CfTls = "";
        public string CfHttp = "";
        public string CfLoc = "";

        // Deep Forensic Subsystems
        public PacketIdentityInfo Packet = new PacketIdentityInfo();
        public IanaGenesisInfo Genesis = new IanaGenesisInfo();
        public List<GeoDbRow> GeoCrossCheck = new List<GeoDbRow>();
        public RipeBgpInfo Bgp = new RipeBgpInfo();
        public RdapInfo Rdap = new RdapInfo();
        public ShodanInfo Shodan = new ShodanInfo();
        public List<LiveServiceRow> LiveServices = new List<LiveServiceRow>();
        public List<DnsblRow> DnsblRows = new List<DnsblRow>();
        public int DnsblListedCount;
        public int DnsblCleanCount;
        public int DnsblSkippedCount;

        // Live ICMP Ping, Traceroute & TLS
        public int PingSent;
        public int PingReceived;
        public int PingMinMs = -1;
        public int PingAvgMs = -1;
        public int PingMaxMs = -1;
        public int PingJitterMs = -1;
        public int PingTtl = -1;
        public string OsTtlHint = "";
        public List<HopRow> Traceroute = new List<HopRow>();
        public List<string> DetectedBackbones = new List<string>();
        public TlsCertInfo Tls = new TlsCertInfo();

        // Proxy / Exit Platform Unlock Probes
        public List<PlatformProbeRow> PlatformProbes = new List<PlatformProbeRow>();

        public string IpTypeLabel(string lang)
        {
            if (FlagBogon) return Loc.T(lang, "Reserved / Bogon", "Ayrılmış / Bogon", "保留 / 私有地址");
            if (FlagTor) return Loc.T(lang, "Tor Exit Node", "Tor Çıkış Düğümü", "Tor 出口节点");
            if (FlagVpn) return Loc.T(lang, "VPN / Tunnel", "VPN / Tünel", "VPN / 代理隧道");
            if (FlagProxy) return Loc.T(lang, "Public / Open Proxy", "Açık Proxy", "公共代理节点");
            if (FlagAnycast && FlagDatacenter) return Loc.T(lang, "Anycast CDN / Edge", "Anycast CDN / Edge", "Anycast 边缘网络");
            if (FlagDatacenter) return Loc.T(lang, "Datacenter / Hosting", "Veri Merkezi / Hosting", "机房 / IDC 托管");
            if (FlagMobile) return Loc.T(lang, "Mobile Carrier (4G/5G)", "Mobil Operatör (4G/5G)", "移动蜂窝网络 (4G/5G)");
            if (IpPureResidential == true) return Loc.T(lang, "Residential ISP", "Ev / Yerleşik ISP", "住宅家宽 ISP");
            return Loc.T(lang, "ISP / Broadband", "ISP / Genişbant", "宽带 / ISP 网络");
        }

        // Computes exact bit-level packet identity, hex/decimal, reverse ARPA, and BGP subnet geometry!
        public void ComputePacketIdentity()
        {
            IPAddress ip;
            if (!IPAddress.TryParse(ResolvedIp, out ip)) return;

            byte[] b = ip.GetAddressBytes();
            if (ip.AddressFamily == AddressFamily.InterNetwork && b.Length == 4)
            {
                Packet.IpVersion = "IPv4 (32-bit)";
                Packet.CanonicalForm = ip.ToString();
                uint dec = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                Packet.IntegerOrHex = Loc.F("{0:N0}  ·  0x{1:X8}", dec, dec);
                Packet.BinaryPrefix = ToBin8(b[0]) + "." + ToBin8(b[1]) + "." + ToBin8(b[2]) + "." + ToBin8(b[3]);
                Packet.ReverseArpa = b[3] + "." + b[2] + "." + b[1] + "." + b[0] + ".in-addr.arpa";
                Packet.RfcScope = FlagBogon ? "Special / Reserved RFC Space" : (FlagAnycast ? "Global Anycast (IPv4)" : "Global Unicast (RFC 791)");

                string cidr = !string.IsNullOrEmpty(Bgp.Prefix) ? Bgp.Prefix : Rdap.Cidr;
                int slash = string.IsNullOrEmpty(cidr) ? -1 : cidr.IndexOf('/');
                int pLen;
                if (slash > 0 && int.TryParse(cidr.Substring(slash + 1), out pLen) && pLen >= 1 && pLen <= 32)
                {
                    uint mask = pLen == 32 ? 0xFFFFFFFFu : (0xFFFFFFFFu << (32 - pLen));
                    uint net = dec & mask;
                    uint bcast = net | ~mask;
                    long totalIps = 1L << (32 - pLen);
                    Packet.SubnetGeometry = UintToIp(net) + " - " + UintToIp(bcast) +
                        Loc.F("  (Mask {0} · {1:N0} IPs)", UintToIp(mask), totalIps);
                }
                else
                {
                    Packet.SubnetGeometry = !string.IsNullOrEmpty(Rdap.IpRange) ? Rdap.IpRange : (ip + "/32 (Single Host)");
                }
            }
            else if (ip.AddressFamily == AddressFamily.InterNetworkV6 && b.Length == 16)
            {
                Packet.IpVersion = "IPv6 (128-bit)";
                StringBuilder exp = new StringBuilder();
                StringBuilder hex = new StringBuilder("0x");
                for (int i = 0; i < 16; i += 2)
                {
                    if (i > 0) exp.Append(':');
                    exp.AppendFormat(CultureInfo.InvariantCulture, "{0:x2}{1:x2}", b[i], b[i + 1]);
                    hex.AppendFormat(CultureInfo.InvariantCulture, "{0:X2}{1:X2}", b[i], b[i + 1]);
                }
                Packet.CanonicalForm = exp.ToString();
                Packet.IntegerOrHex = hex.ToString();
                Packet.BinaryPrefix = ToBin8(b[0]) + ":" + ToBin8(b[1]) + ":" + ToBin8(b[2]) + ":" + ToBin8(b[3]) + " (/32)";

                StringBuilder arpa = new StringBuilder();
                for (int i = 15; i >= 0; i--)
                {
                    arpa.AppendFormat(CultureInfo.InvariantCulture, "{0:x}.{1:x}.", b[i] & 0x0F, (b[i] >> 4) & 0x0F);
                }
                arpa.Append("ip6.arpa");
                Packet.ReverseArpa = arpa.ToString();
                Packet.RfcScope = FlagBogon ? "Reserved / Link-Local / ULA IPv6" : (FlagAnycast ? "Global Anycast (IPv6)" : "Global Unicast (RFC 4291 · 2000::/3)");
                Packet.SubnetGeometry = !string.IsNullOrEmpty(Bgp.Prefix) ? (Bgp.Prefix + " (BGP Routed IPv6 Prefix)") : (!string.IsNullOrEmpty(Rdap.Cidr) ? Rdap.Cidr : (ip + "/128"));
            }
        }

        private static string ToBin8(byte v)
        {
            char[] c = new char[8];
            for (int i = 7; i >= 0; i--) { c[7 - i] = ((v >> i) & 1) == 1 ? '1' : '0'; }
            return new string(c);
        }

        private static string UintToIp(uint v)
        {
            return ((v >> 24) & 0xFF) + "." + ((v >> 16) & 0xFF) + "." + ((v >> 8) & 0xFF) + "." + (v & 0xFF);
        }

        public void ComputeTransparentScore()
        {
            ScoreFactors.Clear();
            int score = 0;

            if (FlagTor)
            {
                score += 45;
                ScoreFactors.Add(new ScoreFactor { Delta = 45, Source = "ipquery/DNSBL", LabelEn = "Tor Exit Node detected", LabelTr = "Tor Çıkış Düğümü tespit edildi", LabelZh = "检测到 Tor 出口节点" });
            }
            if (FlagProxy)
            {
                score += 28;
                ScoreFactors.Add(new ScoreFactor { Delta = 28, Source = "ipquery/ip-api", LabelEn = "Flagged as Proxy node", LabelTr = "Proxy düğümü olarak işaretli", LabelZh = "被标记为代理 (Proxy) IP" });
            }
            if (FlagVpn)
            {
                score += 22;
                ScoreFactors.Add(new ScoreFactor { Delta = 22, Source = "ipquery/pcheck", LabelEn = "Flagged as VPN exit", LabelTr = "VPN çıkışı olarak işaretli", LabelZh = "被标记为 VPN 出口" });
            }
            if (FlagDatacenter)
            {
                score += 18;
                ScoreFactors.Add(new ScoreFactor { Delta = 18, Source = "ipquery/ip-api", LabelEn = "Datacenter / Hosting ASN", LabelTr = "Veri Merkezi / Hosting ASN", LabelZh = "数据中心 / 机房托管 ASN" });
            }
            if (IsBroadcastIp)
            {
                score += 10;
                ScoreFactors.Add(new ScoreFactor { Delta = 10, Source = "RDAP / IPPure", LabelEn = "Broadcast IP (RIR ≠ Geo country)", LabelTr = "Broadcast IP (RIR ≠ GeoIP ülkesi)", LabelZh = "广播 IP（RIR 注册地与当前定位不一致）" });
            }
            if (DnsblListedCount > 0)
            {
                int pen = Math.Min(35, DnsblListedCount * 12);
                score += pen;
                ScoreFactors.Add(new ScoreFactor { Delta = pen, Source = "Live DNSBL", LabelEn = Loc.F("Listed on {0} DNSBL blacklist(s)", DnsblListedCount), LabelTr = Loc.F("{0} DNSBL kara listesinde kayıtlı", DnsblListedCount), LabelZh = Loc.F("命中 {0} 个实时 DNSBL 黑名单", DnsblListedCount) });
            }
            if (Shodan.Available && Shodan.Vulns.Count > 0)
            {
                int pen = Math.Min(20, Shodan.Vulns.Count * 5);
                score += pen;
                ScoreFactors.Add(new ScoreFactor { Delta = pen, Source = "Shodan InternetDB", LabelEn = Loc.F("{0} indexed CVE vulnerabilities", Shodan.Vulns.Count), LabelTr = Loc.F("{0} bilinen CVE zafiyeti indeksli", Shodan.Vulns.Count), LabelZh = Loc.F("Shodan 索引到 {0} 个已知 CVE 漏洞", Shodan.Vulns.Count) });
            }
            if (Bgp.Available && string.Equals(Bgp.RpkiStatus, "invalid", StringComparison.OrdinalIgnoreCase))
            {
                score += 12;
                ScoreFactors.Add(new ScoreFactor { Delta = 12, Source = "RIPE RPKI", LabelEn = "RPKI ROA route is INVALID", LabelTr = "RPKI ROA rotası GEÇERSİZ", LabelZh = "RPKI ROA 路由校验无效 (INVALID)" });
            }

            List<int> extScores = new List<int>();
            if (IpPureFraudScore.HasValue) extScores.Add(IpPureFraudScore.Value);
            if (IpQueryRiskScore.HasValue) extScores.Add(IpQueryRiskScore.Value);
            if (ProxyCheckRiskScore.HasValue) extScores.Add(ProxyCheckRiskScore.Value);

            if (extScores.Count > 0)
            {
                int maxExt = 0;
                for (int i = 0; i < extScores.Count; i++) if (extScores[i] > maxExt) maxExt = extScores[i];
                if (maxExt > score)
                {
                    int diff = Math.Min(35, (maxExt - score) / 2);
                    if (diff > 0)
                    {
                        score += diff;
                        ScoreFactors.Add(new ScoreFactor
                        {
                            Delta = diff,
                            Source = "IPPure/ipquery/proxycheck",
                            LabelEn = Loc.F("External risk feeds peak at {0}/100", maxExt),
                            LabelTr = Loc.F("Dış risk motorları en yüksek {0}/100", maxExt),
                            LabelZh = Loc.F("第三方风控引擎最高评分 {0}/100", maxExt)
                        });
                    }
                }
            }

            if (ScoreFactors.Count == 0)
            {
                ScoreFactors.Add(new ScoreFactor { Delta = 0, Source = "All Checks", LabelEn = "Clean Residential / ISP — 0 risk flags", LabelTr = "Temiz Yerleşik / ISP — 0 risk bayrağı", LabelZh = "纯净宽带 / 住宅 IP — 0 项风险命中" });
            }

            CompositeRiskScore = Math.Max(0, Math.Min(100, score));
            if (CompositeRiskScore <= 10) PurityGrade = "A+";
            else if (CompositeRiskScore <= 22) PurityGrade = "A";
            else if (CompositeRiskScore <= 40) PurityGrade = "B";
            else if (CompositeRiskScore <= 60) PurityGrade = "C";
            else if (CompositeRiskScore <= 78) PurityGrade = "D";
            else PurityGrade = "F";
        }

        public string ToMarkdownReport(string lang)
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("## IPLens v1.1.0 Forensic Report — `" + ResolvedIp + "`");
            sb.AppendLine();
            sb.AppendLine("- **Scanned (UTC):** " + ScannedAtUtc.ToString("yyyy-MM-dd HH:mm:ss") + " (" + ScanDurationMs + " ms)" + (string.IsNullOrEmpty(ProxyUsed) ? "" : " · **Proxy:** `" + ProxyUsed + "`"));
            if (BypassedFakeIpViaDoh)
                sb.AppendLine("- **Fake-IP Bypass:** Local TUN returned `" + FakeIpIntercepted + "` → Resolved real IP via DoH!");
            sb.AppendLine("- **Purity Grade & Risk:** **`" + PurityGrade + "`** (**" + CompositeRiskScore + "/100** Risk) · **Type:** " + IpTypeLabel(lang));
            sb.AppendLine("- **IP Origin:** " + (IsBroadcastIp ? "Broadcast IP (广播IP)" : "Native IP (原生IP)") + (string.IsNullOrEmpty(NativeReason) ? "" : " — " + NativeReason));
            sb.AppendLine("- **Location:** " + City + ", " + Region + ", " + Country + " (" + CountryCode + ") · **Timezone:** " + Timezone + (string.IsNullOrEmpty(Coordinates) ? "" : " · **Coords:** " + Coordinates));
            sb.AppendLine("- **ASN / ISP:** `" + Asn + "` — " + Isp + (string.IsNullOrEmpty(Org) ? "" : " (" + Org + ")"));
            sb.AppendLine("- **Packet Identity:** `" + Packet.IpVersion + "` · `" + Packet.IntegerOrHex + "` · ARPA=`" + Packet.ReverseArpa + "` · Subnet=`" + Packet.SubnetGeometry + "`");
            sb.AppendLine("- **Flags:** Datacenter=" + FlagDatacenter + " | Anycast=" + FlagAnycast + " | VPN=" + FlagVpn + " | Proxy=" + FlagProxy + " | Tor=" + FlagTor + " | Mobile=" + FlagMobile);

            sb.AppendLine();
            sb.AppendLine("### Factory Origin (IANA Genesis), BGP History & RIR Pedigree");
            if (Genesis.Available)
                sb.AppendLine("- **IANA Genesis Block:** `" + Genesis.Block + "` · **Designated:** " + Genesis.Designation + " (`" + Genesis.AllocationDate + "`, Status=`" + Genesis.Status + "`) · **Chain:** " + Genesis.AllocationChain);
            if (Bgp.Available)
                sb.AppendLine("- **BGP Routing:** Prefix=`" + Bgp.Prefix + "` (Announced=" + Bgp.Announced + ") · **First Seen:** `" + Bgp.BgpFirstSeen + "` · **Global RIS Visibility:** " + Bgp.RisPeersSeeing + "/" + Bgp.RisPeersTotal + " peers · **RPKI:** `" + Bgp.RpkiStatus.ToUpperInvariant() + "` · **IRR:** " + Bgp.IrrRegistries + " · **ASN Neighbors:** " + Bgp.UpstreamsCount + " Up / " + Bgp.DownstreamsCount + " Down (" + Bgp.PeersTotalCount + " total)");
            if (Rdap.Available)
                sb.AppendLine("- **RDAP / WHOIS:** NetName=`" + Rdap.NetName + "` · Status=`" + Rdap.Status + "` · Maintainer=`" + Rdap.Maintainer + "` · Range=`" + Rdap.IpRange + "` · RIR Country=`" + Rdap.RegisteredCountry + "` · Registered=" + Rdap.RegDate + " · Updated=" + Rdap.LastChanged + " · Abuse=" + Rdap.AbuseEmail);

            sb.AppendLine();
            sb.AppendLine("### Security, Live Services, Shodan InternetDB & 14 DNSBLs");
            sb.AppendLine("- **Reverse DNS (PTR):** `" + (string.IsNullOrEmpty(ReversePtr) ? "(none)" : ReversePtr) + "` · **FCrDNS:** " + (ForwardConfirmedRdns ? "PASS" : "FAIL/N/A"));
            if (LiveServices.Count > 0)
            {
                List<string> sv = new List<string>();
                for (int i = 0; i < LiveServices.Count; i++)
                    sv.Add(LiveServices[i].Port + "/" + LiveServices[i].ServiceName + (string.IsNullOrEmpty(LiveServices[i].Banner) ? "" : " [" + LiveServices[i].Banner + "]"));
                sb.AppendLine("- **Live Active Services:** " + string.Join(", ", sv.ToArray()));
            }
            sb.AppendLine("- **DNSBL Blacklists:** " + DnsblListedCount + " Listed / " + DnsblCleanCount + " Clean" + (DnsblSkippedCount > 0 ? (" / " + DnsblSkippedCount + " Skipped") : ""));
            if (Shodan.Available)
            {
                sb.AppendLine("- **Shodan Open Ports:** " + (Shodan.OpenPorts.Count == 0 ? "(none indexed)" : string.Join(", ", Shodan.OpenPorts.ConvertAll(delegate(int p) { return p.ToString(); }).ToArray())));
                if (Shodan.Vulns.Count > 0) sb.AppendLine("- **Shodan CVEs (" + Shodan.Vulns.Count + "):** " + string.Join(", ", Shodan.Vulns.ToArray()));
            }

            if (PingSent > 0 || Tls.Reachable)
            {
                sb.AppendLine();
                sb.AppendLine("### Network, Route & TLS");
                if (PingSent > 0)
                    sb.AppendLine("- **ICMP Ping:** Min=" + PingMinMs + "ms · Avg=" + PingAvgMs + "ms · Max=" + PingMaxMs + "ms · Jitter=" + PingJitterMs + "ms · Loss=" + ((PingSent - PingReceived) * 100 / PingSent) + "% · TTL=" + PingTtl + " (" + OsTtlHint + ")");
                if (DetectedBackbones.Count > 0) sb.AppendLine("- **Detected Backbones:** " + string.Join(" → ", DetectedBackbones.ToArray()));
                if (Tls.Reachable) sb.AppendLine("- **TLS :443:** " + Tls.Protocol + " · Valid=" + Tls.ChainValid + " · Expires=" + Tls.NotAfter + " (" + Tls.DaysRemaining + "d) · Issuer=" + Tls.Issuer + (string.IsNullOrEmpty(Tls.HttpsServerBanner) ? "" : " · Server=" + Tls.HttpsServerBanner));
            }

            if (PlatformProbes.Count > 0)
            {
                sb.AppendLine();
                sb.AppendLine("### AI & Streaming Platform Probes");
                for (int i = 0; i < PlatformProbes.Count; i++)
                {
                    PlatformProbeRow pr = PlatformProbes[i];
                    sb.AppendLine("- **" + pr.Platform + ":** " + pr.Status + (string.IsNullOrEmpty(pr.RegionOrDetail) ? "" : " (" + pr.RegionOrDetail + ")") + (pr.LatencyMs >= 0 ? (" · " + pr.LatencyMs + "ms") : ""));
                }
            }

            sb.AppendLine();
            sb.AppendLine("> Generated by [IPLens v1.1.0](https://github.com/rodvay/IPLens) — Native Zero-Bloat Windows IP Forensic Suite");
            return sb.ToString();
        }

        public string ToJsonReport()
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("{");
            sb.AppendLine("  \"tool\": \"IPLens v1.1.0\",");
            sb.AppendLine("  \"scannedAtUtc\": \"" + Esc(ScannedAtUtc.ToString("o")) + "\",");
            sb.AppendLine("  \"ip\": \"" + Esc(ResolvedIp) + "\",");
            sb.AppendLine("  \"ipv6\": \"" + Esc(ResolvedIpv6) + "\",");
            sb.AppendLine("  \"bypassedFakeIpViaDoh\": " + B(BypassedFakeIpViaDoh) + ",");
            sb.AppendLine("  \"proxyUsed\": \"" + Esc(ProxyUsed) + "\",");
            sb.AppendLine("  \"purityGrade\": \"" + Esc(PurityGrade) + "\",");
            sb.AppendLine("  \"compositeRiskScore\": " + CompositeRiskScore + ",");
            sb.AppendLine("  \"isBroadcastIp\": " + B(IsBroadcastIp) + ",");
            sb.AppendLine("  \"nativeReason\": \"" + Esc(NativeReason) + "\",");
            sb.AppendLine("  \"countryCode\": \"" + Esc(CountryCode) + "\",");
            sb.AppendLine("  \"country\": \"" + Esc(Country) + "\",");
            sb.AppendLine("  \"region\": \"" + Esc(Region) + "\",");
            sb.AppendLine("  \"city\": \"" + Esc(City) + "\",");
            sb.AppendLine("  \"timezone\": \"" + Esc(Timezone) + "\",");
            sb.AppendLine("  \"asn\": \"" + Esc(Asn) + "\",");
            sb.AppendLine("  \"isp\": \"" + Esc(Isp) + "\",");
            sb.AppendLine("  \"org\": \"" + Esc(Org) + "\",");
            sb.AppendLine("  \"packet\": { \"version\": \"" + Esc(Packet.IpVersion) + "\", \"canonical\": \"" + Esc(Packet.CanonicalForm) + "\", \"intHex\": \"" + Esc(Packet.IntegerOrHex) + "\", \"reverseArpa\": \"" + Esc(Packet.ReverseArpa) + "\", \"subnetGeometry\": \"" + Esc(Packet.SubnetGeometry) + "\", \"scope\": \"" + Esc(Packet.RfcScope) + "\" },");
            sb.AppendLine("  \"ianaGenesis\": { \"block\": \"" + Esc(Genesis.Block) + "\", \"designation\": \"" + Esc(Genesis.Designation) + "\", \"allocationDate\": \"" + Esc(Genesis.AllocationDate) + "\", \"status\": \"" + Esc(Genesis.Status) + "\", \"whois\": \"" + Esc(Genesis.WhoisServer) + "\", \"allocationChain\": \"" + Esc(Genesis.AllocationChain) + "\" },");
            sb.AppendLine("  \"flags\": { \"datacenter\": " + B(FlagDatacenter) + ", \"anycast\": " + B(FlagAnycast) + ", \"vpn\": " + B(FlagVpn) + ", \"proxy\": " + B(FlagProxy) + ", \"tor\": " + B(FlagTor) + ", \"mobile\": " + B(FlagMobile) + " },");
            sb.AppendLine("  \"bgp\": { \"prefix\": \"" + Esc(Bgp.Prefix) + "\", \"announced\": " + B(Bgp.Announced) + ", \"firstSeen\": \"" + Esc(Bgp.BgpFirstSeen) + "\", \"risPeersSeeing\": " + Bgp.RisPeersSeeing + ", \"risPeersTotal\": " + Bgp.RisPeersTotal + ", \"irr\": \"" + Esc(Bgp.IrrRegistries) + "\", \"rpki\": \"" + Esc(Bgp.RpkiStatus) + "\", \"upstreams\": " + Bgp.UpstreamsCount + ", \"downstreams\": " + Bgp.DownstreamsCount + " },");
            sb.AppendLine("  \"rdap\": { \"netName\": \"" + Esc(Rdap.NetName) + "\", \"handle\": \"" + Esc(Rdap.Handle) + "\", \"status\": \"" + Esc(Rdap.Status) + "\", \"maintainer\": \"" + Esc(Rdap.Maintainer) + "\", \"range\": \"" + Esc(Rdap.IpRange) + "\", \"rirCountry\": \"" + Esc(Rdap.RegisteredCountry) + "\", \"regDate\": \"" + Esc(Rdap.RegDate) + "\", \"lastChanged\": \"" + Esc(Rdap.LastChanged) + "\", \"abuse\": \"" + Esc(Rdap.AbuseEmail) + "\" },");
            sb.AppendLine("  \"dnsbl\": { \"listed\": " + DnsblListedCount + ", \"clean\": " + DnsblCleanCount + ", \"skipped\": " + DnsblSkippedCount + " },");
            sb.AppendLine("  \"shodan\": { \"openPorts\": [" + string.Join(",", Shodan.OpenPorts.ConvertAll(delegate(int p) { return p.ToString(); }).ToArray()) + "], \"cveCount\": " + Shodan.Vulns.Count + " },");
            sb.AppendLine("  \"liveServices\": [" + string.Join(",", LiveServices.ConvertAll(delegate(LiveServiceRow s) { return "{\"port\":" + s.Port + ",\"service\":\"" + Esc(s.ServiceName) + "\",\"banner\":\"" + Esc(s.Banner) + "\"}"; }).ToArray()) + "],");
            sb.AppendLine("  \"ping\": { \"minMs\": " + PingMinMs + ", \"avgMs\": " + PingAvgMs + ", \"maxMs\": " + PingMaxMs + ", \"jitterMs\": " + PingJitterMs + ", \"ttl\": " + PingTtl + " }");
            sb.AppendLine("}");
            return sb.ToString();
        }

        private static string B(bool v) { return v ? "true" : "false"; }
        private static string Esc(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", "").Replace("\n", "\\n");
        }
    }
}
