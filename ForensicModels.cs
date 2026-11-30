using System;
using System.Collections.Generic;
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
        public string Status = "Clean"; // "Clean", "Listed", "Skipped", "Timeout"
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

    internal sealed class ShodanInfo
    {
        public bool Available;
        public List<int> OpenPorts = new List<int>();
        public List<string> Hostnames = new List<string>();
        public List<string> Tags = new List<string>();
        public List<string> Cpes = new List<string>();
        public List<string> Vulns = new List<string>();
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
        public string RegDate = "";
        public string LastChanged = "";
        public string OrgName = "";
        public string AbuseEmail = "";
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
    }

    internal sealed class ScoreFactor
    {
        public string LabelEn = "";
        public string LabelTr = "";
        public string LabelZh = "";
        public int Delta; // positive = risk penalty, negative = trust bonus, 0 = info
        public string Source = "";
    }

    internal sealed class IpForensicReport
    {
        public DateTime ScannedAtUtc = DateTime.UtcNow;
        public string RawInput = "";
        public string ResolvedIp = "";
        public string ResolvedIpv6 = "";
        public bool IsExitSelfScan; // true when scanning own exit OR via proxy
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

        // Classification & Purity Flags (cross-checked across ipquery, ip-api, proxycheck, IPPure, RDAP)
        public bool FlagDatacenter;
        public bool FlagVpn;
        public bool FlagProxy;
        public bool FlagTor;
        public bool FlagMobile;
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

        // Transparent Composite Risk Score (0 = ultra-pure residential, 100 = extreme risk)
        public int CompositeRiskScore;
        public string PurityGrade = "A"; // A+, A, B, C, D, F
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

        // Deep Tables
        public List<GeoDbRow> GeoCrossCheck = new List<GeoDbRow>();
        public RipeBgpInfo Bgp = new RipeBgpInfo();
        public RdapInfo Rdap = new RdapInfo();
        public ShodanInfo Shodan = new ShodanInfo();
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
            if (FlagTor) return Loc.T(lang, "Tor Exit Node", "Tor Çıkış Düğümü", "Tor 出口节点");
            if (FlagVpn) return Loc.T(lang, "VPN / Tunnel", "VPN / Tünel", "VPN / 代理隧道");
            if (FlagProxy) return Loc.T(lang, "Public / Open Proxy", "Açık Proxy", "公共代理节点");
            if (FlagDatacenter) return Loc.T(lang, "Datacenter / Hosting", "Veri Merkezi / Hosting", "机房 / IDC 托管");
            if (FlagMobile) return Loc.T(lang, "Mobile Carrier (4G/5G)", "Mobil Operatör (4G/5G)", "移动蜂窝网络 (4G/5G)");
            if (IpPureResidential == true) return Loc.T(lang, "Residential ISP", "Ev / Yerleşik ISP", "住宅家宽 ISP");
            return Loc.T(lang, "ISP / Broadband", "ISP / Genişbant", "宽带 / ISP 网络");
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

            // Blend external fraud/risk engines honestly if present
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
            sb.AppendLine("## IPLens Forensic Report — `" + ResolvedIp + "`");
            sb.AppendLine();
            sb.AppendLine("- **Scanned (UTC):** " + ScannedAtUtc.ToString("yyyy-MM-dd HH:mm:ss") + " (" + ScanDurationMs + " ms)" + (string.IsNullOrEmpty(ProxyUsed) ? "" : " · **Proxy:** `" + ProxyUsed + "`"));
            sb.AppendLine("- **Purity Grade & Risk:** **`" + PurityGrade + "`** (**" + CompositeRiskScore + "/100** Risk) · **Type:** " + IpTypeLabel(lang));
            sb.AppendLine("- **IP Origin:** " + (IsBroadcastIp ? "Broadcast IP (广播IP)" : "Native IP (原生IP)") + (string.IsNullOrEmpty(NativeReason) ? "" : " — " + NativeReason));
            sb.AppendLine("- **Location:** " + City + ", " + Region + ", " + Country + " (" + CountryCode + ") · **Timezone:** " + Timezone + (string.IsNullOrEmpty(Coordinates) ? "" : " · **Coords:** " + Coordinates));
            sb.AppendLine("- **ASN / ISP:** `" + Asn + "` — " + Isp + (string.IsNullOrEmpty(Org) ? "" : " (" + Org + ")"));
            sb.AppendLine("- **Flags:** Datacenter=" + FlagDatacenter + " | VPN=" + FlagVpn + " | Proxy=" + FlagProxy + " | Tor=" + FlagTor + " | Mobile=" + FlagMobile);
            if (IpPureFraudScore.HasValue || IpQueryRiskScore.HasValue || ProxyCheckRiskScore.HasValue)
            {
                sb.AppendLine("- **External Risk Feeds:** " +
                    (IpPureFraudScore.HasValue ? ("IPPure=" + IpPureFraudScore.Value + " ") : "") +
                    (IpQueryRiskScore.HasValue ? ("ipquery=" + IpQueryRiskScore.Value + " ") : "") +
                    (ProxyCheckRiskScore.HasValue ? ("proxycheck=" + ProxyCheckRiskScore.Value) : ""));
            }

            if (Bgp.Available || Rdap.Available)
            {
                sb.AppendLine();
                sb.AppendLine("### BGP, RPKI & RDAP");
                if (Bgp.Available)
                    sb.AppendLine("- **BGP Prefix:** `" + Bgp.Prefix + "` (Announced=" + Bgp.Announced + ") · **RPKI:** `" + Bgp.RpkiStatus.ToUpperInvariant() + "` · **ASN Neighbors:** " + Bgp.UpstreamsCount + " Up / " + Bgp.DownstreamsCount + " Down (" + Bgp.PeersTotalCount + " total)");
                if (Rdap.Available)
                    sb.AppendLine("- **RDAP:** NetName=`" + Rdap.NetName + "` · Range=`" + Rdap.IpRange + "` · RIR Country=`" + Rdap.RegisteredCountry + "` · Registered=" + Rdap.RegDate + " · Abuse=" + Rdap.AbuseEmail);
            }

            sb.AppendLine();
            sb.AppendLine("### Security, Shodan InternetDB & DNSBL");
            sb.AppendLine("- **Reverse DNS (PTR):** `" + (string.IsNullOrEmpty(ReversePtr) ? "(none)" : ReversePtr) + "` · **FCrDNS:** " + (ForwardConfirmedRdns ? "PASS" : "FAIL/N/A"));
            sb.AppendLine("- **DNSBL Blacklists:** " + DnsblListedCount + " Listed / " + DnsblCleanCount + " Clean" + (DnsblSkippedCount > 0 ? (" / " + DnsblSkippedCount + " Skipped (Public DNS)") : ""));
            if (Shodan.Available)
            {
                sb.AppendLine("- **Shodan Open Ports:** " + (Shodan.OpenPorts.Count == 0 ? "(none indexed)" : string.Join(", ", Shodan.OpenPorts.ConvertAll(delegate(int p) { return p.ToString(); }).ToArray())));
                if (Shodan.Tags.Count > 0) sb.AppendLine("- **Shodan Tags:** " + string.Join(", ", Shodan.Tags.ToArray()));
                if (Shodan.Vulns.Count > 0) sb.AppendLine("- **Shodan CVEs (" + Shodan.Vulns.Count + "):** " + string.Join(", ", Shodan.Vulns.ToArray()));
            }

            if (PingSent > 0)
            {
                sb.AppendLine();
                sb.AppendLine("### Network, Route & TLS");
                sb.AppendLine("- **ICMP Ping:** Min=" + PingMinMs + "ms · Avg=" + PingAvgMs + "ms · Max=" + PingMaxMs + "ms · Jitter=" + PingJitterMs + "ms · Loss=" + (PingSent > 0 ? ((PingSent - PingReceived) * 100 / PingSent) : 0) + "% · TTL=" + PingTtl + " (" + OsTtlHint + ")");
                if (DetectedBackbones.Count > 0) sb.AppendLine("- **Detected Backbones:** " + string.Join(" → ", DetectedBackbones.ToArray()));
                if (Tls.Reachable) sb.AppendLine("- **TLS :443:** " + Tls.Protocol + " · Valid=" + Tls.ChainValid + " · Expires=" + Tls.NotAfter + " (" + Tls.DaysRemaining + "d) · Issuer=" + Tls.Issuer);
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
            sb.AppendLine("> Generated by [IPLens](https://github.com/rodvay/IPLens) — Native Zero-Bloat Windows IP Forensic Suite");
            return sb.ToString();
        }

        public string ToJsonReport()
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("{");
            sb.AppendLine("  \"tool\": \"IPLens v1.0.0\",");
            sb.AppendLine("  \"scannedAtUtc\": \"" + Esc(ScannedAtUtc.ToString("o")) + "\",");
            sb.AppendLine("  \"ip\": \"" + Esc(ResolvedIp) + "\",");
            sb.AppendLine("  \"ipv6\": \"" + Esc(ResolvedIpv6) + "\",");
            sb.AppendLine("  \"proxyUsed\": \"" + Esc(ProxyUsed) + "\",");
            sb.AppendLine("  \"purityGrade\": \"" + Esc(PurityGrade) + "\",");
            sb.AppendLine("  \"compositeRiskScore\": " + CompositeRiskScore + ",");
            sb.AppendLine("  \"isBroadcastIp\": " + (IsBroadcastIp ? "true" : "false") + ",");
            sb.AppendLine("  \"countryCode\": \"" + Esc(CountryCode) + "\",");
            sb.AppendLine("  \"country\": \"" + Esc(Country) + "\",");
            sb.AppendLine("  \"region\": \"" + Esc(Region) + "\",");
            sb.AppendLine("  \"city\": \"" + Esc(City) + "\",");
            sb.AppendLine("  \"timezone\": \"" + Esc(Timezone) + "\",");
            sb.AppendLine("  \"asn\": \"" + Esc(Asn) + "\",");
            sb.AppendLine("  \"isp\": \"" + Esc(Isp) + "\",");
            sb.AppendLine("  \"org\": \"" + Esc(Org) + "\",");
            sb.AppendLine("  \"flags\": { \"datacenter\": " + B(FlagDatacenter) + ", \"vpn\": " + B(FlagVpn) + ", \"proxy\": " + B(FlagProxy) + ", \"tor\": " + B(FlagTor) + ", \"mobile\": " + B(FlagMobile) + " },");
            sb.AppendLine("  \"bgp\": { \"prefix\": \"" + Esc(Bgp.Prefix) + "\", \"rpki\": \"" + Esc(Bgp.RpkiStatus) + "\", \"upstreams\": " + Bgp.UpstreamsCount + ", \"downstreams\": " + Bgp.DownstreamsCount + " },");
            sb.AppendLine("  \"rdap\": { \"netName\": \"" + Esc(Rdap.NetName) + "\", \"range\": \"" + Esc(Rdap.IpRange) + "\", \"rirCountry\": \"" + Esc(Rdap.RegisteredCountry) + "\", \"abuse\": \"" + Esc(Rdap.AbuseEmail) + "\" },");
            sb.AppendLine("  \"dnsbl\": { \"listed\": " + DnsblListedCount + ", \"clean\": " + DnsblCleanCount + ", \"skipped\": " + DnsblSkippedCount + " },");
            sb.AppendLine("  \"shodan\": { \"openPorts\": [" + string.Join(",", Shodan.OpenPorts.ConvertAll(delegate(int p) { return p.ToString(); }).ToArray()) + "], \"cveCount\": " + Shodan.Vulns.Count + " },");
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
