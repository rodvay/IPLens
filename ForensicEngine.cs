using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace IPLens
{
    internal sealed class ForensicEngine
    {
        // Column 2 ("v6" or "v4") indicates whether the DNSBL zone supports 32-nibble IPv6 lookups
        private static readonly string[,] LiveDnsbls = new string[,]
        {
            { "zen.spamhaus.org",        "Spamhaus ZEN (SBL/XBL/PBL)", "v6" },
            { "cbl.abuseat.org",         "Composite Blocking List",    "v4" },
            { "bl.spamcop.net",          "SpamCop Abuse",              "v4" },
            { "b.barracudacentral.org",  "Barracuda Reputation",       "v4" },
            { "dnsbl-1.uceprotect.net",  "UCEPROTECT Level 1 (IP)",    "v4" },
            { "dnsbl-2.uceprotect.net",  "UCEPROTECT Level 2 (Net)",   "v4" },
            { "psbl.surriel.com",        "Passive Spam Block List",    "v4" },
            { "dnsbl.dronebl.org",       "DroneBL Botnet/Proxy",       "v6" },
            { "bl.blocklist.de",         "Blocklist.de Attacks",       "v4" },
            { "all.s5h.net",             "s5h.net Abuse/Proxy",        "v6" },
            { "bl.0spam.org",            "0spam Main Blocklist",       "v6" },
            { "spam.dnsbl.anonmails.de", "Anonmails DNSBL",            "v4" },
            { "ix.dnsbl.manitu.net",     "NiX Spam (Manitu)",          "v4" },
            { "rbl.interserver.net",     "InterServer RBL",            "v4" }
        };

        private static readonly int[] ProbePorts = new int[] { 21, 22, 25, 53, 80, 443, 3389, 8080, 8443 };
        private static readonly string[] ProbeNames = new string[] { "FTP", "SSH", "SMTP", "DNS", "HTTP", "HTTPS", "RDP", "HTTP-Alt", "HTTPS-Alt" };

        public IpForensicReport RunFullScan(
            string rawTarget,
            ProxySpec proxy,
            bool includeTrace,
            Func<bool> isCanceled,
            Action<string, int> onProgress)
        {
            Stopwatch totalSw = Stopwatch.StartNew();
            IpForensicReport r = new IpForensicReport();
            r.ScannedAtUtc = DateTime.UtcNow;
            r.RawInput = (rawTarget ?? "").Trim();
            r.ProxyUsed = (proxy != null && proxy.IsValid) ? proxy.DisplayLabel() : "";
            r.SystemProxyDetected = WinNative.GetWindowsSystemProxySummary();
            r.LocalDnsServers = WinNative.GetLocalDnsServers();
            try { r.WindowsTimezoneId = TimeZoneInfo.Local.Id; } catch { }

            string sniHost = "";
            if (onProgress != null) onProgress("Resolving target IP...", 6);

            bool selfMode = string.IsNullOrEmpty(r.RawInput) ||
                            string.Equals(r.RawInput, "my", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(r.RawInput, "myip", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(r.RawInput, "self", StringComparison.OrdinalIgnoreCase);

            if (selfMode)
            {
                r.IsExitSelfScan = true;
                string ip = ResolveOwnExitIp(proxy, r);
                if (string.IsNullOrEmpty(ip))
                {
                    r.ResolvedIp = "(Unreachable)";
                    r.ScanDurationMs = (int)totalSw.ElapsedMilliseconds;
                    return r;
                }
                r.ResolvedIp = ip;
            }
            else
            {
                string cleaned = CleanTargetInput(r.RawInput);
                IPAddress parsed;
                if (IPAddress.TryParse(cleaned, out parsed))
                {
                    r.ResolvedIp = parsed.ToString();
                }
                else
                {
                    sniHost = cleaned;
                    ResolveDomainSmart(cleaned, proxy, r);
                }
            }

            IPAddress targetAddr;
            if (!IPAddress.TryParse(r.ResolvedIp, out targetAddr))
            {
                r.ScanDurationMs = (int)totalSw.ElapsedMilliseconds;
                return r;
            }

            string bogonReason;
            if (IsPrivateOrBogon(targetAddr, out bogonReason))
            {
                r.FlagBogon = true;
                r.Isp = "Private / Reserved / Bogon Space";
                r.Country = "Local / Special Network";
                r.CountryCode = "--";
                r.NativeReason = bogonReason;
                r.ComputePacketIdentity();
                r.ComputeTransparentScore();
                r.ScanDurationMs = (int)totalSw.ElapsedMilliseconds;
                return r;
            }

            if (isCanceled != null && isCanceled()) return r;

            // Launch 12+ parallel forensic intelligence stages!
            object sync = new object();
            int totalTasks = 12 + (r.IsExitSelfScan ? 2 : 0) + (includeTrace ? 1 : 0);
            int doneTasks = 0;
            ManualResetEvent allDone = new ManualResetEvent(false);

            Action markDone = delegate
            {
                int d = Interlocked.Increment(ref doneTasks);
                int pct = Math.Min(95, 10 + (d * 84) / Math.Max(1, totalTasks));
                if (onProgress != null) onProgress(Loc.F("Forensic probes {0}/{1}...", d, totalTasks), pct);
                if (d >= totalTasks) SafeSet(allDone);
            };

            // 1. ipquery.io (real risk_score + VPN/Proxy/Tor/DC/Mobile + geo)
            QueueWork(delegate { QueryIpQuery(r.ResolvedIp, proxy, r, sync); }, markDone);
            // 2. ip-api.com (24 fields: hosting, proxy, mobile, reverse, asname, currency)
            QueueWork(delegate { QueryIpApiCom(r.ResolvedIp, proxy, r, sync); }, markDone);
            // 3. proxycheck.io (independent VPN/risk/type/subnet devices; IPv4 & IPv6 normalized)
            QueueWork(delegate { QueryProxyCheck(r.ResolvedIp, proxy, r, sync); }, markDone);
            // 4. Secondary 5-DB GeoIP & Anycast Cross-Check (freeipapi + ipapi.is + ipwho.is + ipinfo.io + ip.sb)
            QueueWork(delegate { QuerySecondaryGeoCrossCheck(r.ResolvedIp, proxy, r, sync); }, markDone);
            // 5. Official IANA Genesis ("Fabrika Çıkışı") & Historical Allocation Chain!
            QueueWork(delegate { QueryIanaGenesisAndHistory(r.ResolvedIp, proxy, r, sync); }, markDone);
            // 6. Official RIPE Stat BGP + RPKI + Routing-Status (First-Seen / Global RIS Visibility / IRR) + Neighbors
            QueueWork(delegate { QueryRipeStatSuite(r.ResolvedIp, proxy, r, sync); }, markDone);
            // 7. Official IANA/RIR RDAP + RIPE Stat Authoritative WHOIS/IRR Fusion
            QueueWork(delegate { QueryRdapAndWhois(r.ResolvedIp, proxy, r, sync); }, markDone);
            // 8. Shodan InternetDB (Open Ports, Hostnames, Tags, CPEs, CVEs)
            QueueWork(delegate { QueryShodanInternetDb(r.ResolvedIp, proxy, r, sync); }, markDone);
            // 9. Live Active TCP Service & Banner Probe (SSH Distro/OpenSSH, HTTP Server, SMTP/FTP/RDP/DNS)
            QueueWork(delegate { QueryLiveTcpServices(r.ResolvedIp, r, sync, isCanceled); }, markDone);
            // 10. 14 Live DNSBL Blacklists (IPv4 + IPv6 nibble) + PTR & Forward-Confirmed rDNS (FCrDNS)
            QueueWork(delegate { QueryDnsblAndPtr(targetAddr, r, sync); }, markDone);
            // 11. Dual-Stack Native Win32 ICMPv4 / ICMPv6 Ping
            QueueWork(delegate { RunIcmpPing(targetAddr, r, sync, isCanceled); }, markDone);
            // 12. Dual-Stack Live TCP :443 TLS/SSL Certificate + HTTPS Server Header Inspection
            QueueWork(delegate
            {
                TlsCertInfo tls = ProxyHttp.InspectTls443(r.ResolvedIp, sniHost, 4500);
                lock (sync) { r.Tls = tls; }
            }, markDone);

            // 13. Dual-Stack 18-Hop Parallel ICMPv4 / ICMPv6 Traceroute + Backbone ASN Tagging
            if (includeTrace)
            {
                QueueWork(delegate { RunTracerouteWithAsn(targetAddr, r, sync, isCanceled); }, markDone);
            }

            // 14 & 15. Exit / Proxy Probes: IPPure + IPv6 Split-Tunnel + 10 AI & Streaming Unlocks!
            if (r.IsExitSelfScan)
            {
                QueueWork(delegate { QueryExitIpPureAndIpv6(proxy, r, sync); }, markDone);
                QueueWork(delegate { RunPlatformUnlockProbes(proxy, r, sync, isCanceled); }, markDone);
            }

            int waited = 0;
            bool allCompleted = false;
            while (!(allCompleted = allDone.WaitOne(150)))
            {
                waited += 150;
                if (waited >= 22000 || (isCanceled != null && isCanceled())) break;
            }
            if (allCompleted) { try { allDone.Dispose(); } catch { } }

            lock (sync)
            {
                MergeTlsIntoLiveServices(r);
                FinalizeNativeAndLeaks(r);
                r.ComputePacketIdentity();
                r.ComputeTransparentScore();
                r.ScanDurationMs = (int)totalSw.ElapsedMilliseconds;
            }
            if (onProgress != null) onProgress("Forensic analysis complete.", 100);
            return r;
        }

        private static void SafeSet(ManualResetEvent ev)
        {
            try { ev.Set(); } catch { }
        }

        private static void SafeWaitAndDispose(ManualResetEvent ev, int timeoutMs)
        {
            bool completed = false;
            try { completed = ev.WaitOne(timeoutMs); } catch { }
            if (completed)
            {
                try { ev.Dispose(); } catch { }
            }
        }

        private static void QueueWork(Action work, Action onFinally)
        {
            ThreadPool.QueueUserWorkItem(delegate
            {
                try { work(); }
                catch { }
                finally { onFinally(); }
            });
        }

        private static string CleanTargetInput(string raw)
        {
            string s = (raw ?? "").Trim();
            if (s.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) s = s.Substring(7);
            else if (s.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) s = s.Substring(8);
            int slash = s.IndexOf('/');
            if (slash > 0) s = s.Substring(0, slash);
            if (s.StartsWith("[", StringComparison.Ordinal))
            {
                int close = s.IndexOf(']');
                if (close > 1) s = s.Substring(1, close - 1);
            }
            else
            {
                int firstCol = s.IndexOf(':');
                int lastCol = s.LastIndexOf(':');
                if (firstCol > 0 && firstCol == lastCol) s = s.Substring(0, firstCol);
            }
            return s.Trim();
        }

        // Resolves domain via OS DNS, and automatically detects & bypasses Clash/Mihomo/Sing-box 198.18.0.0/15 Fake-IP via DoH!
        public static void ResolveDomainSmart(string domain, ProxySpec proxy, IpForensicReport r)
        {
            string localV4 = "", localV6 = "", fakeHit = "";
            try
            {
                IPAddress[] addrs = Dns.GetHostAddresses(domain);
                for (int i = 0; i < addrs.Length; i++)
                {
                    if (addrs[i].AddressFamily == AddressFamily.InterNetwork)
                    {
                        if (IsClashFakeIp(addrs[i]))
                        {
                            if (string.IsNullOrEmpty(fakeHit)) fakeHit = addrs[i].ToString();
                        }
                        else if (string.IsNullOrEmpty(localV4))
                        {
                            localV4 = addrs[i].ToString();
                        }
                    }
                    else if (addrs[i].AddressFamily == AddressFamily.InterNetworkV6 && string.IsNullOrEmpty(localV6))
                    {
                        byte[] b6 = addrs[i].GetAddressBytes();
                        // Clash IPv6 Fake-IP uses fc00::/18
                        if ((b6[0] & 0xFE) == 0xFC)
                        {
                            if (string.IsNullOrEmpty(fakeHit)) fakeHit = addrs[i].ToString();
                        }
                        else
                        {
                            localV6 = addrs[i].ToString();
                        }
                    }
                }
            }
            catch { }

            if (!string.IsNullOrEmpty(localV4))
            {
                r.ResolvedIp = localV4;
                r.ResolvedIpv6 = localV6;
                return;
            }

            // Local DNS returned Fake-IP (198.18.x.x / fc00::) or failed -> Resolve real IP via DoH (AliDNS + Cloudflare)!
            string dohV4 = QueryDohRecord(domain, 1, proxy);
            string dohV6 = QueryDohRecord(domain, 28, proxy);
            if (!string.IsNullOrEmpty(dohV4) || !string.IsNullOrEmpty(dohV6))
            {
                r.ResolvedIp = !string.IsNullOrEmpty(dohV4) ? dohV4 : dohV6;
                r.ResolvedIpv6 = dohV6;
                if (!string.IsNullOrEmpty(fakeHit))
                {
                    r.BypassedFakeIpViaDoh = true;
                    r.FakeIpIntercepted = fakeHit;
                }
                return;
            }

            if (!string.IsNullOrEmpty(localV6)) r.ResolvedIp = localV6;
            else if (!string.IsNullOrEmpty(fakeHit)) r.ResolvedIp = fakeHit;
        }

        private static string QueryDohRecord(string domain, int qType, ProxySpec proxy)
        {
            string[] dohUrls = new string[]
            {
                "https://dns.alidns.com/resolve?name=" + Uri.EscapeDataString(domain) + "&type=" + qType,
                "https://cloudflare-dns.com/dns-query?name=" + Uri.EscapeDataString(domain) + "&type=" + qType
            };
            for (int u = 0; u < dohUrls.Length; u++)
            {
                HttpSimpleResponse resp = ProxyHttp.GetApiWithFallback(dohUrls[u], proxy, 4000);
                if (!resp.Ok || string.IsNullOrEmpty(resp.Body)) continue;
                Dictionary<string, object> root = ParseObj(resp.Body);
                object[] ans = Arr(root, "Answer");
                if (ans == null) continue;
                for (int i = 0; i < ans.Length; i++)
                {
                    Dictionary<string, object> rec = ans[i] as Dictionary<string, object>;
                    if (rec == null) continue;
                    int rt = IntVal(rec, "type", 0);
                    if (rt != qType) continue;
                    string data = Str(rec, "data");
                    IPAddress ip;
                    if (IPAddress.TryParse(data, out ip) && !IsClashFakeIp(ip))
                        return ip.ToString();
                }
            }
            return "";
        }

        public static bool IsClashFakeIp(IPAddress ip)
        {
            if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork) return false;
            byte[] b = ip.GetAddressBytes();
            return b.Length == 4 && b[0] == 198 && (b[1] == 18 || b[1] == 19);
        }

        public static bool IsPrivateOrBogon(IPAddress ip)
        {
            string reason;
            return IsPrivateOrBogon(ip, out reason);
        }

        public static bool IsPrivateOrBogon(IPAddress ip, out string reason)
        {
            reason = "";
            if (ip == null) { reason = "Invalid IP"; return true; }
            if (IPAddress.IsLoopback(ip)) { reason = "Loopback (RFC 1122 / ::1)"; return true; }
            byte[] b = ip.GetAddressBytes();
            if (ip.AddressFamily == AddressFamily.InterNetwork && b.Length == 4)
            {
                if (b[0] == 0) { reason = "0.0.0.0/8 This-Network (RFC 1122)"; return true; }
                if (b[0] == 10) { reason = "10.0.0.0/8 Private LAN (RFC 1918)"; return true; }
                if (b[0] == 127) { reason = "127.0.0.0/8 Loopback"; return true; }
                if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) { reason = "100.64.0.0/10 Carrier-Grade NAT (RFC 6598)"; return true; }
                if (b[0] == 169 && b[1] == 254) { reason = "169.254.0.0/16 Link-Local APIPA (RFC 3927)"; return true; }
                if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) { reason = "172.16.0.0/12 Private LAN (RFC 1918)"; return true; }
                if (b[0] == 192 && b[1] == 0 && b[2] == 2) { reason = "192.0.2.0/24 TEST-NET-1 (RFC 5737)"; return true; }
                if (b[0] == 192 && b[1] == 168) { reason = "192.168.0.0/16 Private LAN (RFC 1918)"; return true; }
                if (b[0] == 198 && (b[1] == 18 || b[1] == 19)) { reason = "198.18.0.0/15 Clash/Sing-box Fake-IP / Benchmark (RFC 2544)"; return true; }
                if (b[0] == 198 && b[1] == 51 && b[2] == 100) { reason = "198.51.100.0/24 TEST-NET-2 (RFC 5737)"; return true; }
                if (b[0] == 203 && b[1] == 0 && b[2] == 113) { reason = "203.0.113.0/24 TEST-NET-3 (RFC 5737)"; return true; }
                if (b[0] >= 224) { reason = b[0] < 240 ? "224.0.0.0/4 Multicast (RFC 5771)" : "240.0.0.0/4 Future Reserved"; return true; }
            }
            else if (ip.AddressFamily == AddressFamily.InterNetworkV6 && b.Length == 16)
            {
                bool allZero = true;
                for (int i = 0; i < 16; i++) if (b[i] != 0) { allZero = false; break; }
                if (allZero) { reason = "::/128 Unspecified IPv6"; return true; }
                if ((b[0] & 0xFE) == 0xFC) { reason = "fc00::/7 Unique Local / TUN Fake-IPv6 (RFC 4193)"; return true; }
                if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) { reason = "fe80::/10 Link-Local IPv6 (RFC 4291)"; return true; }
                if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8) { reason = "2001:db8::/32 Documentation IPv6 (RFC 3849)"; return true; }
                if (b[0] == 0xFF) { reason = "ff00::/8 Multicast IPv6"; return true; }
            }
            return false;
        }

        private static string ResolveOwnExitIp(ProxySpec proxy, IpForensicReport r)
        {
            HttpSimpleResponse cf = ProxyHttp.Get("https://cloudflare.com/cdn-cgi/trace", proxy, 7000, true);
            if (cf.Ok && !string.IsNullOrEmpty(cf.Body))
            {
                string ip = "";
                foreach (string line in cf.Body.Split('\n'))
                {
                    int eq = line.IndexOf('=');
                    if (eq <= 0) continue;
                    string k = line.Substring(0, eq).Trim();
                    string v = line.Substring(eq + 1).Trim();
                    if (k == "ip") ip = v;
                    else if (k == "colo") r.CfColo = v;
                    else if (k == "warp") r.CfWarp = v;
                    else if (k == "tls") r.CfTls = v;
                    else if (k == "http") r.CfHttp = v;
                    else if (k == "loc") r.CfLoc = v;
                }
                IPAddress parsed;
                if (IPAddress.TryParse(ip, out parsed)) return parsed.ToString();
            }

            HttpSimpleResponse ipf = ProxyHttp.Get("https://api4.ipify.org?format=text", proxy, 7000, true);
            if (ipf.Ok && !string.IsNullOrEmpty(ipf.Body))
            {
                IPAddress parsed;
                if (IPAddress.TryParse(ipf.Body.Trim(), out parsed)) return parsed.ToString();
            }

            HttpSimpleResponse ipp = ProxyHttp.Get("https://my.ippure.com/v1/info", proxy, 7000, true);
            if (ipp.Ok)
            {
                Dictionary<string, object> d = ParseObj(ipp.Body);
                string ip = Str(d, "ip");
                IPAddress parsed;
                if (IPAddress.TryParse(ip, out parsed)) return parsed.ToString();
            }
            return "";
        }

        private static void QueryIpQuery(string ip, ProxySpec proxy, IpForensicReport r, object sync)
        {
            HttpSimpleResponse resp = ProxyHttp.GetApiWithFallback("https://api.ipquery.io/" + Uri.EscapeDataString(ip), proxy, 7500);
            if (!resp.Ok) return;
            Dictionary<string, object> root = ParseObj(resp.Body);
            if (root == null) return;

            Dictionary<string, object> isp = Dict(root, "isp");
            Dictionary<string, object> loc = Dict(root, "location");
            Dictionary<string, object> risk = Dict(root, "risk");

            bool isDc = Bool(risk, "is_datacenter");
            bool isVpn = Bool(risk, "is_vpn");
            bool isProxy = Bool(risk, "is_proxy");
            bool isTor = Bool(risk, "is_tor");
            bool isMob = Bool(risk, "is_mobile");
            int rScore = IntVal(risk, "risk_score", -1);

            List<string> fl = new List<string>();
            if (isDc) fl.Add("DC");
            if (isVpn) fl.Add("VPN");
            if (isProxy) fl.Add("Proxy");
            if (isTor) fl.Add("Tor");
            if (isMob) fl.Add("Mobile");
            if (rScore >= 0) fl.Add("Risk:" + rScore);

            lock (sync)
            {
                if (string.IsNullOrEmpty(r.CountryCode)) r.CountryCode = Str(loc, "country_code");
                if (string.IsNullOrEmpty(r.Country)) r.Country = Str(loc, "country");
                if (string.IsNullOrEmpty(r.Region)) r.Region = Str(loc, "state");
                if (string.IsNullOrEmpty(r.City)) r.City = Str(loc, "city");
                if (string.IsNullOrEmpty(r.Postal)) r.Postal = Str(loc, "zipcode");
                if (string.IsNullOrEmpty(r.Timezone)) r.Timezone = Str(loc, "timezone");
                if (string.IsNullOrEmpty(r.Asn)) r.Asn = Str(isp, "asn");
                if (string.IsNullOrEmpty(r.Isp)) r.Isp = Str(isp, "isp");
                if (string.IsNullOrEmpty(r.Org)) r.Org = Str(isp, "org");

                double lat = DblVal(loc, "latitude"), lon = DblVal(loc, "longitude");
                if (string.IsNullOrEmpty(r.Coordinates) && (Math.Abs(lat) > 0.001 || Math.Abs(lon) > 0.001))
                    r.Coordinates = Loc.F("{0:0.0000}, {1:0.0000}", lat, lon);

                if (isDc) r.FlagDatacenter = true;
                if (isVpn) r.FlagVpn = true;
                if (isProxy) r.FlagProxy = true;
                if (isTor) r.FlagTor = true;
                if (isMob) r.FlagMobile = true;
                if (rScore >= 0) r.IpQueryRiskScore = rScore;

                r.GeoCrossCheck.Add(new GeoDbRow
                {
                    Source = "ipquery.io",
                    Ok = true,
                    CountryCode = Str(loc, "country_code"),
                    Country = Str(loc, "country"),
                    Region = Str(loc, "state"),
                    City = Str(loc, "city"),
                    IspOrOrg = Str(isp, "isp"),
                    Flags = fl.Count > 0 ? string.Join(" · ", fl.ToArray()) : "Clean"
                });
            }
        }

        private static void QueryIpApiCom(string ip, ProxySpec proxySpec, IpForensicReport r, object sync)
        {
            string url = "http://ip-api.com/json/" + Uri.EscapeDataString(ip) + "?fields=66846719";
            HttpSimpleResponse resp = ProxyHttp.GetApiWithFallback(url, proxySpec, 7500);
            if (!resp.Ok) return;
            Dictionary<string, object> d = ParseObj(resp.Body);
            if (d == null || Str(d, "status") != "success") return;

            bool hosting = Bool(d, "hosting");
            bool proxy = Bool(d, "proxy");
            bool mobile = Bool(d, "mobile");

            List<string> fl = new List<string>();
            if (hosting) fl.Add("Hosting");
            if (proxy) fl.Add("Proxy");
            if (mobile) fl.Add("Mobile");

            lock (sync)
            {
                r.Continent = Str(d, "continent");
                r.Currency = Str(d, "currency");
                r.AsName = Str(d, "asname");
                if (string.IsNullOrEmpty(r.CountryCode)) r.CountryCode = Str(d, "countryCode");
                if (string.IsNullOrEmpty(r.Country)) r.Country = Str(d, "country");
                if (string.IsNullOrEmpty(r.Region)) r.Region = Str(d, "regionName");
                if (string.IsNullOrEmpty(r.City)) r.City = Str(d, "city");
                if (string.IsNullOrEmpty(r.Postal)) r.Postal = Str(d, "zip");
                if (string.IsNullOrEmpty(r.Timezone)) r.Timezone = Str(d, "timezone");
                if (string.IsNullOrEmpty(r.Isp)) r.Isp = Str(d, "isp");
                if (string.IsNullOrEmpty(r.Org)) r.Org = Str(d, "org");
                if (string.IsNullOrEmpty(r.Asn))
                {
                    string asFull = Str(d, "as");
                    int sp = asFull.IndexOf(' ');
                    r.Asn = sp > 0 ? asFull.Substring(0, sp) : asFull;
                }
                if (string.IsNullOrEmpty(r.ReversePtr)) r.ReversePtr = Str(d, "reverse");
                if (hosting) r.FlagDatacenter = true;
                if (proxy) r.FlagProxy = true;
                if (mobile) r.FlagMobile = true;

                r.GeoCrossCheck.Add(new GeoDbRow
                {
                    Source = "ip-api.com",
                    Ok = true,
                    CountryCode = Str(d, "countryCode"),
                    Country = Str(d, "country"),
                    Region = Str(d, "regionName"),
                    City = Str(d, "city"),
                    IspOrOrg = Str(d, "isp"),
                    Flags = fl.Count > 0 ? string.Join(" · ", fl.ToArray()) : "Clean"
                });
            }
        }

        private static void QueryProxyCheck(string ip, ProxySpec proxy, IpForensicReport r, object sync)
        {
            string url = "https://proxycheck.io/v2/" + Uri.EscapeDataString(ip) + "?vpn=1&asn=1&risk=1";
            HttpSimpleResponse resp = ProxyHttp.GetApiWithFallback(url, proxy, 7500);
            if (!resp.Ok) return;
            Dictionary<string, object> root = ParseObj(resp.Body);
            if (root == null) return;

            // Match exact IP key or fallback to first nested dictionary key (handles normalized IPv6 formatting!)
            Dictionary<string, object> d = Dict(root, ip);
            if (d == null)
            {
                foreach (KeyValuePair<string, object> kv in root)
                {
                    if (!string.Equals(kv.Key, "status", StringComparison.OrdinalIgnoreCase) && kv.Value is Dictionary<string, object>)
                    {
                        d = kv.Value as Dictionary<string, object>;
                        break;
                    }
                }
            }
            if (d == null) return;

            string pFlag = Str(d, "proxy");
            string pType = Str(d, "type");
            int risk = IntVal(d, "risk", -1);
            Dictionary<string, object> devs = Dict(d, "devices");
            int subDevs = IntVal(devs, "subnet", 0);

            List<string> fl = new List<string>();
            if (!string.IsNullOrEmpty(pType)) fl.Add(pType);
            if (string.Equals(pFlag, "yes", StringComparison.OrdinalIgnoreCase)) fl.Add("Proxy/VPN");
            if (risk >= 0) fl.Add("Risk:" + risk);

            lock (sync)
            {
                if (risk >= 0) r.ProxyCheckRiskScore = risk;
                r.ProxyCheckType = pType;
                r.ProxyCheckSubnetDevices = subDevs;
                if (string.Equals(pFlag, "yes", StringComparison.OrdinalIgnoreCase))
                {
                    if (pType.IndexOf("VPN", StringComparison.OrdinalIgnoreCase) >= 0) r.FlagVpn = true;
                    else if (pType.IndexOf("TOR", StringComparison.OrdinalIgnoreCase) >= 0) r.FlagTor = true;
                    else r.FlagProxy = true;
                }
                if (pType.IndexOf("Hosting", StringComparison.OrdinalIgnoreCase) >= 0 || pType.IndexOf("Datacenter", StringComparison.OrdinalIgnoreCase) >= 0)
                    r.FlagDatacenter = true;

                r.GeoCrossCheck.Add(new GeoDbRow
                {
                    Source = "proxycheck.io",
                    Ok = true,
                    CountryCode = Str(d, "isocode"),
                    Country = Str(d, "country"),
                    Region = Str(d, "region"),
                    City = Str(d, "city"),
                    IspOrOrg = Str(d, "provider"),
                    Flags = fl.Count > 0 ? string.Join(" · ", fl.ToArray()) : "Clean"
                });
            }
        }

        private static void QuerySecondaryGeoCrossCheck(string ip, ProxySpec proxy, IpForensicReport r, object sync)
        {
            // 1. freeipapi.com (countryCode, regionName, cityName, asnOrganization, isProxy)
            HttpSimpleResponse fa = ProxyHttp.GetApiWithFallback("https://freeipapi.com/api/json/" + Uri.EscapeDataString(ip), proxy, 6000);
            if (fa.Ok)
            {
                Dictionary<string, object> d = ParseObj(fa.Body);
                if (d != null && !string.IsNullOrEmpty(Str(d, "countryCode")))
                {
                    bool prx = Bool(d, "isProxy");
                    lock (sync)
                    {
                        if (prx) r.FlagProxy = true;
                        if (string.IsNullOrEmpty(r.CountryCode)) r.CountryCode = Str(d, "countryCode");
                        if (string.IsNullOrEmpty(r.Country)) r.Country = Str(d, "countryName");
                        r.GeoCrossCheck.Add(new GeoDbRow
                        {
                            Source = "freeipapi.com",
                            Ok = true,
                            CountryCode = Str(d, "countryCode"),
                            Country = Str(d, "countryName"),
                            Region = Str(d, "regionName"),
                            City = Str(d, "cityName"),
                            IspOrOrg = Str(d, "asnOrganization"),
                            Flags = prx ? "Proxy" : "Clean"
                        });
                    }
                }
            }

            // 2. ipapi.is (handles both keyed nested location/company & unkeyed flat free-tier schema cleanly!)
            HttpSimpleResponse ia = ProxyHttp.GetApiWithFallback("https://api.ipapi.is/?q=" + Uri.EscapeDataString(ip), proxy, 6000);
            if (ia.Ok)
            {
                Dictionary<string, object> d = ParseObj(ia.Body);
                if (d != null && !string.IsNullOrEmpty(Str(d, "ip")))
                {
                    bool dc = Bool(d, "is_datacenter");
                    bool vpn = Bool(d, "is_vpn");
                    bool prx = Bool(d, "is_proxy");
                    bool tor = Bool(d, "is_tor");
                    Dictionary<string, object> locD = Dict(d, "location");
                    string cRaw = locD != null ? Str(locD, "country_code") : Str(d, "country");
                    string city = locD != null ? Str(locD, "city") : Str(d, "city");
                    string reg = locD != null ? Str(locD, "state") : Str(d, "region");
                    Dictionary<string, object> compObj = Dict(d, "company");
                    string comp = compObj != null ? Str(compObj, "name") : Str(d, "company");
                    if (string.IsNullOrEmpty(comp)) comp = Str(d, "asn");

                    List<string> fl = new List<string>();
                    if (dc) fl.Add("DC"); if (vpn) fl.Add("VPN"); if (prx) fl.Add("Proxy"); if (tor) fl.Add("Tor");
                    string asnFlat = Str(d, "asn");
                    if (fl.Count == 0 && !string.IsNullOrEmpty(asnFlat))
                    {
                        int sp = asnFlat.IndexOf(' ');
                        fl.Add(sp > 0 ? asnFlat.Substring(0, sp) : asnFlat);
                    }
                    lock (sync)
                    {
                        if (dc) r.FlagDatacenter = true;
                        if (vpn) r.FlagVpn = true;
                        if (prx) r.FlagProxy = true;
                        if (tor) r.FlagTor = true;
                        r.GeoCrossCheck.Add(new GeoDbRow
                        {
                            Source = "ipapi.is",
                            Ok = true,
                            CountryCode = cRaw,
                            Country = cRaw,
                            Region = reg,
                            City = city,
                            IspOrOrg = comp,
                            Flags = fl.Count > 0 ? string.Join(" · ", fl.ToArray()) : "Verified"
                        });
                    }
                }
            }

            // 3. ipwho.is
            HttpSimpleResponse w = ProxyHttp.GetApiWithFallback("https://ipwho.is/" + Uri.EscapeDataString(ip), proxy, 6000);
            if (w.Ok)
            {
                Dictionary<string, object> d = ParseObj(w.Body);
                if (d != null && Bool(d, "success"))
                {
                    Dictionary<string, object> conn = Dict(d, "connection");
                    lock (sync)
                    {
                        r.GeoCrossCheck.Add(new GeoDbRow
                        {
                            Source = "ipwho.is",
                            Ok = true,
                            CountryCode = Str(d, "country_code"),
                            Country = Str(d, "country"),
                            Region = Str(d, "region"),
                            City = Str(d, "city"),
                            IspOrOrg = Str(conn, "isp"),
                            Flags = Str(d, "type")
                        });
                    }
                }
            }

            // 4. ipinfo.io (Anycast detection!)
            HttpSimpleResponse inf = ProxyHttp.GetApiWithFallback("https://ipinfo.io/" + Uri.EscapeDataString(ip) + "/json", proxy, 6000);
            if (inf.Ok)
            {
                Dictionary<string, object> d = ParseObj(inf.Body);
                if (d != null && !string.IsNullOrEmpty(Str(d, "country")))
                {
                    bool anyc = Bool(d, "anycast");
                    lock (sync)
                    {
                        if (anyc) r.FlagAnycast = true;
                        r.GeoCrossCheck.Add(new GeoDbRow
                        {
                            Source = "ipinfo.io",
                            Ok = true,
                            CountryCode = Str(d, "country"),
                            Country = Str(d, "country"),
                            Region = Str(d, "region"),
                            City = Str(d, "city"),
                            IspOrOrg = Str(d, "org"),
                            Flags = anyc ? "Anycast" : "Unicast"
                        });
                    }
                }
            }

            // 5. api.ip.sb
            HttpSimpleResponse sb = ProxyHttp.GetApiWithFallback("https://api.ip.sb/geoip/" + Uri.EscapeDataString(ip), proxy, 6000);
            if (sb.Ok)
            {
                Dictionary<string, object> d = ParseObj(sb.Body);
                if (d != null && !string.IsNullOrEmpty(Str(d, "country_code")))
                {
                    lock (sync)
                    {
                        r.GeoCrossCheck.Add(new GeoDbRow
                        {
                            Source = "api.ip.sb",
                            Ok = true,
                            CountryCode = Str(d, "country_code"),
                            Country = Str(d, "country"),
                            Region = Str(d, "region"),
                            City = Str(d, "city"),
                            IspOrOrg = Str(d, "isp"),
                            Flags = "AS" + Str(d, "asn")
                        });
                    }
                }
            }
        }

        // Queries official IANA Genesis Block ("Fabrika Çıkışı") + Chronological Allocation History via RIPE Stat!
        private static void QueryIanaGenesisAndHistory(string ip, ProxySpec proxy, IpForensicReport r, object sync)
        {
            IanaGenesisInfo gen = new IanaGenesisInfo();

            HttpSimpleResponse ir = ProxyHttp.GetApiWithFallback("https://stat.ripe.net/data/iana-registry-info/data.json?resource=" + Uri.EscapeDataString(ip), proxy, 6500);
            if (ir.Ok)
            {
                Dictionary<string, object> data = Dict(ParseObj(ir.Body), "data");
                object[] resArr = Arr(data, "resources");
                if (resArr != null && resArr.Length > 0)
                {
                    Dictionary<string, object> r0 = resArr[0] as Dictionary<string, object>;
                    if (r0 != null)
                    {
                        gen.Available = true;
                        gen.Block = Str(r0, "resource");
                        Dictionary<string, object> det = Dict(r0, "details");
                        gen.Designation = det != null ? Str(det, "Designation") : "";
                        if (string.IsNullOrEmpty(gen.Designation)) gen.Designation = Str(r0, "description");
                        gen.AllocationDate = det != null ? Str(det, "Date") : "";
                        gen.WhoisServer = det != null ? Str(det, "WHOIS") : "";
                        gen.Status = det != null ? Str(det, "Status [1]") : "";
                        if (string.IsNullOrEmpty(gen.Status) && det != null) gen.Status = Str(det, "Status");
                    }
                }
            }

            HttpSimpleResponse ah = ProxyHttp.GetApiWithFallback("https://stat.ripe.net/data/allocation-history/data.json?resource=" + Uri.EscapeDataString(ip), proxy, 6500);
            if (ah.Ok)
            {
                Dictionary<string, object> data = Dict(ParseObj(ah.Body), "data");
                Dictionary<string, object> results = Dict(data, "results");
                if (results != null)
                {
                    List<string> steps = new List<string>();
                    foreach (KeyValuePair<string, object> kv in results)
                    {
                        object[] entries = kv.Value as object[];
                        if (entries == null) continue;
                        for (int i = 0; i < entries.Length; i++)
                        {
                            Dictionary<string, object> ent = entries[i] as Dictionary<string, object>;
                            if (ent == null) continue;
                            string st = Str(ent, "status");
                            string resBlk = Str(ent, "resource");
                            string startDt = "";
                            object[] tls = Arr(ent, "timelines");
                            if (tls != null && tls.Length > 0)
                            {
                                Dictionary<string, object> t0 = tls[0] as Dictionary<string, object>;
                                startDt = Str(t0, "starttime");
                                if (startDt.Length >= 10) startDt = startDt.Substring(0, 10);
                            }
                            if (!string.IsNullOrEmpty(st))
                            {
                                string step = kv.Key != st ? (kv.Key + ":" + st) : st;
                                if (!string.IsNullOrEmpty(resBlk) && kv.Key != "IANA") step = resBlk + " " + st;
                                if (!string.IsNullOrEmpty(startDt)) step += " (" + startDt + ")";
                                if (steps.Count < 4) steps.Add(step);
                            }
                        }
                    }
                    if (steps.Count > 0)
                    {
                        gen.Available = true;
                        gen.AllocationChain = string.Join(" → ", steps.ToArray());
                    }
                }
            }

            lock (sync) { r.Genesis = gen; }
        }

        private static void QueryRipeStatSuite(string ip, ProxySpec proxy, IpForensicReport r, object sync)
        {
            RipeBgpInfo bgp = new RipeBgpInfo();
            string asnNum = "";

            // 1. Prefix overview
            HttpSimpleResponse pResp = ProxyHttp.GetApiWithFallback("https://stat.ripe.net/data/prefix-overview/data.json?resource=" + Uri.EscapeDataString(ip), proxy, 7000);
            if (pResp.Ok)
            {
                Dictionary<string, object> data = Dict(ParseObj(pResp.Body), "data");
                if (data != null)
                {
                    bgp.Available = true;
                    bgp.Prefix = Str(data, "resource");
                    bgp.Announced = Bool(data, "announced");
                    Dictionary<string, object> blk = Dict(data, "block");
                    if (blk != null) bgp.IanaBlock = Str(blk, "resource") + " · " + Str(blk, "desc");

                    object[] asns = Arr(data, "asns");
                    if (asns != null && asns.Length > 0)
                    {
                        Dictionary<string, object> a0 = asns[0] as Dictionary<string, object>;
                        if (a0 != null)
                        {
                            asnNum = Str(a0, "asn");
                            bgp.OriginAsn = string.IsNullOrEmpty(asnNum) ? "" : ("AS" + asnNum);
                            bgp.AsnHolder = Str(a0, "holder");
                        }
                    }
                }
            }

            // 2. Routing Status (First-Seen in Global BGP, Global RIS Peer Visibility %, IRR Route Objects!)
            HttpSimpleResponse rsResp = ProxyHttp.GetApiWithFallback("https://stat.ripe.net/data/routing-status/data.json?resource=" + Uri.EscapeDataString(ip), proxy, 7000);
            if (rsResp.Ok)
            {
                Dictionary<string, object> data = Dict(ParseObj(rsResp.Body), "data");
                if (data != null)
                {
                    Dictionary<string, object> fs = Dict(data, "first_seen");
                    if (fs != null)
                    {
                        string fst = Str(fs, "time");
                        if (fst.Length >= 10) bgp.BgpFirstSeen = fst.Substring(0, 10);
                    }
                    Dictionary<string, object> ls = Dict(data, "last_seen");
                    if (ls != null)
                    {
                        string lst = Str(ls, "time");
                        if (lst.Length >= 10) bgp.BgpLastSeen = lst.Substring(0, 10);
                    }
                    Dictionary<string, object> vis = Dict(data, "visibility");
                    if (vis != null)
                    {
                        bool isV6 = ip.IndexOf(':') >= 0;
                        Dictionary<string, object> vp = Dict(vis, isV6 ? "v6" : "v4");
                        if (vp != null)
                        {
                            bgp.RisPeersSeeing = IntVal(vp, "ris_peers_seeing", 0);
                            bgp.RisPeersTotal = IntVal(vp, "total_ris_peers", 0);
                        }
                    }
                    object[] origs = Arr(data, "origins");
                    if (origs != null && origs.Length > 0)
                    {
                        List<string> irrs = new List<string>();
                        for (int i = 0; i < origs.Length; i++)
                        {
                            Dictionary<string, object> oi = origs[i] as Dictionary<string, object>;
                            object[] ros = Arr(oi, "route_objects");
                            if (ros != null)
                            {
                                for (int k = 0; k < ros.Length; k++)
                                {
                                    string ro = Convert.ToString(ros[k]);
                                    if (!string.IsNullOrEmpty(ro) && !irrs.Contains(ro)) irrs.Add(ro);
                                }
                            }
                        }
                        if (irrs.Count > 0) bgp.IrrRegistries = string.Join(", ", irrs.ToArray());
                    }
                }
            }

            // 3. RPKI ROA validation
            if (!string.IsNullOrEmpty(asnNum) && !string.IsNullOrEmpty(bgp.Prefix))
            {
                HttpSimpleResponse rpki = ProxyHttp.GetApiWithFallback("https://stat.ripe.net/data/rpki-validation/data.json?resource=" + Uri.EscapeDataString(asnNum) + "&prefix=" + Uri.EscapeDataString(bgp.Prefix), proxy, 6000);
                if (rpki.Ok)
                {
                    Dictionary<string, object> data = Dict(ParseObj(rpki.Body), "data");
                    if (data != null)
                    {
                        bgp.RpkiStatus = Str(data, "status");
                        object[] roas = Arr(data, "validating_roas");
                        if (roas != null && roas.Length > 0)
                        {
                            Dictionary<string, object> r0 = roas[0] as Dictionary<string, object>;
                            if (r0 != null) bgp.RpkiMaxLength = "/" + Str(r0, "max_length");
                        }
                    }
                }
            }

            // 4. ASN Neighbours
            if (!string.IsNullOrEmpty(asnNum))
            {
                HttpSimpleResponse nb = ProxyHttp.GetApiWithFallback("https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS" + Uri.EscapeDataString(asnNum), proxy, 6500);
                if (nb.Ok)
                {
                    Dictionary<string, object> data = Dict(ParseObj(nb.Body), "data");
                    Dictionary<string, object> cnts = Dict(data, "neighbour_counts");
                    if (cnts != null)
                    {
                        bgp.UpstreamsCount = IntVal(cnts, "left", 0);
                        bgp.DownstreamsCount = IntVal(cnts, "right", 0);
                        bgp.PeersTotalCount = bgp.UpstreamsCount + bgp.DownstreamsCount + IntVal(cnts, "uncertain", 0);
                    }
                    object[] nArr = Arr(data, "neighbours");
                    if (nArr != null)
                    {
                        int added = 0;
                        for (int i = 0; i < nArr.Length && added < 8; i++)
                        {
                            Dictionary<string, object> ni = nArr[i] as Dictionary<string, object>;
                            if (ni == null) continue;
                            string t = Str(ni, "type");
                            if (t == "left" || added < 6)
                            {
                                string badge = (t == "left" ? "UP" : (t == "right" ? "DN" : "PEER")) + ":AS" + Str(ni, "asn");
                                bgp.TopNeighbors.Add(badge);
                                added++;
                            }
                        }
                    }
                }
            }

            // 5. Authoritative RIR & Abuse Contact
            HttpSimpleResponse ab = ProxyHttp.GetApiWithFallback("https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=" + Uri.EscapeDataString(ip), proxy, 6000);
            if (ab.Ok)
            {
                Dictionary<string, object> data = Dict(ParseObj(ab.Body), "data");
                if (data != null)
                {
                    bgp.AuthoritativeRir = Str(data, "authoritative_rir").ToUpperInvariant();
                    object[] contacts = Arr(data, "abuse_contacts");
                    if (contacts != null)
                    {
                        for (int i = 0; i < contacts.Length; i++)
                        {
                            string c = Convert.ToString(contacts[i]);
                            if (!string.IsNullOrEmpty(c)) bgp.AbuseContacts.Add(c);
                        }
                    }
                }
            }

            lock (sync)
            {
                r.Bgp = bgp;
                if (string.IsNullOrEmpty(r.Asn) && !string.IsNullOrEmpty(bgp.OriginAsn)) r.Asn = bgp.OriginAsn;
            }
        }

        // Fuses Official IANA/RIR RDAP + RIPE Stat Authoritative WHOIS so zero registry fields are ever missing!
        private static void QueryRdapAndWhois(string ip, ProxySpec proxy, IpForensicReport r, object sync)
        {
            RdapInfo rd = new RdapInfo();

            // 1. Official RDAP
            HttpSimpleResponse resp = ProxyHttp.GetApiWithFallback("https://rdap.org/ip/" + Uri.EscapeDataString(ip), proxy, 7500);
            if (resp.Ok)
            {
                Dictionary<string, object> root = ParseObj(resp.Body);
                if (root != null)
                {
                    rd.Available = true;
                    rd.NetName = Str(root, "name");
                    rd.Handle = Str(root, "handle");
                    rd.RegisteredCountry = Str(root, "country").ToUpperInvariant();
                    string sAddr = Str(root, "startAddress"), eAddr = Str(root, "endAddress");
                    if (!string.IsNullOrEmpty(sAddr) && !string.IsNullOrEmpty(eAddr))
                        rd.IpRange = sAddr + " - " + eAddr;

                    object[] cidrs = Arr(root, "cidr0_cidrs");
                    if (cidrs != null && cidrs.Length > 0)
                    {
                        Dictionary<string, object> c0 = cidrs[0] as Dictionary<string, object>;
                        if (c0 != null)
                        {
                            string pfx = Str(c0, "v4prefix");
                            if (string.IsNullOrEmpty(pfx)) pfx = Str(c0, "v6prefix");
                            string len = Str(c0, "length");
                            if (!string.IsNullOrEmpty(pfx) && !string.IsNullOrEmpty(len)) rd.Cidr = pfx + "/" + len;
                        }
                    }

                    object[] statusArr = Arr(root, "status");
                    if (statusArr != null && statusArr.Length > 0)
                        rd.Status = Convert.ToString(statusArr[0]);

                    object[] events = Arr(root, "events");
                    if (events != null)
                    {
                        for (int i = 0; i < events.Length; i++)
                        {
                            Dictionary<string, object> ev = events[i] as Dictionary<string, object>;
                            if (ev == null) continue;
                            string act = Str(ev, "eventAction");
                            string dt = Str(ev, "eventDate");
                            if (dt.Length >= 10) dt = dt.Substring(0, 10);
                            if (act == "registration") rd.RegDate = dt;
                            else if (act == "last changed") rd.LastChanged = dt;
                        }
                    }
                    ExtractRdapEntities(Arr(root, "entities"), rd);
                }
            }

            // 2. RIPE Stat Authoritative WHOIS + IRR Enrichment/Fallback (~10ms cached!)
            HttpSimpleResponse wResp = ProxyHttp.GetApiWithFallback("https://stat.ripe.net/data/whois/data.json?resource=" + Uri.EscapeDataString(ip), proxy, 6500);
            if (wResp.Ok)
            {
                Dictionary<string, object> data = Dict(ParseObj(wResp.Body), "data");
                object[] records = Arr(data, "records");
                if (records != null)
                {
                    for (int g = 0; g < records.Length; g++)
                    {
                        object[] kvList = records[g] as object[];
                        if (kvList == null) continue;
                        for (int k = 0; k < kvList.Length; k++)
                        {
                            Dictionary<string, object> item = kvList[k] as Dictionary<string, object>;
                            if (item == null) continue;
                            string key = Str(item, "key").ToLowerInvariant();
                            string val = Str(item, "value");
                            if (string.IsNullOrEmpty(val)) continue;
                            rd.Available = true;

                            if ((key == "netname") && string.IsNullOrEmpty(rd.NetName)) rd.NetName = val;
                            else if ((key == "nethandle" || key == "nic-hdl") && string.IsNullOrEmpty(rd.Handle)) rd.Handle = val;
                            else if ((key == "inetnum" || key == "inet6num" || key == "netrange") && string.IsNullOrEmpty(rd.IpRange)) rd.IpRange = val;
                            else if (key == "cidr" && string.IsNullOrEmpty(rd.Cidr)) rd.Cidr = val;
                            else if (key == "country" && string.IsNullOrEmpty(rd.RegisteredCountry) && val.Length == 2) rd.RegisteredCountry = val.ToUpperInvariant();
                            else if ((key == "status" || key == "nettype") && (string.IsNullOrEmpty(rd.Status) || rd.Status == "active")) rd.Status = val;
                            else if (key == "mnt-by" && string.IsNullOrEmpty(rd.Maintainer)) rd.Maintainer = val;
                            else if ((key == "orgname" || key == "org-name") && string.IsNullOrEmpty(rd.OrgName)) rd.OrgName = val;
                            else if (key == "descr" && string.IsNullOrEmpty(rd.Descr)) rd.Descr = val;
                            else if ((key == "regdate" || key == "created") && string.IsNullOrEmpty(rd.RegDate))
                                rd.RegDate = val.Length >= 10 ? val.Substring(0, 10) : val;
                            else if ((key == "updated" || key == "last-modified") && string.IsNullOrEmpty(rd.LastChanged))
                                rd.LastChanged = val.Length >= 10 ? val.Substring(0, 10) : val;
                            else if ((key == "orgabuseemail" || key == "abuse-mailbox") && string.IsNullOrEmpty(rd.AbuseEmail))
                                rd.AbuseEmail = val;
                        }
                    }
                    if (string.IsNullOrEmpty(rd.OrgName) && !string.IsNullOrEmpty(rd.Descr)) rd.OrgName = rd.Descr;
                }
            }

            lock (sync) { r.Rdap = rd; }
        }

        private static void ExtractRdapEntities(object[] entities, RdapInfo rd)
        {
            if (entities == null) return;
            for (int i = 0; i < entities.Length; i++)
            {
                Dictionary<string, object> ent = entities[i] as Dictionary<string, object>;
                if (ent == null) continue;

                bool isAbuse = false;
                bool isReg = false;
                object[] roles = Arr(ent, "roles");
                if (roles != null)
                {
                    for (int k = 0; k < roles.Length; k++)
                    {
                        string rl = Convert.ToString(roles[k]);
                        if (string.Equals(rl, "abuse", StringComparison.OrdinalIgnoreCase)) isAbuse = true;
                        if (string.Equals(rl, "registrant", StringComparison.OrdinalIgnoreCase)) isReg = true;
                    }
                }
                if (isReg && string.IsNullOrEmpty(rd.Maintainer)) rd.Maintainer = Str(ent, "handle");

                object[] vcard = Arr(ent, "vcardArray");
                if (vcard != null && vcard.Length >= 2)
                {
                    object[] props = vcard[1] as object[];
                    if (props != null)
                    {
                        for (int p = 0; p < props.Length; p++)
                        {
                            object[] item = props[p] as object[];
                            if (item == null || item.Length < 4) continue;
                            string pname = Convert.ToString(item[0]);
                            string pval = Convert.ToString(item[3]);
                            if (pname == "fn" && string.IsNullOrEmpty(rd.OrgName) && !string.IsNullOrEmpty(pval))
                                rd.OrgName = pval;
                            if (pname == "email" && !string.IsNullOrEmpty(pval))
                            {
                                if (isAbuse || string.IsNullOrEmpty(rd.AbuseEmail))
                                    rd.AbuseEmail = pval;
                            }
                        }
                    }
                }
                ExtractRdapEntities(Arr(ent, "entities"), rd);
            }
        }

        private static void QueryShodanInternetDb(string ip, ProxySpec proxy, IpForensicReport r, object sync)
        {
            HttpSimpleResponse resp = ProxyHttp.GetApiWithFallback("https://internetdb.shodan.io/" + Uri.EscapeDataString(ip), proxy, 6500);
            if (!resp.Ok) return;
            Dictionary<string, object> d = ParseObj(resp.Body);
            if (d == null || d.ContainsKey("detail")) return;

            ShodanInfo sh = new ShodanInfo { Available = true };
            object[] ports = Arr(d, "ports");
            if (ports != null)
            {
                for (int i = 0; i < ports.Length; i++)
                {
                    int pv;
                    if (int.TryParse(Convert.ToString(ports[i]), out pv)) sh.OpenPorts.Add(pv);
                }
                sh.OpenPorts.Sort();
            }
            CopyStrArr(Arr(d, "hostnames"), sh.Hostnames, 12);
            CopyStrArr(Arr(d, "tags"), sh.Tags, 12);
            CopyStrArr(Arr(d, "cpes"), sh.Cpes, 12);
            CopyStrArr(Arr(d, "vulns"), sh.Vulns, 20);

            lock (sync)
            {
                r.Shodan = sh;
                for (int i = 0; i < sh.Tags.Count; i++)
                {
                    string t = sh.Tags[i];
                    if (string.Equals(t, "vpn", StringComparison.OrdinalIgnoreCase)) r.FlagVpn = true;
                    else if (string.Equals(t, "cloud", StringComparison.OrdinalIgnoreCase)) r.FlagDatacenter = true;
                    else if (string.Equals(t, "cdn", StringComparison.OrdinalIgnoreCase)) r.FlagAnycast = true;
                }
            }
        }

        // Fast parallel live TCP port + banner probe (catches brand-new VPS SSH/HTTP/RDP services not yet indexed by Shodan!)
        private static void QueryLiveTcpServices(string ip, IpForensicReport r, object sync, Func<bool> isCanceled)
        {
            int n = ProbePorts.Length;
            LiveServiceRow[] found = new LiveServiceRow[n];
            int left = n;
            ManualResetEvent done = new ManualResetEvent(false);

            for (int i = 0; i < n; i++)
            {
                int idx = i;
                int port = ProbePorts[idx];
                string sName = ProbeNames[idx];
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try
                    {
                        if (isCanceled == null || !isCanceled())
                        {
                            bool open;
                            string banner = ProxyHttp.ProbeTcpPortBanner(ip, port, 850, out open);
                            if (open)
                                found[idx] = new LiveServiceRow { Port = port, ServiceName = sName, Banner = banner };
                        }
                    }
                    catch { }
                    finally { if (Interlocked.Decrement(ref left) == 0) SafeSet(done); }
                });
            }

            SafeWaitAndDispose(done, 1800);

            lock (sync)
            {
                r.LiveServices.Clear();
                for (int i = 0; i < n; i++)
                    if (found[i] != null) r.LiveServices.Add(found[i]);
            }
        }

        private static void MergeTlsIntoLiveServices(IpForensicReport r)
        {
            if (r.Tls == null || !r.Tls.Reachable) return;
            for (int i = 0; i < r.LiveServices.Count; i++)
            {
                if (r.LiveServices[i].Port == 443)
                {
                    if (string.IsNullOrEmpty(r.LiveServices[i].Banner))
                        r.LiveServices[i].Banner = !string.IsNullOrEmpty(r.Tls.HttpsServerBanner) ? r.Tls.HttpsServerBanner : r.Tls.Protocol;
                    return;
                }
            }
            r.LiveServices.Add(new LiveServiceRow
            {
                Port = 443,
                ServiceName = "HTTPS",
                Banner = !string.IsNullOrEmpty(r.Tls.HttpsServerBanner) ? r.Tls.HttpsServerBanner : r.Tls.Protocol
            });
            r.LiveServices.Sort(delegate(LiveServiceRow a, LiveServiceRow b) { return a.Port.CompareTo(b.Port); });
        }

        private static void QueryDnsblAndPtr(IPAddress targetAddr, IpForensicReport r, object sync)
        {
            // 1. Reverse DNS (PTR) + Forward-Confirmed rDNS (FCrDNS) — works for both IPv4 & IPv6!
            try
            {
                IPHostEntry he = Dns.GetHostEntry(targetAddr);
                if (he != null && !string.IsNullOrEmpty(he.HostName) && !string.Equals(he.HostName, targetAddr.ToString(), StringComparison.OrdinalIgnoreCase))
                {
                    bool fcr = false;
                    try
                    {
                        IPAddress[] fwd = Dns.GetHostAddresses(he.HostName);
                        for (int i = 0; i < fwd.Length; i++)
                            if (fwd[i].Equals(targetAddr)) { fcr = true; break; }
                    }
                    catch { }
                    lock (sync)
                    {
                        r.ReversePtr = he.HostName;
                        r.ForwardConfirmedRdns = fcr;
                    }
                }
            }
            catch { }

            // 2. Parallel 14-Zone DNSBL query (IPv4 reversed octets OR IPv6 32-nibble reversed hex!)
            bool isV6 = targetAddr.AddressFamily == AddressFamily.InterNetworkV6;
            byte[] b = targetAddr.GetAddressBytes();
            string rev;
            if (!isV6)
            {
                rev = b[3] + "." + b[2] + "." + b[1] + "." + b[0];
            }
            else
            {
                StringBuilder nb = new StringBuilder();
                for (int i = 15; i >= 0; i--)
                {
                    if (nb.Length > 0) nb.Append('.');
                    nb.AppendFormat(CultureInfo.InvariantCulture, "{0:x}.{1:x}", b[i] & 0x0F, (b[i] >> 4) & 0x0F);
                }
                rev = nb.ToString();
            }

            int count = LiveDnsbls.GetLength(0);
            DnsblRow[] results = new DnsblRow[count];
            int left = count;
            ManualResetEvent done = new ManualResetEvent(false);

            for (int i = 0; i < count; i++)
            {
                int idx = i;
                string zone = LiveDnsbls[idx, 0];
                string cat = LiveDnsbls[idx, 1];
                bool v6Capable = LiveDnsbls[idx, 2] == "v6";
                ThreadPool.QueueUserWorkItem(delegate
                {
                    DnsblRow row = new DnsblRow { Zone = zone, Category = cat, Status = "Clean" };
                    if (isV6 && !v6Capable)
                    {
                        row.Status = "IPv4Only";
                    }
                    else
                    {
                        try
                        {
                            IPAddress[] ans = Dns.GetHostAddresses(rev + "." + zone);
                            if (ans != null && ans.Length > 0)
                            {
                                string ret = ans[0].ToString();
                                row.ReturnCode = ret;
                                if (ret == "127.255.255.252" || ret == "127.255.255.254" || ret == "127.255.255.255")
                                    row.Status = "Skipped";
                                else if (ret.StartsWith("127.", StringComparison.Ordinal))
                                    row.Status = "Listed";
                            }
                        }
                        catch
                        {
                            row.Status = "Clean";
                        }
                    }
                    results[idx] = row;
                    if (Interlocked.Decrement(ref left) == 0) SafeSet(done);
                });
            }

            SafeWaitAndDispose(done, 7000);

            lock (sync)
            {
                r.DnsblRows.Clear();
                r.DnsblListedCount = 0;
                r.DnsblCleanCount = 0;
                r.DnsblSkippedCount = 0;
                for (int i = 0; i < count; i++)
                {
                    DnsblRow row = results[i] ?? new DnsblRow { Zone = LiveDnsbls[i, 0], Category = LiveDnsbls[i, 1], Status = "Timeout" };
                    r.DnsblRows.Add(row);
                    if (row.Status == "Listed") r.DnsblListedCount++;
                    else if (row.Status == "Skipped" || row.Status == "IPv4Only") r.DnsblSkippedCount++;
                    else r.DnsblCleanCount++;
                }
            }
        }

        private static void RunIcmpPing(IPAddress targetAddr, IpForensicReport r, object sync, Func<bool> isCanceled)
        {
            List<int> rtts = new List<int>();
            int sent = 4, lastTtl = -1;
            for (int i = 0; i < sent; i++)
            {
                if (isCanceled != null && isCanceled()) break;
                IcmpPingResult p = WinNative.SendIcmp(targetAddr, 128, 1200);
                if (p.Replied)
                {
                    rtts.Add(Math.Max(0, p.RoundtripMs));
                    lastTtl = p.ReplyTtl;
                }
                if (i < sent - 1) Thread.Sleep(80);
            }

            lock (sync)
            {
                r.PingSent = sent;
                r.PingReceived = rtts.Count;
                r.PingTtl = lastTtl;
                if (rtts.Count > 0)
                {
                    int min = int.MaxValue, max = 0, sum = 0;
                    for (int i = 0; i < rtts.Count; i++)
                    {
                        if (rtts[i] < min) min = rtts[i];
                        if (rtts[i] > max) max = rtts[i];
                        sum += rtts[i];
                    }
                    r.PingMinMs = min;
                    r.PingMaxMs = max;
                    r.PingAvgMs = sum / rtts.Count;
                    int jSum = 0;
                    for (int i = 1; i < rtts.Count; i++) jSum += Math.Abs(rtts[i] - rtts[i - 1]);
                    r.PingJitterMs = rtts.Count > 1 ? (jSum / (rtts.Count - 1)) : 0;
                    if (targetAddr.AddressFamily == AddressFamily.InterNetworkV6)
                        r.OsTtlHint = "ICMPv6 Echo";
                    else
                        r.OsTtlHint = lastTtl <= 64 ? "Linux / Unix / CDN" : (lastTtl <= 128 ? "Windows" : "Router / Cisco");
                }
            }
        }

        private static void RunTracerouteWithAsn(IPAddress targetAddr, IpForensicReport r, object sync, Func<bool> isCanceled)
        {
            const int maxHops = 18;
            IcmpPingResult[] raw = new IcmpPingResult[maxHops];
            int left = maxHops;
            ManualResetEvent done = new ManualResetEvent(false);

            for (int i = 0; i < maxHops; i++)
            {
                int idx = i;
                byte ttl = (byte)(i + 1);
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try
                    {
                        if (isCanceled == null || !isCanceled())
                            raw[idx] = WinNative.SendIcmp(targetAddr, ttl, 650);
                        else
                            raw[idx] = new IcmpPingResult { ReplyIp = "*", RoundtripMs = -1 };
                    }
                    catch { raw[idx] = new IcmpPingResult { ReplyIp = "*", RoundtripMs = -1 }; }
                    finally { if (Interlocked.Decrement(ref left) == 0) SafeSet(done); }
                });
            }
            SafeWaitAndDispose(done, 2600);

            List<HopRow> hops = new List<HopRow>();
            int consecutiveTimeouts = 0;
            for (int i = 0; i < maxHops; i++)
            {
                IcmpPingResult res = raw[i];
                HopRow h = new HopRow { Hop = i + 1 };
                if (res.Replied || res.TtlExpired)
                {
                    consecutiveTimeouts = 0;
                    h.Ip = res.ReplyIp;
                    h.RttMs = res.RoundtripMs;
                    hops.Add(h);
                    if (res.Replied || string.Equals(res.ReplyIp, targetAddr.ToString(), StringComparison.OrdinalIgnoreCase))
                        break;
                }
                else
                {
                    h.Ip = "*";
                    h.RttMs = -1;
                    hops.Add(h);
                    consecutiveTimeouts++;
                    if (consecutiveTimeouts >= 4) break;
                }
            }

            List<string> pubIps = new List<string>();
            for (int i = 0; i < hops.Count; i++)
            {
                IPAddress ha;
                if (IPAddress.TryParse(hops[i].Ip, out ha) && !IsPrivateOrBogon(ha) && !pubIps.Contains(hops[i].Ip))
                    pubIps.Add(hops[i].Ip);
            }

            Dictionary<string, string> asnMap = new Dictionary<string, string>();
            int enrichCount = Math.Min(pubIps.Count, 12);
            if (enrichCount > 0)
            {
                int eLeft = enrichCount;
                ManualResetEvent eDone = new ManualResetEvent(false);
                object eSync = new object();
                for (int i = 0; i < enrichCount; i++)
                {
                    string hip = pubIps[i];
                    ThreadPool.QueueUserWorkItem(delegate
                    {
                        try
                        {
                            if (isCanceled == null || !isCanceled())
                            {
                                HttpSimpleResponse hr = ProxyHttp.Get("http://ip-api.com/json/" + Uri.EscapeDataString(hip) + "?fields=status,as,countryCode,city", null, 2500, true);
                                if (hr.Ok)
                                {
                                    Dictionary<string, object> d = ParseObj(hr.Body);
                                    if (d != null && Str(d, "status") == "success")
                                    {
                                        string asTxt = Str(d, "as");
                                        string cc = Str(d, "countryCode");
                                        string city = Str(d, "city");
                                        string tag = asTxt + (string.IsNullOrEmpty(cc) ? "" : (" · " + cc + (string.IsNullOrEmpty(city) ? "" : "/" + city)));
                                        lock (eSync) { asnMap[hip] = tag; }
                                    }
                                }
                            }
                        }
                        catch { }
                        finally { if (Interlocked.Decrement(ref eLeft) == 0) SafeSet(eDone); }
                    });
                }
                SafeWaitAndDispose(eDone, 3200);
            }

            List<string> backbones = new List<string>();
            for (int i = 0; i < hops.Count; i++)
            {
                string hip = hops[i].Ip;
                string info;
                if (asnMap.TryGetValue(hip, out info))
                {
                    hops[i].AsnTag = info;
                    string badge = DetectBackboneBadge(hip, info);
                    hops[i].BackboneBadge = badge;
                    if (!string.IsNullOrEmpty(badge) && !backbones.Contains(badge))
                        backbones.Add(badge);
                }
                else if (hip != "*")
                {
                    IPAddress ha;
                    if (IPAddress.TryParse(hip, out ha) && IsPrivateOrBogon(ha))
                        hops[i].AsnTag = "LAN / Private";
                }
            }

            lock (sync)
            {
                r.Traceroute = hops;
                r.DetectedBackbones = backbones;
            }
        }

        internal static string DetectBackboneBadge(string ip, string asnInfo)
        {
            if (string.IsNullOrEmpty(ip) && string.IsNullOrEmpty(asnInfo)) return "";
            string a = asnInfo ?? "";
            if (ip.StartsWith("59.43.", StringComparison.Ordinal) || a.IndexOf("AS4809", StringComparison.OrdinalIgnoreCase) >= 0) return "CN2 GIA (AS4809)";
            if (a.IndexOf("AS9929", StringComparison.OrdinalIgnoreCase) >= 0) return "CUII (AS9929)";
            if (a.IndexOf("AS58807", StringComparison.OrdinalIgnoreCase) >= 0) return "CMIN2 (AS58807)";
            if (a.IndexOf("AS4134", StringComparison.OrdinalIgnoreCase) >= 0) return "ChinaNet 163 (AS4134)";
            if (a.IndexOf("AS4837", StringComparison.OrdinalIgnoreCase) >= 0) return "China169 (AS4837)";
            if (a.IndexOf("AS58453", StringComparison.OrdinalIgnoreCase) >= 0) return "CMI (AS58453)";
            if (a.IndexOf("AS13335", StringComparison.OrdinalIgnoreCase) >= 0) return "Cloudflare";
            if (a.IndexOf("AS15169", StringComparison.OrdinalIgnoreCase) >= 0) return "Google";
            if (a.IndexOf("AS16509", StringComparison.OrdinalIgnoreCase) >= 0) return "AWS";
            if (a.IndexOf("AS2914", StringComparison.OrdinalIgnoreCase) >= 0) return "NTT";
            if (a.IndexOf("AS1299", StringComparison.OrdinalIgnoreCase) >= 0) return "Arelion/Telia";
            if (a.IndexOf("AS174", StringComparison.OrdinalIgnoreCase) >= 0) return "Cogent";
            if (a.IndexOf("AS6939", StringComparison.OrdinalIgnoreCase) >= 0) return "Hurricane Electric";
            if (a.IndexOf("AS3356", StringComparison.OrdinalIgnoreCase) >= 0) return "Lumen/Level3";
            return "";
        }

        private static void QueryExitIpPureAndIpv6(ProxySpec proxy, IpForensicReport r, object sync)
        {
            HttpSimpleResponse ipp = ProxyHttp.Get("https://my.ippure.com/v1/info", proxy, 7500, true);
            if (ipp.Ok)
            {
                Dictionary<string, object> d = ParseObj(ipp.Body);
                if (d != null && !string.IsNullOrEmpty(Str(d, "ip")))
                {
                    int fs = IntVal(d, "fraudScore", -1);
                    bool res = Bool(d, "isResidential");
                    bool brd = Bool(d, "isBroadcast");
                    lock (sync)
                    {
                        if (fs >= 0) r.IpPureFraudScore = fs;
                        r.IpPureResidential = res;
                        r.IpPureBroadcast = brd;
                        if (brd) r.IsBroadcastIp = true;
                        r.GeoCrossCheck.Add(new GeoDbRow
                        {
                            Source = "my.ippure.com",
                            Ok = true,
                            CountryCode = Str(d, "countryCode"),
                            Country = Str(d, "country"),
                            Region = Str(d, "region"),
                            City = Str(d, "city"),
                            IspOrOrg = Str(d, "asOrganization"),
                            Flags = (res ? "Residential" : "Hosting") + " · " + (brd ? "Broadcast" : "Native") + (fs >= 0 ? (" · Fraud:" + fs) : "")
                        });
                    }
                }
            }

            HttpSimpleResponse v6 = ProxyHttp.Get("https://v6.ident.me", proxy, 3500, true);
            if (v6.Ok && !string.IsNullOrEmpty(v6.Body))
            {
                IPAddress addr6;
                if (IPAddress.TryParse(v6.Body.Trim(), out addr6) && addr6.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    string v6Str = addr6.ToString();
                    string v6Cc = "";
                    HttpSimpleResponse v6Geo = ProxyHttp.Get("https://api.ip.sb/geoip/" + Uri.EscapeDataString(v6Str), null, 3500, true);
                    if (v6Geo.Ok) v6Cc = Str(ParseObj(v6Geo.Body), "country_code");
                    lock (sync)
                    {
                        r.ExitIpv6 = v6Str;
                        r.ResolvedIpv6 = v6Str;
                        if (!string.IsNullOrEmpty(v6Cc) && !string.IsNullOrEmpty(r.CountryCode) &&
                            !string.Equals(v6Cc, r.CountryCode, StringComparison.OrdinalIgnoreCase))
                        {
                            r.Ipv6SplitLeak = true;
                        }
                    }
                }
            }
        }

        private static void RunPlatformUnlockProbes(ProxySpec proxy, IpForensicReport r, object sync, Func<bool> isCanceled)
        {
            string[,] targets = new string[,]
            {
                { "OpenAI / ChatGPT", "https://chatgpt.com/cdn-cgi/trace",          "trace" },
                { "Anthropic Claude", "https://claude.ai/cdn-cgi/trace",            "trace" },
                { "Google Gemini",    "https://gemini.google.com/app",              "gemini" },
                { "Netflix",          "https://www.netflix.com/title/81280792",     "netflix" },
                { "Disney+",          "https://www.disneyplus.com",                 "status200" },
                { "YouTube",          "https://www.youtube.com/red",                "youtube" },
                { "TikTok",           "https://www.tiktok.com/robots.txt",          "status200" },
                { "GitHub API",       "https://api.github.com/zen",                 "status200" },
                { "Reddit",           "https://www.reddit.com/robots.txt",          "status200" },
                { "Cloudflare Edge",  "https://1.1.1.1/cdn-cgi/trace",              "trace" }
            };

            int n = targets.GetLength(0);
            PlatformProbeRow[] rows = new PlatformProbeRow[n];
            int left = n;
            ManualResetEvent ev = new ManualResetEvent(false);

            for (int i = 0; i < n; i++)
            {
                int idx = i;
                string name = targets[idx, 0];
                string url = targets[idx, 1];
                string mode = targets[idx, 2];

                ThreadPool.QueueUserWorkItem(delegate
                {
                    PlatformProbeRow pr = new PlatformProbeRow { Platform = name, Status = "Timeout", LatencyMs = -1 };
                    if (isCanceled == null || !isCanceled())
                    {
                        HttpSimpleResponse resp = ProxyHttp.Get(url, proxy, 6000, mode != "netflix");
                        pr.LatencyMs = resp.ElapsedMs;
                        if (mode == "trace")
                        {
                            if (resp.Ok && resp.Body.IndexOf("loc=", StringComparison.OrdinalIgnoreCase) >= 0)
                            {
                                string loc = ExtractTraceField(resp.Body, "loc");
                                string colo = ExtractTraceField(resp.Body, "colo");
                                bool restricted = (loc == "CN" || loc == "HK" || loc == "RU" || loc == "BY" || loc == "KP" || loc == "IR");
                                pr.Status = restricted ? "Restricted" : "Unlocked";
                                pr.RegionOrDetail = "Region: " + loc + (string.IsNullOrEmpty(colo) ? "" : (" · PoP " + colo));
                            }
                            else
                            {
                                pr.Status = resp.StatusCode == 403 ? "Blocked" : "Timeout";
                                pr.RegionOrDetail = string.IsNullOrEmpty(resp.Error) ? ("HTTP " + resp.StatusCode) : resp.Error;
                            }
                        }
                        else if (mode == "netflix")
                        {
                            if (resp.StatusCode == 200 || (resp.StatusCode >= 300 && resp.StatusCode < 400))
                            {
                                pr.Status = "Unlocked";
                                pr.RegionOrDetail = "Full Library (HTTP " + resp.StatusCode + ")";
                            }
                            else if (resp.StatusCode == 404)
                            {
                                pr.Status = "Originals";
                                pr.RegionOrDetail = "Originals Only (404 on licensed title)";
                            }
                            else if (resp.StatusCode == 403)
                            {
                                pr.Status = "Blocked";
                                pr.RegionOrDetail = "Geo/Proxy Blocked (403)";
                            }
                            else
                            {
                                pr.Status = "Timeout";
                                pr.RegionOrDetail = resp.Error;
                            }
                        }
                        else if (mode == "gemini")
                        {
                            if (resp.Ok && resp.StatusCode < 400)
                            {
                                bool unsupported = resp.Body.IndexOf("isn't currently supported", StringComparison.OrdinalIgnoreCase) >= 0;
                                pr.Status = unsupported ? "Restricted" : "Unlocked";
                                pr.RegionOrDetail = unsupported ? "Unsupported Region" : ("Reachable (HTTP " + resp.StatusCode + ")");
                            }
                            else
                            {
                                pr.Status = resp.StatusCode == 403 ? "Blocked" : "Timeout";
                                pr.RegionOrDetail = string.IsNullOrEmpty(resp.Error) ? ("HTTP " + resp.StatusCode) : resp.Error;
                            }
                        }
                        else
                        {
                            if (resp.Ok && resp.StatusCode < 400)
                            {
                                pr.Status = "Unlocked";
                                pr.RegionOrDetail = "HTTP " + resp.StatusCode;
                            }
                            else
                            {
                                pr.Status = resp.StatusCode == 403 ? "Blocked" : "Timeout";
                                pr.RegionOrDetail = string.IsNullOrEmpty(resp.Error) ? ("HTTP " + resp.StatusCode) : resp.Error;
                            }
                        }
                    }
                    rows[idx] = pr;
                    if (Interlocked.Decrement(ref left) == 0) SafeSet(ev);
                });
            }

            SafeWaitAndDispose(ev, 8500);

            lock (sync)
            {
                r.PlatformProbes.Clear();
                for (int i = 0; i < n; i++)
                    if (rows[i] != null) r.PlatformProbes.Add(rows[i]);
            }
        }

        private static string ExtractTraceField(string body, string key)
        {
            if (string.IsNullOrEmpty(body)) return "";
            foreach (string line in body.Split('\n'))
            {
                int eq = line.IndexOf('=');
                if (eq > 0 && string.Equals(line.Substring(0, eq).Trim(), key, StringComparison.OrdinalIgnoreCase))
                    return line.Substring(eq + 1).Trim();
            }
            return "";
        }

        private static void FinalizeNativeAndLeaks(IpForensicReport r)
        {
            string rirCc = (r.Rdap != null && !string.IsNullOrEmpty(r.Rdap.RegisteredCountry)) ? r.Rdap.RegisteredCountry : "";
            string geoCc = (r.CountryCode ?? "").ToUpperInvariant();

            if (r.IpPureBroadcast == true)
            {
                r.IsBroadcastIp = true;
                r.NativeReason = "IPPure: Broadcast" + (!string.IsNullOrEmpty(rirCc) ? (" · RIR=" + rirCc + " vs Geo=" + geoCc) : "");
            }
            else if (!string.IsNullOrEmpty(rirCc) && !string.IsNullOrEmpty(geoCc) && rirCc != "EU" && rirCc != "AP" && !string.Equals(rirCc, geoCc, StringComparison.OrdinalIgnoreCase))
            {
                r.IsBroadcastIp = true;
                r.NativeReason = "RIR Registered " + rirCc + " ≠ GeoIP " + geoCc;
            }
            else if (!string.IsNullOrEmpty(rirCc) && !string.IsNullOrEmpty(geoCc))
            {
                r.IsBroadcastIp = false;
                r.NativeReason = "RIR " + rirCc + " == GeoIP " + geoCc;
            }
            else if (r.IpPureBroadcast == false)
            {
                r.IsBroadcastIp = false;
                r.NativeReason = "Verified Native via IPPure";
            }

            if (r.IsExitSelfScan && !string.IsNullOrEmpty(r.Timezone))
            {
                string tzLow = r.Timezone.ToLowerInvariant();
                string winLow = (r.WindowsTimezoneId ?? "").ToLowerInvariant();
                if ((tzLow.Contains("america") && !winLow.Contains("america") && !winLow.Contains("eastern") && !winLow.Contains("pacific") && !winLow.Contains("central") && !winLow.Contains("mountain")) ||
                    (tzLow.Contains("tokyo") && !winLow.Contains("tokyo")) ||
                    (tzLow.Contains("singapore") && !winLow.Contains("singapore") && !winLow.Contains("china") && !winLow.Contains("taipei")) ||
                    (tzLow.Contains("london") && !winLow.Contains("gmt") && !winLow.Contains("utc")))
                {
                    r.TimezoneMismatch = true;
                }
            }
        }

        public static IpForensicReport BuildDemoReport()
        {
            IpForensicReport r = new IpForensicReport
            {
                ScannedAtUtc = new DateTime(2026, 11, 30, 10, 15, 0, DateTimeKind.Utc),
                RawInput = "myip",
                ResolvedIp = "104.28.214.42",
                ResolvedIpv6 = "2606:4700:7::a29f:d62a",
                IsExitSelfScan = true,
                ProxyUsed = "socks5://127.0.0.1:7890",
                ScanDurationMs = 1480,
                CountryCode = "JP",
                Country = "Japan",
                Continent = "Asia",
                Region = "Tokyo",
                City = "Tokyo",
                Postal = "100-0001",
                Coordinates = "35.6895, 139.6917",
                Timezone = "Asia/Tokyo",
                Currency = "JPY",
                Asn = "AS13335",
                AsName = "CLOUDFLARENET",
                Isp = "Cloudflare, Inc.",
                Org = "Cloudflare Tokyo Edge",
                FlagDatacenter = true,
                FlagAnycast = true,
                IpPureResidential = false,
                IpPureBroadcast = true,
                IpPureFraudScore = 18,
                IpQueryRiskScore = 15,
                ProxyCheckRiskScore = 12,
                ProxyCheckType = "Hosting",
                ProxyCheckSubnetDevices = 42,
                IsBroadcastIp = true,
                NativeReason = "RIR Registered US ≠ GeoIP JP",
                ReversePtr = "edge-nrt-42.cloudflare.net",
                ForwardConfirmedRdns = true,
                WindowsTimezoneId = "Turkey Standard Time",
                TimezoneMismatch = true,
                CfColo = "NRT",
                CfWarp = "off",
                CfTls = "TLSv1.3",
                CfHttp = "http/2",
                CfLoc = "JP",
                PingSent = 4,
                PingReceived = 4,
                PingMinMs = 38,
                PingAvgMs = 41,
                PingMaxMs = 45,
                PingJitterMs = 2,
                PingTtl = 57,
                OsTtlHint = "Linux / Unix / CDN"
            };
            r.LocalDnsServers.Add("1.1.1.1");
            r.LocalDnsServers.Add("8.8.8.8");

            r.Genesis = new IanaGenesisInfo
            {
                Available = true,
                Block = "104.0.0.0/8",
                Designation = "ARIN",
                AllocationDate = "2011-01",
                Status = "ALLOCATED",
                WhoisServer = "whois.arin.net",
                AllocationChain = "IANA Reserved (2000-02-29) → ARIN (2011-01-24) → 104.16.0.0/12 DIRECT ALLOCATION (2014-03-28)"
            };

            r.GeoCrossCheck.Add(new GeoDbRow { Source = "ipquery.io", Ok = true, CountryCode = "JP", Country = "Japan", Region = "Tokyo", City = "Tokyo", IspOrOrg = "Cloudflare, Inc.", Flags = "DC · Risk:15" });
            r.GeoCrossCheck.Add(new GeoDbRow { Source = "ip-api.com", Ok = true, CountryCode = "JP", Country = "Japan", Region = "Tokyo", City = "Tokyo", IspOrOrg = "Cloudflare, Inc.", Flags = "Hosting" });
            r.GeoCrossCheck.Add(new GeoDbRow { Source = "proxycheck.io", Ok = true, CountryCode = "JP", Country = "Japan", Region = "Tokyo", City = "Tokyo", IspOrOrg = "Cloudflare, Inc.", Flags = "Hosting · Risk:12" });
            r.GeoCrossCheck.Add(new GeoDbRow { Source = "my.ippure.com", Ok = true, CountryCode = "JP", Country = "Japan", Region = "Tokyo", City = "Tokyo", IspOrOrg = "Cloudflare, Inc.", Flags = "Hosting · Broadcast · Fraud:18" });
            r.GeoCrossCheck.Add(new GeoDbRow { Source = "freeipapi.com", Ok = true, CountryCode = "JP", Country = "Japan", Region = "Tokyo", City = "Tokyo", IspOrOrg = "Cloudflare, Inc.", Flags = "Clean" });
            r.GeoCrossCheck.Add(new GeoDbRow { Source = "ipwho.is", Ok = true, CountryCode = "JP", Country = "Japan", Region = "Tokyo", City = "Tokyo", IspOrOrg = "Cloudflare, Inc.", Flags = "IPv4" });
            r.GeoCrossCheck.Add(new GeoDbRow { Source = "ipinfo.io", Ok = true, CountryCode = "JP", Country = "Japan", Region = "Tokyo", City = "Tokyo", IspOrOrg = "AS13335 Cloudflare", Flags = "Anycast" });
            r.GeoCrossCheck.Add(new GeoDbRow { Source = "api.ip.sb", Ok = true, CountryCode = "JP", Country = "Japan", Region = "Tokyo", City = "Tokyo", IspOrOrg = "Cloudflare, Inc.", Flags = "AS13335" });

            r.Bgp = new RipeBgpInfo
            {
                Available = true, Prefix = "104.28.214.0/24", Announced = true, OriginAsn = "AS13335",
                AsnHolder = "CLOUDFLARENET - Cloudflare, Inc.", IanaBlock = "104.0.0.0/8 · ARIN ALLOCATED",
                RpkiStatus = "valid", RpkiMaxLength = "/24", BgpFirstSeen = "2022-04-05", BgpLastSeen = "2026-11-30",
                RisPeersSeeing = 324, RisPeersTotal = 324, IrrRegistries = "ARIN, RADB",
                UpstreamsCount = 14, DownstreamsCount = 128, PeersTotalCount = 1246, AuthoritativeRir = "ARIN"
            };
            r.Bgp.TopNeighbors.Add("UP:AS2914"); r.Bgp.TopNeighbors.Add("UP:AS1299"); r.Bgp.TopNeighbors.Add("UP:AS3356"); r.Bgp.TopNeighbors.Add("UP:AS174");
            r.Bgp.AbuseContacts.Add("abuse@cloudflare.com");

            r.Rdap = new RdapInfo
            {
                Available = true, NetName = "CLOUDFLARENET", Handle = "NET-104-16-0-0-1", IpRange = "104.16.0.0 - 104.31.255.255",
                Cidr = "104.16.0.0/12", RegisteredCountry = "US", Status = "DIRECT ALLOCATION", Maintainer = "CLOUD14-ARIN",
                RegDate = "2014-03-28", LastChanged = "2025-06-11", OrgName = "Cloudflare, Inc.", AbuseEmail = "abuse@cloudflare.com"
            };

            r.Shodan = new ShodanInfo { Available = true };
            r.Shodan.OpenPorts.AddRange(new int[] { 80, 443, 2083, 8443 });
            r.Shodan.Hostnames.Add("edge-nrt-42.cloudflare.net");
            r.Shodan.Tags.Add("cdn"); r.Shodan.Tags.Add("pqc");
            r.Shodan.Cpes.Add("cpe:/a:cloudflare:cloudflare");

            r.LiveServices.Add(new LiveServiceRow { Port = 80, ServiceName = "HTTP", Banner = "cloudflare (HTTP/1.1 301 Moved)" });
            r.LiveServices.Add(new LiveServiceRow { Port = 443, ServiceName = "HTTPS", Banner = "cloudflare" });
            r.LiveServices.Add(new LiveServiceRow { Port = 8080, ServiceName = "HTTP-Alt", Banner = "cloudflare (HTTP/1.1 200 OK)" });
            r.LiveServices.Add(new LiveServiceRow { Port = 8443, ServiceName = "HTTPS-Alt", Banner = "TLS 1.3" });

            for (int i = 0; i < LiveDnsbls.GetLength(0); i++)
            {
                string st = (i == 0 || i == 1) ? "Skipped" : "Clean";
                r.DnsblRows.Add(new DnsblRow { Zone = LiveDnsbls[i, 0], Category = LiveDnsbls[i, 1], Status = st, ReturnCode = st == "Skipped" ? "127.255.255.254" : "" });
                if (st == "Skipped") r.DnsblSkippedCount++; else r.DnsblCleanCount++;
            }

            r.Traceroute.Add(new HopRow { Hop = 1, Ip = "192.168.1.1", RttMs = 1, AsnTag = "LAN / Private" });
            r.Traceroute.Add(new HopRow { Hop = 2, Ip = "59.43.130.14", RttMs = 14, AsnTag = "AS4809 China Telecom Next Carrying Network · CN/Shanghai", BackboneBadge = "CN2 GIA (AS4809)" });
            r.Traceroute.Add(new HopRow { Hop = 3, Ip = "59.43.246.22", RttMs = 34, AsnTag = "AS4809 China Telecom Next Carrying Network · JP/Tokyo", BackboneBadge = "CN2 GIA (AS4809)" });
            r.Traceroute.Add(new HopRow { Hop = 4, Ip = "129.250.4.18", RttMs = 37, AsnTag = "AS2914 NTT America, Inc. · JP/Tokyo", BackboneBadge = "NTT" });
            r.Traceroute.Add(new HopRow { Hop = 5, Ip = "104.28.214.42", RttMs = 41, AsnTag = "AS13335 Cloudflare, Inc. · JP/Tokyo", BackboneBadge = "Cloudflare" });
            r.DetectedBackbones.Add("CN2 GIA (AS4809)"); r.DetectedBackbones.Add("NTT"); r.DetectedBackbones.Add("Cloudflare");

            r.Tls = new TlsCertInfo
            {
                Reachable = true, ChainValid = true, Protocol = "Tls13", Subject = "CN=cloudflare-dns.com",
                Issuer = "CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1", NotBefore = "2026-01-12", NotAfter = "2027-01-11",
                DaysRemaining = 42, SanSummary = "DNS Name=cloudflare-dns.com, DNS Name=*.cloudflare.net", HttpsServerBanner = "cloudflare"
            };

            r.PlatformProbes.Add(new PlatformProbeRow { Platform = "OpenAI / ChatGPT", Status = "Unlocked", RegionOrDetail = "Region: JP · PoP NRT", LatencyMs = 142 });
            r.PlatformProbes.Add(new PlatformProbeRow { Platform = "Anthropic Claude", Status = "Unlocked", RegionOrDetail = "Region: JP · PoP NRT", LatencyMs = 156 });
            r.PlatformProbes.Add(new PlatformProbeRow { Platform = "Google Gemini", Status = "Unlocked", RegionOrDetail = "Reachable (HTTP 200)", LatencyMs = 188 });
            r.PlatformProbes.Add(new PlatformProbeRow { Platform = "Netflix", Status = "Originals", RegionOrDetail = "Originals Only (404 on licensed title)", LatencyMs = 210 });
            r.PlatformProbes.Add(new PlatformProbeRow { Platform = "Disney+", Status = "Unlocked", RegionOrDetail = "HTTP 200", LatencyMs = 192 });
            r.PlatformProbes.Add(new PlatformProbeRow { Platform = "YouTube", Status = "Unlocked", RegionOrDetail = "HTTP 200", LatencyMs = 135 });
            r.PlatformProbes.Add(new PlatformProbeRow { Platform = "TikTok", Status = "Unlocked", RegionOrDetail = "HTTP 200", LatencyMs = 148 });
            r.PlatformProbes.Add(new PlatformProbeRow { Platform = "GitHub API", Status = "Unlocked", RegionOrDetail = "HTTP 200", LatencyMs = 164 });
            r.PlatformProbes.Add(new PlatformProbeRow { Platform = "Reddit", Status = "Unlocked", RegionOrDetail = "HTTP 200", LatencyMs = 175 });
            r.PlatformProbes.Add(new PlatformProbeRow { Platform = "Cloudflare Edge", Status = "Unlocked", RegionOrDetail = "Region: JP · PoP NRT", LatencyMs = 41 });

            r.ComputePacketIdentity();
            r.ComputeTransparentScore();
            return r;
        }

        private static Dictionary<string, object> ParseObj(string json)
        {
            if (string.IsNullOrEmpty(json)) return null;
            try
            {
                JavaScriptSerializer jss = new JavaScriptSerializer { MaxJsonLength = 4194304 };
                return jss.DeserializeObject(json) as Dictionary<string, object>;
            }
            catch { return null; }
        }

        private static Dictionary<string, object> Dict(Dictionary<string, object> d, string key)
        {
            if (d == null || !d.ContainsKey(key)) return null;
            return d[key] as Dictionary<string, object>;
        }

        private static object[] Arr(Dictionary<string, object> d, string key)
        {
            if (d == null || !d.ContainsKey(key)) return null;
            return d[key] as object[];
        }

        private static string Str(Dictionary<string, object> d, string key)
        {
            if (d == null || !d.ContainsKey(key) || d[key] == null) return "";
            return Convert.ToString(d[key], CultureInfo.InvariantCulture).Trim();
        }

        private static bool Bool(Dictionary<string, object> d, string key)
        {
            if (d == null || !d.ContainsKey(key) || d[key] == null) return false;
            try { return Convert.ToBoolean(d[key], CultureInfo.InvariantCulture); }
            catch { return string.Equals(Convert.ToString(d[key]), "true", StringComparison.OrdinalIgnoreCase); }
        }

        private static int IntVal(Dictionary<string, object> d, string key, int defVal)
        {
            if (d == null || !d.ContainsKey(key) || d[key] == null) return defVal;
            int v;
            if (int.TryParse(Convert.ToString(d[key], CultureInfo.InvariantCulture), NumberStyles.Any, CultureInfo.InvariantCulture, out v))
                return v;
            return defVal;
        }

        private static double DblVal(Dictionary<string, object> d, string key)
        {
            if (d == null || !d.ContainsKey(key) || d[key] == null) return 0.0;
            double v;
            if (double.TryParse(Convert.ToString(d[key], CultureInfo.InvariantCulture), NumberStyles.Any, CultureInfo.InvariantCulture, out v))
                return v;
            return 0.0;
        }

        private static void CopyStrArr(object[] arr, List<string> dst, int max)
        {
            if (arr == null) return;
            for (int i = 0; i < arr.Length && dst.Count < max; i++)
            {
                string v = Convert.ToString(arr[i]);
                if (!string.IsNullOrEmpty(v) && !dst.Contains(v)) dst.Add(v);
            }
        }
    }
}
