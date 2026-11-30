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
        private static readonly string[,] LiveDnsbls = new string[,]
        {
            { "zen.spamhaus.org",        "Spamhaus ZEN (SBL/XBL/PBL)" },
            { "cbl.abuseat.org",         "Composite Blocking List" },
            { "bl.spamcop.net",          "SpamCop Abuse" },
            { "b.barracudacentral.org",  "Barracuda Reputation" },
            { "dnsbl-1.uceprotect.net",  "UCEPROTECT Level 1 (IP)" },
            { "dnsbl-2.uceprotect.net",  "UCEPROTECT Level 2 (Net)" },
            { "psbl.surriel.com",        "Passive Spam Block List" },
            { "dnsbl.dronebl.org",       "DroneBL Botnet/Proxy" },
            { "bl.blocklist.de",         "Blocklist.de Attacks" },
            { "all.s5h.net",             "s5h.net Abuse/Proxy" },
            { "bl.0spam.org",            "0spam Main Blocklist" },
            { "spam.dnsbl.anonmails.de", "Anonmails DNSBL" },
            { "ix.dnsbl.manitu.net",     "NiX Spam (Manitu)" },
            { "rbl.interserver.net",     "InterServer RBL" }
        };

        // Resolves target input ("", "myip", IPv4, IPv6, hostname, or URL) and runs ALL forensic checks in parallel!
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
                    try
                    {
                        IPAddress[] addrs = Dns.GetHostAddresses(cleaned);
                        for (int i = 0; i < addrs.Length; i++)
                        {
                            if (addrs[i].AddressFamily == AddressFamily.InterNetwork && string.IsNullOrEmpty(r.ResolvedIp))
                                r.ResolvedIp = addrs[i].ToString();
                            else if (addrs[i].AddressFamily == AddressFamily.InterNetworkV6 && string.IsNullOrEmpty(r.ResolvedIpv6))
                                r.ResolvedIpv6 = addrs[i].ToString();
                        }
                        if (string.IsNullOrEmpty(r.ResolvedIp) && !string.IsNullOrEmpty(r.ResolvedIpv6))
                            r.ResolvedIp = r.ResolvedIpv6;
                    }
                    catch { }
                }
            }

            IPAddress targetAddr;
            if (!IPAddress.TryParse(r.ResolvedIp, out targetAddr))
            {
                r.ScanDurationMs = (int)totalSw.ElapsedMilliseconds;
                return r;
            }

            if (IsPrivateOrBogon(targetAddr))
            {
                r.FlagBogon = true;
                r.Isp = "Private / Reserved / Bogon Space";
                r.Country = "Local Network";
                r.CountryCode = "--";
                r.NativeReason = "RFC 1918 / Loopback / Reserved IP";
                r.ComputeTransparentScore();
                r.ScanDurationMs = (int)totalSw.ElapsedMilliseconds;
                return r;
            }

            if (isCanceled != null && isCanceled()) return r;

            // Launch parallel forensic intelligence stages!
            object sync = new object();
            int totalTasks = 10 + (r.IsExitSelfScan ? 2 : 0) + (includeTrace ? 1 : 0);
            int doneTasks = 0;
            ManualResetEvent allDone = new ManualResetEvent(false);

            Action markDone = delegate
            {
                int d = Interlocked.Increment(ref doneTasks);
                int pct = Math.Min(94, 10 + (d * 82) / Math.Max(1, totalTasks));
                if (onProgress != null) onProgress(Loc.F("Forensic probes {0}/{1}...", d, totalTasks), pct);
                if (d >= totalTasks) allDone.Set();
            };

            // 1. ipquery.io (real risk_score + VPN/Proxy/Tor/DC/Mobile + geo)
            QueueWork(delegate { QueryIpQuery(r.ResolvedIp, proxy, r, sync); }, markDone);
            // 2. ip-api.com (24 fields: hosting, proxy, mobile, reverse, asname, offset, currency)
            QueueWork(delegate { QueryIpApiCom(r.ResolvedIp, proxy, r, sync); }, markDone);
            // 3. proxycheck.io (independent VPN/risk/type/subnet devices)
            QueueWork(delegate { QueryProxyCheck(r.ResolvedIp, proxy, r, sync); }, markDone);
            // 4. ipapi.is + ipwho.is + ipinfo.io + ip.sb cross-check
            QueueWork(delegate { QuerySecondaryGeoCrossCheck(r.ResolvedIp, proxy, r, sync); }, markDone);
            // 5. Official RIPE Stat BGP suite (prefix-overview + rpki-validation + asn-neighbours + abuse)
            QueueWork(delegate { QueryRipeStatSuite(r.ResolvedIp, proxy, r, sync); }, markDone);
            // 6. Official IANA/RIR RDAP (NetName, Range, RIR Registered Country, Dates, Abuse)
            QueueWork(delegate { QueryRdap(r.ResolvedIp, proxy, r, sync); }, markDone);
            // 7. Shodan InternetDB (Open Ports, Hostnames, Tags, CPEs, CVEs!)
            QueueWork(delegate { QueryShodanInternetDb(r.ResolvedIp, proxy, r, sync); }, markDone);
            // 8. 14 Live DNSBL Blacklists + PTR & Forward-Confirmed rDNS (FCrDNS)
            QueueWork(delegate { QueryDnsblAndPtr(targetAddr, r, sync); }, markDone);
            // 9. Native Win32 ICMP Ping (4 probes: Min/Avg/Max/Jitter/Loss/TTL/OS Hint)
            QueueWork(delegate { RunIcmpPing(targetAddr, r, sync, isCanceled); }, markDone);
            // 10. Live TCP :443 TLS/SSL Certificate Inspection
            QueueWork(delegate
            {
                TlsCertInfo tls = ProxyHttp.InspectTls443(r.ResolvedIp, sniHost, 4500);
                lock (sync) { r.Tls = tls; }
            }, markDone);

            // 11. Hop-by-Hop Win32 Traceroute + Backbone ASN Tagging (CN2 GIA / AS9929 / CMIN2 / 163 / 4837...)
            if (includeTrace)
            {
                QueueWork(delegate { RunTracerouteWithAsn(targetAddr, r, sync, isCanceled); }, markDone);
            }

            // 12 & 13. Exit / Proxy Probes: IPPure + Cloudflare Trace + IPv6 Split-Tunnel + AI & Streaming Unlocks!
            if (r.IsExitSelfScan)
            {
                QueueWork(delegate { QueryExitIpPureAndIpv6(proxy, r, sync); }, markDone);
                QueueWork(delegate { RunPlatformUnlockProbes(proxy, r, sync, isCanceled); }, markDone);
            }

            // Wait up to 22s (cancellation responsive)
            int waited = 0;
            while (!allDone.WaitOne(150))
            {
                waited += 150;
                if (waited >= 22000 || (isCanceled != null && isCanceled())) break;
            }
            allDone.Dispose();

            // Post-processing: Native vs Broadcast determination, Timezone Mismatch, Transparent Composite Score!
            lock (sync)
            {
                FinalizeNativeAndLeaks(r);
                r.ComputeTransparentScore();
                r.ScanDurationMs = (int)totalSw.ElapsedMilliseconds;
            }
            if (onProgress != null) onProgress("Forensic analysis complete.", 100);
            return r;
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
            // Strip port for IPv4 or domain (preserve bare IPv6 with multiple colons)
            if (s.StartsWith("["))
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

        public static bool IsPrivateOrBogon(IPAddress ip)
        {
            if (ip == null) return true;
            if (IPAddress.IsLoopback(ip)) return true;
            byte[] b = ip.GetAddressBytes();
            if (ip.AddressFamily == AddressFamily.InterNetwork && b.Length == 4)
            {
                if (b[0] == 0 || b[0] == 10 || b[0] == 127) return true;
                if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true; // CGNAT 100.64.0.0/10
                if (b[0] == 169 && b[1] == 254) return true;
                if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
                if (b[0] == 192 && b[1] == 168) return true;
                if (b[0] >= 224) return true;
            }
            else if (ip.AddressFamily == AddressFamily.InterNetworkV6 && b.Length == 16)
            {
                if ((b[0] & 0xFE) == 0xFC) return true; // ULA fc00::/7
                if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true; // link-local
            }
            return false;
        }

        private static string ResolveOwnExitIp(ProxySpec proxy, IpForensicReport r)
        {
            // 1. Try Cloudflare /cdn-cgi/trace first (gives exit IP + colo + warp + tls + http in 1 call!)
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

            // 2. Fallback to api4.ipify.org
            HttpSimpleResponse ipf = ProxyHttp.Get("https://api4.ipify.org?format=text", proxy, 7000, true);
            if (ipf.Ok && !string.IsNullOrEmpty(ipf.Body))
            {
                IPAddress parsed;
                if (IPAddress.TryParse(ipf.Body.Trim(), out parsed)) return parsed.ToString();
            }

            // 3. Fallback to my.ippure.com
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
            Dictionary<string, object> d = Dict(root, ip);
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
            // ipapi.is (datacenter/vpn/proxy/tor/abuser/company)
            HttpSimpleResponse ia = ProxyHttp.GetApiWithFallback("https://api.ipapi.is/?q=" + Uri.EscapeDataString(ip), proxy, 6500);
            if (ia.Ok)
            {
                Dictionary<string, object> d = ParseObj(ia.Body);
                if (d != null && !string.IsNullOrEmpty(Str(d, "ip")))
                {
                    bool dc = Bool(d, "is_datacenter");
                    bool vpn = Bool(d, "is_vpn");
                    bool prx = Bool(d, "is_proxy");
                    bool tor = Bool(d, "is_tor");
                    bool mob = Bool(d, "is_mobile");
                    Dictionary<string, object> locD = Dict(d, "location");
                    string cc = locD != null ? Str(locD, "country_code") : Str(d, "country");
                    string city = locD != null ? Str(locD, "city") : Str(d, "city");
                    string reg = locD != null ? Str(locD, "state") : Str(d, "region");
                    Dictionary<string, object> compObj = Dict(d, "company");
                    string comp = compObj != null ? Str(compObj, "name") : Str(d, "company");
                    List<string> fl = new List<string>();
                    if (dc) fl.Add("DC"); if (vpn) fl.Add("VPN"); if (prx) fl.Add("Proxy"); if (tor) fl.Add("Tor");
                    lock (sync)
                    {
                        if (dc) r.FlagDatacenter = true;
                        if (vpn) r.FlagVpn = true;
                        if (prx) r.FlagProxy = true;
                        if (tor) r.FlagTor = true;
                        if (mob) r.FlagMobile = true;
                        r.GeoCrossCheck.Add(new GeoDbRow
                        {
                            Source = "ipapi.is",
                            Ok = true,
                            CountryCode = cc,
                            Country = cc,
                            Region = reg,
                            City = city,
                            IspOrOrg = comp,
                            Flags = fl.Count > 0 ? string.Join(" · ", fl.ToArray()) : "Verified"
                        });
                    }
                }
            }

            // ipwho.is
            HttpSimpleResponse w = ProxyHttp.GetApiWithFallback("https://ipwho.is/" + Uri.EscapeDataString(ip), proxy, 6500);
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

            // ipinfo.io
            HttpSimpleResponse inf = ProxyHttp.GetApiWithFallback("https://ipinfo.io/" + Uri.EscapeDataString(ip) + "/json", proxy, 6500);
            if (inf.Ok)
            {
                Dictionary<string, object> d = ParseObj(inf.Body);
                if (d != null && !string.IsNullOrEmpty(Str(d, "country")))
                {
                    lock (sync)
                    {
                        r.GeoCrossCheck.Add(new GeoDbRow
                        {
                            Source = "ipinfo.io",
                            Ok = true,
                            CountryCode = Str(d, "country"),
                            Country = Str(d, "country"),
                            Region = Str(d, "region"),
                            City = Str(d, "city"),
                            IspOrOrg = Str(d, "org"),
                            Flags = Bool(d, "anycast") ? "Anycast" : "Standard"
                        });
                    }
                }
            }

            // api.ip.sb
            HttpSimpleResponse sb = ProxyHttp.GetApiWithFallback("https://api.ip.sb/geoip/" + Uri.EscapeDataString(ip), proxy, 6500);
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

        private static void QueryRipeStatSuite(string ip, ProxySpec proxy, IpForensicReport r, object sync)
        {
            RipeBgpInfo bgp = new RipeBgpInfo();
            string asnNum = "";

            // 1. Prefix overview
            HttpSimpleResponse pResp = ProxyHttp.GetApiWithFallback("https://stat.ripe.net/data/prefix-overview/data.json?resource=" + Uri.EscapeDataString(ip), proxy, 7500);
            if (pResp.Ok)
            {
                Dictionary<string, object> root = ParseObj(pResp.Body);
                Dictionary<string, object> data = Dict(root, "data");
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

            // 2. RPKI ROA validation
            if (!string.IsNullOrEmpty(asnNum) && !string.IsNullOrEmpty(bgp.Prefix))
            {
                HttpSimpleResponse rpki = ProxyHttp.GetApiWithFallback("https://stat.ripe.net/data/rpki-validation/data.json?resource=" + Uri.EscapeDataString(asnNum) + "&prefix=" + Uri.EscapeDataString(bgp.Prefix), proxy, 6500);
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

            // 3. ASN Neighbours (Upstreams / Downstreams / Total Peers)
            if (!string.IsNullOrEmpty(asnNum))
            {
                HttpSimpleResponse nb = ProxyHttp.GetApiWithFallback("https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS" + Uri.EscapeDataString(asnNum), proxy, 7000);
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

            // 4. Authoritative RIR & Abuse Contact
            HttpSimpleResponse ab = ProxyHttp.GetApiWithFallback("https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=" + Uri.EscapeDataString(ip), proxy, 6500);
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

        private static void QueryRdap(string ip, ProxySpec proxy, IpForensicReport r, object sync)
        {
            HttpSimpleResponse resp = ProxyHttp.GetApiWithFallback("https://rdap.org/ip/" + Uri.EscapeDataString(ip), proxy, 9000);
            if (!resp.Ok) return;
            Dictionary<string, object> root = ParseObj(resp.Body);
            if (root == null) return;

            RdapInfo rd = new RdapInfo();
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
                object[] roles = Arr(ent, "roles");
                if (roles != null)
                {
                    for (int k = 0; k < roles.Length; k++)
                        if (string.Equals(Convert.ToString(roles[k]), "abuse", StringComparison.OrdinalIgnoreCase)) isAbuse = true;
                }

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
                }
            }
        }

        private static void QueryDnsblAndPtr(IPAddress targetAddr, IpForensicReport r, object sync)
        {
            // 1. Reverse DNS (PTR) + Forward-Confirmed rDNS (FCrDNS)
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

            // 2. Parallel 14-Zone DNSBL query (IPv4 standard reversed octets)
            if (targetAddr.AddressFamily != AddressFamily.InterNetwork) return;
            byte[] b = targetAddr.GetAddressBytes();
            string rev = b[3] + "." + b[2] + "." + b[1] + "." + b[0];

            int count = LiveDnsbls.GetLength(0);
            DnsblRow[] results = new DnsblRow[count];
            int left = count;
            ManualResetEvent done = new ManualResetEvent(false);

            for (int i = 0; i < count; i++)
            {
                int idx = i;
                string zone = LiveDnsbls[idx, 0];
                string cat = LiveDnsbls[idx, 1];
                ThreadPool.QueueUserWorkItem(delegate
                {
                    DnsblRow row = new DnsblRow { Zone = zone, Category = cat, Status = "Clean" };
                    try
                    {
                        IPAddress[] ans = Dns.GetHostAddresses(rev + "." + zone);
                        if (ans != null && ans.Length > 0)
                        {
                            string ret = ans[0].ToString();
                            row.ReturnCode = ret;
                            // CRITICAL: Spamhaus 127.255.255.252/254/255 means Public Open Resolver Blocked — NOT LISTED!
                            if (ret == "127.255.255.252" || ret == "127.255.255.254" || ret == "127.255.255.255")
                            {
                                row.Status = "Skipped";
                            }
                            else if (ret.StartsWith("127.", StringComparison.Ordinal))
                            {
                                row.Status = "Listed";
                            }
                        }
                    }
                    catch (SocketException)
                    {
                        row.Status = "Clean"; // NXDOMAIN = Clean!
                    }
                    catch
                    {
                        row.Status = "Clean";
                    }
                    results[idx] = row;
                    if (Interlocked.Decrement(ref left) == 0) done.Set();
                });
            }

            done.WaitOne(7000);
            done.Dispose();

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
                    else if (row.Status == "Skipped") r.DnsblSkippedCount++;
                    else r.DnsblCleanCount++;
                }
            }
        }

        private static void RunIcmpPing(IPAddress targetAddr, IpForensicReport r, object sync, Func<bool> isCanceled)
        {
            if (targetAddr.AddressFamily != AddressFamily.InterNetwork) return;
            List<int> rtts = new List<int>();
            int sent = 4, lastTtl = -1;
            for (int i = 0; i < sent; i++)
            {
                if (isCanceled != null && isCanceled()) break;
                IcmpPingResult p = WinNative.SendIcmpV4(targetAddr, 128, 1200);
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
                    r.OsTtlHint = lastTtl <= 64 ? "Linux / Unix / CDN" : (lastTtl <= 128 ? "Windows" : "Router / Cisco");
                }
            }
        }

        private static void RunTracerouteWithAsn(IPAddress targetAddr, IpForensicReport r, object sync, Func<bool> isCanceled)
        {
            if (targetAddr.AddressFamily != AddressFamily.InterNetwork) return;
            const int maxHops = 18;
            IcmpPingResult[] raw = new IcmpPingResult[maxHops];
            int left = maxHops;
            ManualResetEvent done = new ManualResetEvent(false);

            // Fire all 18 TTL probes concurrently for ~1s traceroute instead of 15s sequential!
            for (int i = 0; i < maxHops; i++)
            {
                int idx = i;
                byte ttl = (byte)(i + 1);
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try
                    {
                        if (isCanceled == null || !isCanceled())
                            raw[idx] = WinNative.SendIcmpV4(targetAddr, ttl, 650);
                        else
                            raw[idx] = new IcmpPingResult { ReplyIp = "*", RoundtripMs = -1 };
                    }
                    catch { raw[idx] = new IcmpPingResult { ReplyIp = "*", RoundtripMs = -1 }; }
                    finally { if (Interlocked.Decrement(ref left) == 0) done.Set(); }
                });
            }
            done.WaitOne(2600);
            done.Dispose();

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

            // Enrich all public hop IPs in PARALLEL (~300ms total!)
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
                        finally { if (Interlocked.Decrement(ref eLeft) == 0) eDone.Set(); }
                    });
                }
                eDone.WaitOne(3200);
                eDone.Dispose();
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
            // 1. IPPure purity API (fraudScore, isResidential, isBroadcast)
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

            // 2. IPv6 Exit & Split-Tunnel Leak check (compares IPv6 exit country against IPv4 exit country!)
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
            // Clean HTTP reachability / region-code checks (zero CAPTCHA bypass!)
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
                        else if (mode == "youtube")
                        {
                            if (resp.Ok)
                            {
                                pr.Status = "Unlocked";
                                pr.RegionOrDetail = "HTTP " + resp.StatusCode;
                            }
                            else
                            {
                                pr.Status = resp.StatusCode == 403 ? "Blocked" : "Timeout";
                                pr.RegionOrDetail = resp.Error;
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
                    if (Interlocked.Decrement(ref left) == 0) ev.Set();
                });
            }

            ev.WaitOne(8500);
            ev.Dispose();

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
            // Native IP vs Broadcast IP determination:
            // Compare official RDAP RIR Registered Country vs Consensus GeoIP Country (plus IPPure isBroadcast!)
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

            // Timezone Mismatch check (for self/proxy exit)
            if (r.IsExitSelfScan && !string.IsNullOrEmpty(r.Timezone))
            {
                // Heuristic check: compare UTC offset difference if available or region hint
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

        // Deterministic rich Demo report for screenshots & automated layout testing!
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
                ScanDurationMs = 1420,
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
                FlagVpn = false,
                FlagProxy = false,
                FlagTor = false,
                FlagMobile = false,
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

            r.GeoCrossCheck.Add(new GeoDbRow { Source = "ipquery.io", Ok = true, CountryCode = "JP", Country = "Japan", Region = "Tokyo", City = "Tokyo", IspOrOrg = "Cloudflare, Inc.", Flags = "DC · Risk:15" });
            r.GeoCrossCheck.Add(new GeoDbRow { Source = "ip-api.com", Ok = true, CountryCode = "JP", Country = "Japan", Region = "Tokyo", City = "Tokyo", IspOrOrg = "Cloudflare, Inc.", Flags = "Hosting" });
            r.GeoCrossCheck.Add(new GeoDbRow { Source = "proxycheck.io", Ok = true, CountryCode = "JP", Country = "Japan", Region = "Tokyo", City = "Tokyo", IspOrOrg = "Cloudflare, Inc.", Flags = "Hosting · Risk:12" });
            r.GeoCrossCheck.Add(new GeoDbRow { Source = "my.ippure.com", Ok = true, CountryCode = "JP", Country = "Japan", Region = "Tokyo", City = "Tokyo", IspOrOrg = "Cloudflare, Inc.", Flags = "Hosting · Broadcast · Fraud:18" });
            r.GeoCrossCheck.Add(new GeoDbRow { Source = "ipwho.is", Ok = true, CountryCode = "JP", Country = "Japan", Region = "Tokyo", City = "Tokyo", IspOrOrg = "Cloudflare, Inc.", Flags = "IPv4" });
            r.GeoCrossCheck.Add(new GeoDbRow { Source = "ipinfo.io", Ok = true, CountryCode = "JP", Country = "Japan", Region = "Tokyo", City = "Tokyo", IspOrOrg = "AS13335 Cloudflare", Flags = "Anycast" });
            r.GeoCrossCheck.Add(new GeoDbRow { Source = "ipapi.is", Ok = true, CountryCode = "JP", Country = "Japan", Region = "Tokyo", City = "Tokyo", IspOrOrg = "Cloudflare, Inc.", Flags = "DC · Verified" });

            r.Bgp = new RipeBgpInfo
            {
                Available = true, Prefix = "104.28.214.0/24", Announced = true, OriginAsn = "AS13335",
                AsnHolder = "CLOUDFLARENET - Cloudflare, Inc.", IanaBlock = "104.0.0.0/8 · ARIN ALLOCATED",
                RpkiStatus = "valid", RpkiMaxLength = "/24", UpstreamsCount = 14, DownstreamsCount = 128,
                PeersTotalCount = 1246, AuthoritativeRir = "ARIN"
            };
            r.Bgp.TopNeighbors.Add("UP:AS2914"); r.Bgp.TopNeighbors.Add("UP:AS1299"); r.Bgp.TopNeighbors.Add("UP:AS3356"); r.Bgp.TopNeighbors.Add("UP:AS174");
            r.Bgp.AbuseContacts.Add("abuse@cloudflare.com");

            r.Rdap = new RdapInfo
            {
                Available = true, NetName = "CLOUDFLARENET", Handle = "NET-104-16-0-0-1", IpRange = "104.16.0.0 - 104.31.255.255",
                Cidr = "104.16.0.0/12", RegisteredCountry = "US", Status = "active", RegDate = "2014-03-28", LastChanged = "2025-06-11",
                OrgName = "Cloudflare, Inc.", AbuseEmail = "abuse@cloudflare.com"
            };

            r.Shodan = new ShodanInfo { Available = true };
            r.Shodan.OpenPorts.AddRange(new int[] { 80, 443, 2083, 8443 });
            r.Shodan.Hostnames.Add("edge-nrt-42.cloudflare.net");
            r.Shodan.Tags.Add("cdn"); r.Shodan.Tags.Add("pqc");
            r.Shodan.Cpes.Add("cpe:/a:cloudflare:cloudflare");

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
                DaysRemaining = 42, SanSummary = "DNS Name=cloudflare-dns.com, DNS Name=*.cloudflare.net"
            };

            r.PlatformProbes.Add(new PlatformProbeRow { Platform = "OpenAI / ChatGPT", Status = "Unlocked", RegionOrDetail = "Region: JP · PoP NRT", LatencyMs = 142 });
            r.PlatformProbes.Add(new PlatformProbeRow { Platform = "Anthropic Claude", Status = "Unlocked", RegionOrDetail = "Region: JP · PoP NRT", LatencyMs = 156 });
            r.PlatformProbes.Add(new PlatformProbeRow { Platform = "Google Gemini", Status = "Unlocked", RegionOrDetail = "Reachable (HTTP 200)", LatencyMs = 188 });
            r.PlatformProbes.Add(new PlatformProbeRow { Platform = "GitHub API", Status = "Unlocked", RegionOrDetail = "HTTP 200", LatencyMs = 164 });
            r.PlatformProbes.Add(new PlatformProbeRow { Platform = "YouTube", Status = "Unlocked", RegionOrDetail = "HTTP 200", LatencyMs = 135 });
            r.PlatformProbes.Add(new PlatformProbeRow { Platform = "Netflix", Status = "Originals", RegionOrDetail = "Originals Only (404 on licensed title)", LatencyMs = 210 });
            r.PlatformProbes.Add(new PlatformProbeRow { Platform = "Disney+", Status = "Unlocked", RegionOrDetail = "HTTP 200", LatencyMs = 192 });
            r.PlatformProbes.Add(new PlatformProbeRow { Platform = "TikTok", Status = "Unlocked", RegionOrDetail = "HTTP 200", LatencyMs = 148 });
            r.PlatformProbes.Add(new PlatformProbeRow { Platform = "Reddit", Status = "Unlocked", RegionOrDetail = "HTTP 200", LatencyMs = 175 });
            r.PlatformProbes.Add(new PlatformProbeRow { Platform = "Cloudflare Edge", Status = "Unlocked", RegionOrDetail = "Region: JP · PoP NRT", LatencyMs = 41 });

            r.ComputeTransparentScore();
            return r;
        }

        // JSON safe parsing helpers (inbox System.Web.Script.Serialization)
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
