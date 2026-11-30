using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace IPLens
{
    internal sealed class ProxySpec
    {
        public string Scheme = ""; // "http" or "socks5"
        public string Host = "";
        public int Port;
        public string Username = "";
        public string Password = "";

        public bool IsValid { get { return !string.IsNullOrEmpty(Host) && Port > 0 && Port <= 65535; } }
        public bool IsSocks5 { get { return string.Equals(Scheme, "socks5", StringComparison.OrdinalIgnoreCase) || string.Equals(Scheme, "socks5h", StringComparison.OrdinalIgnoreCase); } }

        public string DisplayLabel()
        {
            if (!IsValid) return "";
            string h = Host.IndexOf(':') >= 0 && !Host.StartsWith("[", StringComparison.Ordinal) ? ("[" + Host + "]") : Host;
            return (IsSocks5 ? "socks5://" : "http://") + h + ":" + Port;
        }

        // Accepts: "socks5://127.0.0.1:7890", "socks5://[::1]:7890", "http://user:pass@1.2.3.4:8080", "127.0.0.1:7890"
        public static ProxySpec Parse(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return null;
            string s = raw.Trim();
            if (s.Length == 0) return null;
            if (s.IndexOf("://", StringComparison.Ordinal) < 0)
                s = "http://" + s;

            Uri u;
            if (!Uri.TryCreate(s, UriKind.Absolute, out u)) return null;
            string sch = (u.Scheme ?? "").ToLowerInvariant();
            if (sch != "http" && sch != "https" && sch != "socks5" && sch != "socks5h") return null;
            if (string.IsNullOrEmpty(u.Host) || u.Port <= 0 || u.Port > 65535) return null;

            string hostClean = u.Host;
            if (hostClean.StartsWith("[", StringComparison.Ordinal) && hostClean.EndsWith("]", StringComparison.Ordinal) && hostClean.Length > 2)
                hostClean = hostClean.Substring(1, hostClean.Length - 2);
            IPAddress ipNorm;
            if (IPAddress.TryParse(hostClean, out ipNorm))
                hostClean = ipNorm.ToString();

            ProxySpec ps = new ProxySpec { Scheme = sch == "https" ? "http" : sch, Host = hostClean, Port = u.Port };
            if (!string.IsNullOrEmpty(u.UserInfo))
            {
                int colon = u.UserInfo.IndexOf(':');
                if (colon >= 0)
                {
                    ps.Username = Uri.UnescapeDataString(u.UserInfo.Substring(0, colon));
                    ps.Password = Uri.UnescapeDataString(u.UserInfo.Substring(colon + 1));
                }
                else
                {
                    ps.Username = Uri.UnescapeDataString(u.UserInfo);
                }
            }
            return ps;
        }
    }

    internal sealed class HttpSimpleResponse
    {
        public bool Ok;
        public int StatusCode;
        public string Body = "";
        public string Location = "";
        public string ServerHeader = "";
        public string Error = "";
        public int ElapsedMs;
    }

    // Native Dual-Stack (IPv4 + IPv6) HTTP + RFC 1928 SOCKS5 + TLS + TCP Banner Inspector
    internal static class ProxyHttp
    {
        private const string UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) IPLens/1.1";

        static ProxyHttp()
        {
            try
            {
                ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072 | (SecurityProtocolType)12288;
                ServicePointManager.Expect100Continue = false;
                ServicePointManager.DefaultConnectionLimit = 32;
            }
            catch { }
        }

        // Creates a TcpClient matching IPv4 or IPv6 address family (fixes .NET 4.x IPv6 BeginConnect crash!)
        public static TcpClient ConnectDualStack(string hostOrIp, int port, int timeoutMs)
        {
            string clean = (hostOrIp ?? "").Trim();
            if (clean.StartsWith("[", StringComparison.Ordinal) && clean.EndsWith("]", StringComparison.Ordinal) && clean.Length > 2)
                clean = clean.Substring(1, clean.Length - 2);

            IPAddress ipLit;
            TcpClient tcp;
            if (IPAddress.TryParse(clean, out ipLit))
            {
                tcp = new TcpClient(ipLit.AddressFamily);
                IAsyncResult ar = tcp.BeginConnect(ipLit, port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(timeoutMs))
                {
                    try { tcp.Close(); } catch { }
                    throw new TimeoutException("Connect timeout.");
                }
                tcp.EndConnect(ar);
            }
            else
            {
                IPAddress[] addrs = Dns.GetHostAddresses(clean);
                if (addrs == null || addrs.Length == 0) throw new SocketException(11001);
                IPAddress chosen = addrs[0];
                for (int i = 0; i < addrs.Length; i++)
                {
                    if (addrs[i].AddressFamily == AddressFamily.InterNetwork) { chosen = addrs[i]; break; }
                }
                tcp = new TcpClient(chosen.AddressFamily);
                IAsyncResult ar = tcp.BeginConnect(chosen, port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(timeoutMs))
                {
                    try { tcp.Close(); } catch { }
                    throw new TimeoutException("Connect timeout.");
                }
                tcp.EndConnect(ar);
            }
            tcp.ReceiveTimeout = timeoutMs;
            tcp.SendTimeout = timeoutMs;
            return tcp;
        }

        // Smart getter for intelligence APIs: uses user's proxy when set, with automatic direct fallback if proxy fails!
        public static HttpSimpleResponse GetApiWithFallback(string url, ProxySpec proxy, int timeoutMs)
        {
            if (proxy != null && proxy.IsValid)
            {
                HttpSimpleResponse pr = Get(url, proxy, timeoutMs, true);
                if (pr.Ok && !string.IsNullOrEmpty(pr.Body)) return pr;
            }
            return Get(url, null, timeoutMs, true);
        }

        public static HttpSimpleResponse Get(string url, ProxySpec proxy, int timeoutMs, bool allowRedirect)
        {
            if (proxy != null && proxy.IsValid && proxy.IsSocks5)
                return GetViaSocks5(url, proxy, timeoutMs, allowRedirect, 0);

            HttpSimpleResponse res = new HttpSimpleResponse();
            System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew();
            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
                req.Method = "GET";
                req.UserAgent = UserAgent;
                req.Accept = "application/dns-json, application/json, */*";
                req.Timeout = timeoutMs;
                req.ReadWriteTimeout = timeoutMs;
                req.AllowAutoRedirect = allowRedirect;
                req.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;

                if (proxy != null && proxy.IsValid)
                {
                    string pHost = proxy.Host.IndexOf(':') >= 0 ? ("[" + proxy.Host + "]") : proxy.Host;
                    WebProxy wp = new WebProxy("http://" + pHost + ":" + proxy.Port);
                    if (!string.IsNullOrEmpty(proxy.Username))
                        wp.Credentials = new NetworkCredential(proxy.Username, proxy.Password);
                    req.Proxy = wp;
                }
                else
                {
                    req.Proxy = WebRequest.DefaultWebProxy;
                }

                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    res.StatusCode = (int)resp.StatusCode;
                    res.Location = resp.Headers["Location"] ?? "";
                    res.ServerHeader = resp.Headers["Server"] ?? "";
                    using (Stream st = resp.GetResponseStream())
                    {
                        res.Body = ReadBoundedUtf8(st, 262144);
                    }
                    res.Ok = true;
                }
            }
            catch (WebException wex)
            {
                HttpWebResponse hr = wex.Response as HttpWebResponse;
                if (hr != null)
                {
                    res.StatusCode = (int)hr.StatusCode;
                    res.Location = hr.Headers["Location"] ?? "";
                    res.ServerHeader = hr.Headers["Server"] ?? "";
                    try
                    {
                        using (Stream st = hr.GetResponseStream())
                            res.Body = ReadBoundedUtf8(st, 65536);
                    }
                    catch { }
                    if (!allowRedirect && res.StatusCode >= 300 && res.StatusCode < 400)
                        res.Ok = true;
                    else
                        res.Error = "HTTP " + res.StatusCode;
                }
                else
                {
                    res.Error = wex.Message;
                }
            }
            catch (Exception ex)
            {
                res.Error = ex.Message;
            }
            finally
            {
                sw.Stop();
                res.ElapsedMs = (int)sw.ElapsedMilliseconds;
            }
            return res;
        }

        // Pure RFC 1928 SOCKS5 + RFC 1929 User/Pass + Dual-Stack ATYP (IPv4 0x01 / Domain 0x03 / IPv6 0x04) + TLS 1.3/1.2
        private static HttpSimpleResponse GetViaSocks5(string url, ProxySpec proxy, int timeoutMs, bool allowRedirect, int depth)
        {
            HttpSimpleResponse res = new HttpSimpleResponse();
            System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew();
            if (depth > 4) { res.Error = "Too many redirects"; return res; }

            Uri uri;
            if (!Uri.TryCreate(url, UriKind.Absolute, out uri))
            {
                res.Error = "Invalid URL";
                return res;
            }

            string targetHost = uri.Host;
            if (targetHost.StartsWith("[", StringComparison.Ordinal) && targetHost.EndsWith("]", StringComparison.Ordinal) && targetHost.Length > 2)
                targetHost = targetHost.Substring(1, targetHost.Length - 2);

            TcpClient tcp = null;
            try
            {
                tcp = ConnectDualStack(proxy.Host, proxy.Port, timeoutMs);
                NetworkStream ns = tcp.GetStream();
                DoSocks5Handshake(ns, proxy, targetHost, uri.Port);

                Stream transport = ns;
                SslStream ssl = null;
                if (string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase))
                {
                    ssl = new SslStream(ns, false);
                    try
                    {
                        ssl.AuthenticateAsClient(targetHost, null, (SslProtocols)3072 | (SslProtocols)12288, false);
                    }
                    catch
                    {
                        try { ssl.Dispose(); } catch { }
                        try { tcp.Close(); } catch { }
                        tcp = ConnectDualStack(proxy.Host, proxy.Port, timeoutMs);
                        ns = tcp.GetStream();
                        DoSocks5Handshake(ns, proxy, targetHost, uri.Port);
                        ssl = new SslStream(ns, false);
                        ssl.AuthenticateAsClient(targetHost, null, (SslProtocols)3072, false);
                    }
                    transport = ssl;
                }

                string reqPath = string.IsNullOrEmpty(uri.PathAndQuery) ? "/" : uri.PathAndQuery;
                string hostHdr = uri.IsDefaultPort ? uri.Host : (uri.Host + ":" + uri.Port);
                string httpReq = "GET " + reqPath + " HTTP/1.1\r\n" +
                                 "Host: " + hostHdr + "\r\n" +
                                 "User-Agent: " + UserAgent + "\r\n" +
                                 "Accept: application/dns-json, application/json, */*\r\n" +
                                 "Accept-Encoding: identity\r\n" +
                                 "Connection: close\r\n\r\n";
                byte[] reqBytes = Encoding.ASCII.GetBytes(httpReq);
                transport.Write(reqBytes, 0, reqBytes.Length);
                transport.Flush();

                byte[] rawResp = ReadAllBounded(transport, 300000);
                if (ssl != null) { try { ssl.Dispose(); } catch { } }

                ParseRawHttpResponse(rawResp, res);
                sw.Stop();
                res.ElapsedMs = (int)sw.ElapsedMilliseconds;

                if (allowRedirect && res.StatusCode >= 300 && res.StatusCode < 400 && !string.IsNullOrEmpty(res.Location))
                {
                    Uri nextUri;
                    if (Uri.TryCreate(uri, res.Location, out nextUri))
                        return GetViaSocks5(nextUri.AbsoluteUri, proxy, timeoutMs, true, depth + 1);
                }

                res.Ok = (res.StatusCode >= 200 && res.StatusCode < 400);
                if (!res.Ok && string.IsNullOrEmpty(res.Error)) res.Error = "HTTP " + res.StatusCode;
            }
            catch (Exception ex)
            {
                res.Error = ex.Message;
            }
            finally
            {
                if (tcp != null) { try { tcp.Close(); } catch { } }
                if (sw.IsRunning) { sw.Stop(); res.ElapsedMs = (int)sw.ElapsedMilliseconds; }
            }
            return res;
        }

        private static void DoSocks5Handshake(NetworkStream ns, ProxySpec proxy, string destHost, int destPort)
        {
            bool hasAuth = !string.IsNullOrEmpty(proxy.Username);
            byte[] greet = hasAuth ? new byte[] { 0x05, 0x02, 0x00, 0x02 } : new byte[] { 0x05, 0x01, 0x00 };
            ns.Write(greet, 0, greet.Length);
            byte[] gRep = ReadExact(ns, 2);
            if (gRep[0] != 0x05) throw new IOException("Invalid SOCKS5 server response.");

            if (gRep[1] == 0x02)
            {
                if (!hasAuth) throw new IOException("SOCKS5 proxy requires authentication.");
                byte[] uBytes = Encoding.UTF8.GetBytes(proxy.Username);
                byte[] pBytes = Encoding.UTF8.GetBytes(proxy.Password ?? "");
                if (uBytes.Length > 255 || pBytes.Length > 255) throw new IOException("SOCKS5 credentials too long.");
                byte[] auth = new byte[3 + uBytes.Length + pBytes.Length];
                auth[0] = 0x01;
                auth[1] = (byte)uBytes.Length;
                Buffer.BlockCopy(uBytes, 0, auth, 2, uBytes.Length);
                auth[2 + uBytes.Length] = (byte)pBytes.Length;
                Buffer.BlockCopy(pBytes, 0, auth, 3 + uBytes.Length, pBytes.Length);
                ns.Write(auth, 0, auth.Length);
                byte[] aRep = ReadExact(ns, 2);
                if (aRep[1] != 0x00) throw new IOException("SOCKS5 authentication failed.");
            }
            else if (gRep[1] != 0x00)
            {
                throw new IOException("SOCKS5 proxy rejected auth method (" + gRep[1] + ").");
            }

            // RFC 1928 strict ATYP encoding: 0x01 for IPv4 literal, 0x04 for IPv6 literal, 0x03 for Domain (remote DNS!)
            IPAddress ipLit;
            byte[] cmd;
            if (IPAddress.TryParse(destHost, out ipLit))
            {
                byte[] ab = ipLit.GetAddressBytes();
                byte atypB = ipLit.AddressFamily == AddressFamily.InterNetworkV6 ? (byte)0x04 : (byte)0x01;
                cmd = new byte[6 + ab.Length];
                cmd[0] = 0x05; cmd[1] = 0x01; cmd[2] = 0x00; cmd[3] = atypB;
                Buffer.BlockCopy(ab, 0, cmd, 4, ab.Length);
                cmd[4 + ab.Length] = (byte)((destPort >> 8) & 0xFF);
                cmd[5 + ab.Length] = (byte)(destPort & 0xFF);
            }
            else
            {
                byte[] hostBytes = Encoding.ASCII.GetBytes(destHost);
                if (hostBytes.Length > 255) throw new IOException("Target host too long for SOCKS5.");
                cmd = new byte[7 + hostBytes.Length];
                cmd[0] = 0x05; cmd[1] = 0x01; cmd[2] = 0x00; cmd[3] = 0x03;
                cmd[4] = (byte)hostBytes.Length;
                Buffer.BlockCopy(hostBytes, 0, cmd, 5, hostBytes.Length);
                cmd[5 + hostBytes.Length] = (byte)((destPort >> 8) & 0xFF);
                cmd[6 + hostBytes.Length] = (byte)(destPort & 0xFF);
            }
            ns.Write(cmd, 0, cmd.Length);

            byte[] cRep = ReadExact(ns, 4);
            if (cRep[0] != 0x05 || cRep[1] != 0x00)
                throw new IOException("SOCKS5 CONNECT failed (code " + cRep[1] + ").");

            int atyp = cRep[3];
            if (atyp == 0x01) ReadExact(ns, 4 + 2);
            else if (atyp == 0x04) ReadExact(ns, 16 + 2);
            else if (atyp == 0x03)
            {
                byte[] lenB = ReadExact(ns, 1);
                ReadExact(ns, lenB[0] + 2);
            }
        }

        private static byte[] ReadExact(Stream s, int count)
        {
            byte[] buf = new byte[count];
            int off = 0;
            while (off < count)
            {
                int n = s.Read(buf, off, count - off);
                if (n <= 0) throw new EndOfStreamException("Unexpected EOF from SOCKS5 proxy.");
                off += n;
            }
            return buf;
        }

        private static byte[] ReadAllBounded(Stream s, int maxBytes)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                byte[] buf = new byte[8192];
                int total = 0;
                while (total < maxBytes)
                {
                    int n = s.Read(buf, 0, Math.Min(buf.Length, maxBytes - total));
                    if (n <= 0) break;
                    ms.Write(buf, 0, n);
                    total += n;
                }
                return ms.ToArray();
            }
        }

        private static string ReadBoundedUtf8(Stream s, int maxBytes)
        {
            if (s == null) return "";
            byte[] data = ReadAllBounded(s, maxBytes);
            return Encoding.UTF8.GetString(data);
        }

        private static void ParseRawHttpResponse(byte[] raw, HttpSimpleResponse res)
        {
            if (raw == null || raw.Length == 0) { res.Error = "Empty HTTP response"; return; }
            int sep = -1;
            for (int i = 0; i < raw.Length - 3; i++)
            {
                if (raw[i] == 13 && raw[i + 1] == 10 && raw[i + 2] == 13 && raw[i + 3] == 10)
                { sep = i; break; }
            }
            if (sep < 0) { res.Error = "Malformed HTTP headers"; return; }

            string hdrText = Encoding.ASCII.GetString(raw, 0, sep);
            string[] lines = hdrText.Split(new string[] { "\r\n" }, StringSplitOptions.None);
            if (lines.Length > 0)
            {
                string[] parts = lines[0].Split(' ');
                int sc;
                if (parts.Length >= 2 && int.TryParse(parts[1], out sc)) res.StatusCode = sc;
            }
            bool chunked = false;
            for (int i = 1; i < lines.Length; i++)
            {
                int col = lines[i].IndexOf(':');
                if (col <= 0) continue;
                string k = lines[i].Substring(0, col).Trim();
                string v = lines[i].Substring(col + 1).Trim();
                if (string.Equals(k, "Location", StringComparison.OrdinalIgnoreCase)) res.Location = v;
                else if (string.Equals(k, "Server", StringComparison.OrdinalIgnoreCase)) res.ServerHeader = v;
                else if (string.Equals(k, "Transfer-Encoding", StringComparison.OrdinalIgnoreCase) && v.IndexOf("chunked", StringComparison.OrdinalIgnoreCase) >= 0) chunked = true;
            }

            int bodyStart = sep + 4;
            int bodyLen = raw.Length - bodyStart;
            if (bodyLen <= 0) { res.Body = ""; return; }
            byte[] bodyBytes = new byte[bodyLen];
            Buffer.BlockCopy(raw, bodyStart, bodyBytes, 0, bodyLen);
            if (chunked) bodyBytes = DecodeChunked(bodyBytes);
            res.Body = Encoding.UTF8.GetString(bodyBytes);
        }

        private static byte[] DecodeChunked(byte[] src)
        {
            try
            {
                using (MemoryStream ms = new MemoryStream())
                {
                    int pos = 0;
                    while (pos < src.Length)
                    {
                        int crlf = -1;
                        for (int i = pos; i < src.Length - 1; i++)
                            if (src[i] == 13 && src[i + 1] == 10) { crlf = i; break; }
                        if (crlf < 0) break;
                        string hex = Encoding.ASCII.GetString(src, pos, crlf - pos).Split(';')[0].Trim();
                        int chunkLen = Convert.ToInt32(hex, 16);
                        if (chunkLen <= 0) break;
                        pos = crlf + 2;
                        int avail = Math.Min(chunkLen, src.Length - pos);
                        if (avail <= 0) break;
                        ms.Write(src, pos, avail);
                        pos += avail + 2;
                    }
                    return ms.ToArray();
                }
            }
            catch { return src; }
        }

        // Dual-Stack Live TLS/SSL Certificate + HTTP Server Header Inspector on TCP 443
        public static TlsCertInfo InspectTls443(string ipOrHost, string sniHost, int timeoutMs)
        {
            TlsCertInfo info = new TlsCertInfo();
            TcpClient tcp = null;
            try
            {
                tcp = ConnectDualStack(ipOrHost, 443, timeoutMs);

                X509Certificate2 capturedCert = null;
                string targetName = string.IsNullOrEmpty(sniHost) ? ipOrHost : sniHost;
                RemoteCertificateValidationCallback cb = delegate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errs)
                {
                    if (cert != null && capturedCert == null) capturedCert = new X509Certificate2(cert);
                    info.ChainValid = (errs == SslPolicyErrors.None);
                    return true;
                };

                SslStream ssl = new SslStream(tcp.GetStream(), false, cb);
                try
                {
                    ssl.AuthenticateAsClient(targetName, null, (SslProtocols)3072 | (SslProtocols)12288, false);
                }
                catch
                {
                    try { ssl.Dispose(); } catch { }
                    try { tcp.Close(); } catch { }
                    tcp = ConnectDualStack(ipOrHost, 443, timeoutMs);
                    ssl = new SslStream(tcp.GetStream(), false, cb);
                    ssl.AuthenticateAsClient(targetName, null, (SslProtocols)3072, false);
                }
                using (ssl)
                {
                    info.Reachable = true;
                    info.Protocol = ssl.SslProtocol.ToString();
                    if (capturedCert != null)
                    {
                        info.Subject = capturedCert.Subject;
                        info.Issuer = capturedCert.Issuer;
                        info.NotBefore = capturedCert.NotBefore.ToUniversalTime().ToString("yyyy-MM-dd");
                        info.NotAfter = capturedCert.NotAfter.ToUniversalTime().ToString("yyyy-MM-dd");
                        info.DaysRemaining = (int)(capturedCert.NotAfter.ToUniversalTime() - DateTime.UtcNow).TotalDays;
                        info.Thumbprint = capturedCert.Thumbprint;
                        foreach (X509Extension ext in capturedCert.Extensions)
                        {
                            if (ext.Oid != null && ext.Oid.Value == "2.5.29.17")
                            {
                                string formatted = ext.Format(false);
                                if (formatted.Length > 260) formatted = formatted.Substring(0, 260) + "...";
                                info.SanSummary = formatted;
                                break;
                            }
                        }
                        capturedCert.Dispose();
                    }

                    // Non-intrusive HTTP HEAD peek over the already-open TLS connection to capture Server header!
                    try
                    {
                        ssl.ReadTimeout = 1000;
                        ssl.WriteTimeout = 1000;
                        string hostHdr = targetName.IndexOf(':') >= 0 ? ("[" + targetName + "]") : targetName;
                        byte[] headReq = Encoding.ASCII.GetBytes("HEAD / HTTP/1.1\r\nHost: " + hostHdr + "\r\nUser-Agent: " + UserAgent + "\r\nConnection: close\r\n\r\n");
                        ssl.Write(headReq, 0, headReq.Length);
                        ssl.Flush();
                        byte[] buf = new byte[1024];
                        int n = ssl.Read(buf, 0, buf.Length);
                        if (n > 0)
                        {
                            string hTxt = Encoding.ASCII.GetString(buf, 0, n);
                            foreach (string ln in hTxt.Split(new string[] { "\r\n" }, StringSplitOptions.RemoveEmptyEntries))
                            {
                                if (ln.StartsWith("Server:", StringComparison.OrdinalIgnoreCase))
                                {
                                    info.HttpsServerBanner = ln.Substring(7).Trim();
                                    break;
                                }
                            }
                        }
                    }
                    catch { }
                }
            }
            catch { }
            finally
            {
                if (tcp != null) { try { tcp.Close(); } catch { } }
            }
            return info;
        }

        // Fast non-intrusive TCP port + service banner peek (reveals SSH distro/OpenSSH version, HTTP Server, SMTP/FTP greeting!)
        public static string ProbeTcpPortBanner(string ip, int port, int timeoutMs, out bool open)
        {
            open = false;
            TcpClient tcp = null;
            try
            {
                tcp = ConnectDualStack(ip, port, timeoutMs);
                open = true;
                if (port == 443 || port == 8443 || port == 53 || port == 3389) return "";

                NetworkStream ns = tcp.GetStream();
                ns.ReadTimeout = Math.Min(750, timeoutMs);
                ns.WriteTimeout = Math.Min(750, timeoutMs);

                if (port == 80 || port == 8080)
                {
                    string h = ip.IndexOf(':') >= 0 ? ("[" + ip + "]") : ip;
                    byte[] req = Encoding.ASCII.GetBytes("HEAD / HTTP/1.0\r\nHost: " + h + "\r\nUser-Agent: " + UserAgent + "\r\n\r\n");
                    ns.Write(req, 0, req.Length);
                    ns.Flush();
                }

                byte[] buf = new byte[512];
                int n = ns.Read(buf, 0, buf.Length);
                if (n <= 0) return "";
                string raw = Encoding.ASCII.GetString(buf, 0, n);
                if (port == 80 || port == 8080)
                {
                    string status = "";
                    string srv = "";
                    string[] lines = raw.Split(new string[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
                    if (lines.Length > 0 && lines[0].StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase))
                        status = lines[0].Trim();
                    for (int i = 1; i < lines.Length; i++)
                    {
                        if (lines[i].StartsWith("Server:", StringComparison.OrdinalIgnoreCase))
                        { srv = lines[i].Substring(7).Trim(); break; }
                    }
                    return string.IsNullOrEmpty(srv) ? status : (srv + (string.IsNullOrEmpty(status) ? "" : " (" + status + ")"));
                }

                // SSH / SMTP / FTP single-line clean greeting
                int nl = raw.IndexOfAny(new char[] { '\r', '\n' });
                string first = (nl >= 0 ? raw.Substring(0, nl) : raw).Trim();
                StringBuilder clean = new StringBuilder();
                for (int i = 0; i < first.Length && clean.Length < 72; i++)
                {
                    char c = first[i];
                    if (c >= 32 && c <= 126) clean.Append(c);
                }
                return clean.ToString();
            }
            catch
            {
                return "";
            }
            finally
            {
                if (tcp != null) { try { tcp.Close(); } catch { } }
            }
        }
    }
}
