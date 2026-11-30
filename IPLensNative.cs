using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;
using Microsoft.Win32;

namespace IPLens
{
    internal static class Loc
    {
        public static string DetectSystemLanguage()
        {
            try
            {
                string two = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName;
                if (string.Equals(two, "tr", StringComparison.OrdinalIgnoreCase)) return "tr";
                if (string.Equals(two, "zh", StringComparison.OrdinalIgnoreCase)) return "zh";
            }
            catch { }
            return "en";
        }

        public static string T(string lang, string en, string tr, string zh)
        {
            if (string.Equals(lang, "tr", StringComparison.OrdinalIgnoreCase)) return tr;
            if (string.Equals(lang, "zh", StringComparison.OrdinalIgnoreCase)) return zh;
            return en;
        }

        public static string FontFamily(string lang)
        {
            return string.Equals(lang, "zh", StringComparison.OrdinalIgnoreCase) ? "Microsoft YaHei UI" : "Segoe UI";
        }

        public static string F(string fmt, params object[] args)
        {
            return string.Format(CultureInfo.InvariantCulture, fmt, args);
        }
    }

    internal sealed class IPLensSettings
    {
        public string Language = Loc.DetectSystemLanguage();
        public string Theme = "fluent"; // fluent (neutral Win11 dark), light, slate
        public string LastProxy = "";
        public bool IncludeTrace = true;

        public static string GetSettingsPath()
        {
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"IPLens\settings.ini");
        }

        public static IPLensSettings Load()
        {
            IPLensSettings s = new IPLensSettings();
            try
            {
                string p = GetSettingsPath();
                if (!File.Exists(p)) return s;
                foreach (string raw in File.ReadAllLines(p, Encoding.UTF8))
                {
                    int eq = raw.IndexOf('=');
                    if (eq <= 0) continue;
                    string k = raw.Substring(0, eq).Trim();
                    string v = raw.Substring(eq + 1).Trim();
                    if (k == "Language" && (v == "en" || v == "tr" || v == "zh")) s.Language = v;
                    else if (k == "Theme" && (v == "fluent" || v == "light" || v == "slate")) s.Theme = v;
                    else if (k == "LastProxy" && v.Length < 256) s.LastProxy = v;
                    else if (k == "IncludeTrace") s.IncludeTrace = (v == "1");
                }
            }
            catch { }
            return s;
        }

        public void Save()
        {
            try
            {
                string p = GetSettingsPath();
                string dir = Path.GetDirectoryName(p);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
                StringBuilder sb = new StringBuilder();
                sb.AppendLine("Language=" + (Language ?? "en"));
                sb.AppendLine("Theme=" + (Theme ?? "fluent"));
                sb.AppendLine("LastProxy=" + (LastProxy ?? ""));
                sb.AppendLine("IncludeTrace=" + (IncludeTrace ? "1" : "0"));
                File.WriteAllText(p, sb.ToString(), Encoding.UTF8);
            }
            catch { }
        }
    }

    internal struct IcmpPingResult
    {
        public bool Replied;
        public bool TtlExpired;
        public string ReplyIp;
        public int RoundtripMs;
        public int ReplyTtl;
        public uint Status;
    }

    internal static class WinNative
    {
        public const int WM_DPICHANGED = 0x02E0;
        public const int EM_SETCUEBANNER = 0x1501;
        public const int DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1 = 19;
        public const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
        public const int DWMWA_CAPTION_COLOR = 35;
        public const int DWMWA_TEXT_COLOR = 36;
        public const uint MSGFLT_ALLOW = 1;

        public const uint IP_SUCCESS = 0;
        public const uint IP_TTL_EXPIRED_TRANSIT = 11013;

        public static readonly IntPtr HWND_BROADCAST = new IntPtr(0xFFFF);
        public static readonly uint WM_SHOW_EXISTING = RegisterWindowMessage("IPLens_ShowExistingWindow_v1");
        private static readonly IntPtr DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = new IntPtr(-4);

        [StructLayout(LayoutKind.Sequential)]
        public struct RECT { public int Left, Top, Right, Bottom; }

        [StructLayout(LayoutKind.Sequential)]
        private struct IP_OPTION_INFORMATION
        {
            public byte Ttl;
            public byte Tos;
            public byte Flags;
            public byte OptionsSize;
            public IntPtr OptionsData;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ICMP_ECHO_REPLY
        {
            public uint Address;
            public uint Status;
            public uint RoundTripTime;
            public ushort DataSize;
            public ushort Reserved;
            public IntPtr Data;
            public IP_OPTION_INFORMATION Options;
        }

        [StructLayout(LayoutKind.Sequential, Pack = 2)]
        private struct SOCKADDR_IN6
        {
            public short sin6_family; // AF_INET6 = 23
            public ushort sin6_port;
            public uint sin6_flowinfo;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] sin6_addr;
            public uint sin6_scope_id;
        }

        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        private struct IPV6_ADDRESS_EX
        {
            public ushort sin6_port;
            public uint sin6_flowinfo;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] sin6_addr;
            public uint sin6_scope_id;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ICMPV6_ECHO_REPLY
        {
            public IPV6_ADDRESS_EX Address;
            public uint Status;
            public uint RoundTripTime;
        }

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetProcessDpiAwarenessContext(IntPtr value);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetProcessDPIAware();

        [DllImport("user32.dll")]
        public static extern uint GetDpiForWindow(IntPtr hwnd);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern uint RegisterWindowMessage(string lpString);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool PostMessage(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, string lParam);

        public static void SetCueBanner(TextBox tb, string hint)
        {
            if (tb == null || !tb.IsHandleCreated) return;
            try { SendMessage(tb.Handle, EM_SETCUEBANNER, new IntPtr(1), hint ?? ""); } catch { }
        }

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ChangeWindowMessageFilterEx(IntPtr hWnd, uint msg, uint action, IntPtr pChangeFilterStruct);

        [DllImport("dwmapi.dll")]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern IntPtr IcmpCreateFile();

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern IntPtr Icmp6CreateFile();

        [DllImport("iphlpapi.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IcmpCloseHandle(IntPtr icmpHandle);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint IcmpSendEcho(
            IntPtr icmpHandle,
            uint destinationAddress,
            byte[] requestData,
            ushort requestSize,
            ref IP_OPTION_INFORMATION requestOptions,
            byte[] replyBuffer,
            uint replySize,
            uint timeout);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint Icmp6SendEcho2(
            IntPtr icmpHandle,
            IntPtr Event,
            IntPtr ApcRoutine,
            IntPtr ApcContext,
            ref SOCKADDR_IN6 SourceAddress,
            ref SOCKADDR_IN6 DestinationAddress,
            byte[] RequestData,
            ushort RequestSize,
            ref IP_OPTION_INFORMATION RequestOptions,
            byte[] ReplyBuffer,
            uint ReplySize,
            uint Timeout);

        public static void EnableDpiAwareness()
        {
            try { if (SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)) return; } catch { }
            try { SetProcessDPIAware(); } catch { }
        }

        public static void ApplyTitleBarTheme(IntPtr hwnd, bool dark, Color captionColor, Color textColor)
        {
            try
            {
                int en = dark ? 1 : 0;
                if (DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, ref en, sizeof(int)) != 0)
                    DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1, ref en, sizeof(int));
                int cap = captionColor.R | (captionColor.G << 8) | (captionColor.B << 16);
                DwmSetWindowAttribute(hwnd, DWMWA_CAPTION_COLOR, ref cap, sizeof(int));
                int txt = textColor.R | (textColor.G << 8) | (textColor.B << 16);
                DwmSetWindowAttribute(hwnd, DWMWA_TEXT_COLOR, ref txt, sizeof(int));
            }
            catch { }
        }

        public static void AllowWakeMessage(IntPtr hwnd)
        {
            try
            {
                if (hwnd != IntPtr.Zero && WM_SHOW_EXISTING != 0)
                    ChangeWindowMessageFilterEx(hwnd, WM_SHOW_EXISTING, MSGFLT_ALLOW, IntPtr.Zero);
            }
            catch { }
        }

        // Unified Dual-Stack Native Win32 ICMPv4 + ICMPv6 Echo supporting custom TTL/HopLimit!
        public static IcmpPingResult SendIcmp(IPAddress dest, byte ttl, int timeoutMs)
        {
            if (dest == null) return new IcmpPingResult { ReplyIp = "*", RoundtripMs = -1, ReplyTtl = -1 };
            if (dest.AddressFamily == AddressFamily.InterNetworkV6)
                return SendIcmpV6(dest, ttl, timeoutMs);
            return SendIcmpV4(dest, ttl, timeoutMs);
        }

        public static IcmpPingResult SendIcmpV4(IPAddress dest, byte ttl, int timeoutMs)
        {
            IcmpPingResult res = new IcmpPingResult { ReplyIp = "*", RoundtripMs = -1, ReplyTtl = -1 };
            if (dest == null || dest.AddressFamily != AddressFamily.InterNetwork) return res;

            IntPtr hIcmp = IntPtr.Zero;
            try
            {
                hIcmp = IcmpCreateFile();
                if (hIcmp == IntPtr.Zero || hIcmp == new IntPtr(-1)) return res;

                byte[] ab = dest.GetAddressBytes();
                uint addr = BitConverter.ToUInt32(ab, 0);
                byte[] payload = Encoding.ASCII.GetBytes("IPLensForensicEchoProbe012345678");
                byte[] replyBuf = new byte[Marshal.SizeOf(typeof(ICMP_ECHO_REPLY)) + payload.Length + 64];

                IP_OPTION_INFORMATION opt = new IP_OPTION_INFORMATION { Ttl = ttl };
                uint count = IcmpSendEcho(hIcmp, addr, payload, (ushort)payload.Length, ref opt, replyBuf, (uint)replyBuf.Length, (uint)timeoutMs);
                if (count > 0)
                {
                    GCHandle pin = GCHandle.Alloc(replyBuf, GCHandleType.Pinned);
                    try
                    {
                        ICMP_ECHO_REPLY rep = (ICMP_ECHO_REPLY)Marshal.PtrToStructure(pin.AddrOfPinnedObject(), typeof(ICMP_ECHO_REPLY));
                        res.Status = rep.Status;
                        res.RoundtripMs = (int)rep.RoundTripTime;
                        res.ReplyTtl = rep.Options.Ttl;
                        res.ReplyIp = new IPAddress(rep.Address).ToString();
                        res.Replied = (rep.Status == IP_SUCCESS);
                        res.TtlExpired = (rep.Status == IP_TTL_EXPIRED_TRANSIT);
                    }
                    finally { pin.Free(); }
                }
            }
            catch { }
            finally
            {
                if (hIcmp != IntPtr.Zero && hIcmp != new IntPtr(-1))
                {
                    try { IcmpCloseHandle(hIcmp); } catch { }
                }
            }
            return res;
        }

        public static IcmpPingResult SendIcmpV6(IPAddress dest, byte hopLimit, int timeoutMs)
        {
            IcmpPingResult res = new IcmpPingResult { ReplyIp = "*", RoundtripMs = -1, ReplyTtl = -1 };
            if (dest == null || dest.AddressFamily != AddressFamily.InterNetworkV6) return res;

            IntPtr hIcmp = IntPtr.Zero;
            try
            {
                hIcmp = Icmp6CreateFile();
                if (hIcmp == IntPtr.Zero || hIcmp == new IntPtr(-1)) return res;

                SOCKADDR_IN6 src = new SOCKADDR_IN6 { sin6_family = 23, sin6_addr = new byte[16] };
                SOCKADDR_IN6 dst = new SOCKADDR_IN6 { sin6_family = 23, sin6_addr = dest.GetAddressBytes(), sin6_scope_id = (uint)dest.ScopeId };

                byte[] payload = Encoding.ASCII.GetBytes("IPLensForensicEchoProbeV6_012345");
                byte[] replyBuf = new byte[Marshal.SizeOf(typeof(ICMPV6_ECHO_REPLY)) + payload.Length + 128];
                IP_OPTION_INFORMATION opt = new IP_OPTION_INFORMATION { Ttl = hopLimit };

                uint count = Icmp6SendEcho2(hIcmp, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, ref src, ref dst,
                    payload, (ushort)payload.Length, ref opt, replyBuf, (uint)replyBuf.Length, (uint)timeoutMs);
                if (count > 0)
                {
                    GCHandle pin = GCHandle.Alloc(replyBuf, GCHandleType.Pinned);
                    try
                    {
                        ICMPV6_ECHO_REPLY rep = (ICMPV6_ECHO_REPLY)Marshal.PtrToStructure(pin.AddrOfPinnedObject(), typeof(ICMPV6_ECHO_REPLY));
                        res.Status = rep.Status;
                        res.RoundtripMs = (int)rep.RoundTripTime;
                        res.ReplyTtl = hopLimit;
                        if (rep.Address.sin6_addr != null && rep.Address.sin6_addr.Length == 16)
                            res.ReplyIp = new IPAddress(rep.Address.sin6_addr).ToString();
                        res.Replied = (rep.Status == IP_SUCCESS);
                        res.TtlExpired = (rep.Status == IP_TTL_EXPIRED_TRANSIT);
                    }
                    finally { pin.Free(); }
                }
            }
            catch { }
            finally
            {
                if (hIcmp != IntPtr.Zero && hIcmp != new IntPtr(-1))
                {
                    try { IcmpCloseHandle(hIcmp); } catch { }
                }
            }
            return res;
        }

        public static string GetWindowsSystemProxySummary()
        {
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", false))
                {
                    if (k == null) return "";
                    object enObj = k.GetValue("ProxyEnable");
                    int en = (enObj != null) ? Convert.ToInt32(enObj) : 0;
                    if (en == 1)
                    {
                        string srv = k.GetValue("ProxyServer") as string;
                        if (!string.IsNullOrEmpty(srv)) return srv.Trim();
                    }
                }
            }
            catch { }
            return "";
        }

        public static List<string> GetLocalDnsServers()
        {
            List<string> list = new List<string>();
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    IPInterfaceProperties props = ni.GetIPProperties();
                    foreach (IPAddress dns in props.DnsAddresses)
                    {
                        if (dns.IsIPv6SiteLocal) continue;
                        string s = dns.ToString();
                        if (s.StartsWith("fec0:", StringComparison.OrdinalIgnoreCase)) continue;
                        if (!list.Contains(s)) list.Add(s);
                    }
                }
            }
            catch { }
            return list;
        }

        public static void OpenUrlSafe(string url)
        {
            if (string.IsNullOrEmpty(url)) return;
            if (!url.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) return;
            try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(url) { UseShellExecute = true }); }
            catch { }
        }
    }
}
