using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;

[assembly: AssemblyTitle("IPLens — Deep IP Forensic, BGP/RPKI & Proxy Checkup Suite")]
[assembly: AssemblyDescription("Zero-Key Native Windows 10/11 IPv4/IPv6 Forensic, IANA Genesis, BGP/RPKI, RDAP/WHOIS, Shodan, DNSBL & SOCKS5 Suite")]
[assembly: AssemblyCompany("rodvay")]
[assembly: AssemblyProduct("IPLens")]
[assembly: AssemblyCopyright("Copyright © 2026 rodvay (MIT License)")]
[assembly: AssemblyVersion("1.1.0.0")]
[assembly: AssemblyFileVersion("1.1.0.0")]
[assembly: ComVisible(false)]

namespace IPLens
{
    internal sealed class LaunchConfig
    {
        public bool DemoMode;
        public string ForceLang;
        public string ForceTheme;
        public string InitialTarget;

        public static LaunchConfig Parse(string[] args)
        {
            LaunchConfig c = new LaunchConfig();
            if (args == null) return c;
            for (int i = 0; i < args.Length; i++)
            {
                string a = (args[i] ?? "").Trim();
                if (string.Equals(a, "--demo", StringComparison.OrdinalIgnoreCase)) c.DemoMode = true;
                else if (a.StartsWith("--lang=", StringComparison.OrdinalIgnoreCase)) c.ForceLang = a.Substring(7).Trim().ToLowerInvariant();
                else if (a.StartsWith("--theme=", StringComparison.OrdinalIgnoreCase)) c.ForceTheme = a.Substring(8).Trim().ToLowerInvariant();
                else if (!a.StartsWith("--", StringComparison.Ordinal) && string.IsNullOrEmpty(c.InitialTarget)) c.InitialTarget = a;
            }
            return c;
        }
    }

    internal sealed class ThemePalette
    {
        public bool IsDark;
        public Color Bg, Surface, SurfaceAlt, Hover, Border, BorderLight;
        public Color Text, Muted, Subtle, InputBg;
        public Color Accent, Good, Warn, Danger, Violet;

        public static ThemePalette Create(string name)
        {
            if (string.Equals(name, "light", StringComparison.OrdinalIgnoreCase))
            {
                return new ThemePalette
                {
                    IsDark = false,
                    Bg = Color.FromArgb(244, 246, 249),
                    Surface = Color.FromArgb(255, 255, 255),
                    SurfaceAlt = Color.FromArgb(238, 242, 247),
                    Hover = Color.FromArgb(228, 234, 243),
                    Border = Color.FromArgb(214, 222, 234),
                    BorderLight = Color.FromArgb(182, 195, 214),
                    Text = Color.FromArgb(17, 24, 39),
                    Muted = Color.FromArgb(75, 85, 99),
                    Subtle = Color.FromArgb(107, 114, 128),
                    InputBg = Color.FromArgb(255, 255, 255),
                    Accent = Color.FromArgb(2, 132, 199),
                    Good = Color.FromArgb(5, 150, 105),
                    Warn = Color.FromArgb(217, 119, 6),
                    Danger = Color.FromArgb(220, 38, 38),
                    Violet = Color.FromArgb(124, 58, 237)
                };
            }
            if (string.Equals(name, "slate", StringComparison.OrdinalIgnoreCase))
            {
                return new ThemePalette
                {
                    IsDark = true,
                    Bg = Color.FromArgb(11, 15, 22),
                    Surface = Color.FromArgb(17, 23, 33),
                    SurfaceAlt = Color.FromArgb(23, 31, 45),
                    Hover = Color.FromArgb(30, 41, 60),
                    Border = Color.FromArgb(37, 50, 72),
                    BorderLight = Color.FromArgb(62, 82, 114),
                    Text = Color.FromArgb(241, 245, 249),
                    Muted = Color.FromArgb(148, 163, 184),
                    Subtle = Color.FromArgb(106, 122, 145),
                    InputBg = Color.FromArgb(14, 19, 28),
                    Accent = Color.FromArgb(56, 189, 248),
                    Good = Color.FromArgb(52, 211, 153),
                    Warn = Color.FromArgb(251, 191, 36),
                    Danger = Color.FromArgb(248, 113, 113),
                    Violet = Color.FromArgb(167, 139, 250)
                };
            }
            return new ThemePalette
            {
                IsDark = true,
                Bg = Color.FromArgb(20, 22, 25),
                Surface = Color.FromArgb(28, 31, 35),
                SurfaceAlt = Color.FromArgb(36, 40, 46),
                Hover = Color.FromArgb(45, 50, 58),
                Border = Color.FromArgb(50, 55, 63),
                BorderLight = Color.FromArgb(74, 82, 94),
                Text = Color.FromArgb(240, 242, 245),
                Muted = Color.FromArgb(160, 168, 178),
                Subtle = Color.FromArgb(118, 126, 136),
                InputBg = Color.FromArgb(22, 24, 28),
                Accent = Color.FromArgb(56, 168, 235),
                Good = Color.FromArgb(46, 196, 134),
                Warn = Color.FromArgb(235, 174, 52),
                Danger = Color.FromArgb(232, 92, 92),
                Violet = Color.FromArgb(156, 130, 238)
            };
        }

        public static GraphicsPath RoundedRect(RectangleF r, float radius)
        {
            GraphicsPath p = new GraphicsPath();
            float d = radius * 2f;
            if (d > r.Width) d = r.Width;
            if (d > r.Height) d = r.Height;
            if (d <= 0.5f) { p.AddRectangle(r); return p; }
            p.AddArc(r.X, r.Y, d, d, 180f, 90f);
            p.AddArc(r.Right - d, r.Y, d, d, 270f, 90f);
            p.AddArc(r.Right - d, r.Bottom - d, d, d, 0f, 90f);
            p.AddArc(r.X, r.Bottom - d, d, d, 90f, 90f);
            p.CloseFigure();
            return p;
        }

        public static void FillRounded(Graphics g, RectangleF r, float rad, Color fill)
        {
            using (GraphicsPath p = RoundedRect(r, rad))
            using (SolidBrush b = new SolidBrush(fill))
                g.FillPath(b, p);
        }

        public static void DrawRounded(Graphics g, RectangleF r, float rad, Color stroke, float width)
        {
            using (GraphicsPath p = RoundedRect(r, rad))
            using (Pen pen = new Pen(stroke, width))
                g.DrawPath(pen, p);
        }
    }

    internal sealed class MainForm : Form
    {
        private const string AppVersion = "1.1.0";

        private readonly LaunchConfig _launch;
        private readonly IPLensSettings _cfg;
        private readonly ForensicEngine _engine = new ForensicEngine();

        private string _lang = "en";
        private string _themeName = "fluent";
        private ThemePalette _th;
        private int _activeTab; // 0=Overview, 1=Genesis/BGP/RDAP, 2=Security/Services/DNSBL, 3=Route/TLS, 4=Proxy/Unlock
        private int _scrollY;
        private int _contentHeight;

        private IpForensicReport _report;
        private bool _scanning;
        private volatile bool _cancelFlag;
        private string _progressText = "";
        private int _progressPct;

        private float _scale = 1.0f;
        private string _hoverId = "";
        private readonly Dictionary<string, Rectangle> _hitRects = new Dictionary<string, Rectangle>();

        private string _toastText = "";
        private Color _toastColor;
        private DateTime _toastUntil = DateTime.MinValue;
        private System.Windows.Forms.Timer _uiTimer;

        private TextBox _tbTarget;
        private TextBox _tbProxy;

        // Tracked GDI Fonts (zero leaks)
        private Font _fTitle, _fVer, _fSub, _fHero, _fHeroV6, _fCardTitle, _fBody, _fSmall, _fPill, _fMono, _fInput;

        public MainForm(LaunchConfig launch)
        {
            _launch = launch ?? new LaunchConfig();
            _cfg = IPLensSettings.Load();
            _lang = (!string.IsNullOrEmpty(_launch.ForceLang) && (_launch.ForceLang == "en" || _launch.ForceLang == "tr" || _launch.ForceLang == "zh"))
                ? _launch.ForceLang : _cfg.Language;
            _themeName = (!string.IsNullOrEmpty(_launch.ForceTheme) && (_launch.ForceTheme == "fluent" || _launch.ForceTheme == "light" || _launch.ForceTheme == "slate"))
                ? _launch.ForceTheme : _cfg.Theme;
            _th = ThemePalette.Create(_themeName);
            _toastColor = _th.Good;

            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);

            Text = "IPLens v" + AppVersion;
            BackColor = _th.Bg;
            ForeColor = _th.Text;
            StartPosition = FormStartPosition.CenterScreen;
            KeyPreview = true;
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

            _scale = ComputeScale();
            RebuildFonts();
            ApplyClampedBounds(true);

            InitInputs();

            if (_launch.DemoMode)
            {
                _report = ForensicEngine.BuildDemoReport();
                _tbTarget.Text = "104.28.214.42";
                _tbProxy.Text = "socks5://127.0.0.1:7890";
            }
            else if (!string.IsNullOrEmpty(_launch.InitialTarget))
            {
                _tbTarget.Text = _launch.InitialTarget;
            }
            else if (!string.IsNullOrEmpty(_cfg.LastProxy))
            {
                _tbProxy.Text = _cfg.LastProxy;
            }

            _uiTimer = new System.Windows.Forms.Timer { Interval = 500 };
            _uiTimer.Tick += delegate
            {
                if (!string.IsNullOrEmpty(_toastText) && DateTime.UtcNow >= _toastUntil)
                {
                    _toastText = "";
                    Invalidate();
                }
            };
            _uiTimer.Start();
        }

        private int S(float v) { return (int)Math.Round(v * _scale); }

        private void ApplyClampedBounds(bool setClient)
        {
            Rectangle wa;
            try { wa = Screen.FromHandle(IsHandleCreated ? Handle : IntPtr.Zero).WorkingArea; }
            catch { wa = Screen.PrimaryScreen.WorkingArea; }

            int maxW = Math.Max(820, (int)(wa.Width * 0.94));
            int maxH = Math.Max(560, (int)(wa.Height * 0.92));
            int minW = Math.Min(S(940), maxW);
            int minH = Math.Min(S(620), maxH);
            MinimumSize = new Size(minW, minH);

            if (setClient)
            {
                int cw = Math.Min(S(1080), maxW - 16);
                int ch = Math.Min(S(720), maxH - 36);
                ClientSize = new Size(Math.Max(minW - 16, cw), Math.Max(minH - 36, ch));
            }
        }

        private float ComputeScale()
        {
            try { if (IsHandleCreated) { uint d = WinNative.GetDpiForWindow(Handle); if (d >= 72 && d <= 480) return d / 96f; } } catch { }
            try { using (Graphics g = CreateGraphics()) if (g.DpiX >= 72f) return g.DpiX / 96f; } catch { }
            return 1.0f;
        }

        private void RebuildFonts()
        {
            string fam = Loc.FontFamily(_lang);
            float px = (96f / 72f) * _scale;
            Font o0 = _fTitle, o1 = _fVer, o2 = _fSub, o3 = _fHero, o3b = _fHeroV6, o4 = _fCardTitle, o5 = _fBody, o6 = _fSmall, o7 = _fPill, o8 = _fMono, o9 = _fInput;

            _fTitle = new Font("Segoe UI", 13.8f * px, FontStyle.Bold, GraphicsUnit.Pixel);
            _fVer = new Font("Consolas", 7.8f * px, FontStyle.Bold, GraphicsUnit.Pixel);
            _fSub = new Font(fam, 8.0f * px, FontStyle.Regular, GraphicsUnit.Pixel);
            _fHero = new Font("Segoe UI", 17.5f * px, FontStyle.Bold, GraphicsUnit.Pixel);
            _fHeroV6 = new Font("Consolas", 12.2f * px, FontStyle.Bold, GraphicsUnit.Pixel);
            _fCardTitle = new Font(fam, 9.6f * px, FontStyle.Bold, GraphicsUnit.Pixel);
            _fBody = new Font(fam, 8.4f * px, FontStyle.Regular, GraphicsUnit.Pixel);
            _fSmall = new Font(fam, 7.6f * px, FontStyle.Regular, GraphicsUnit.Pixel);
            _fPill = new Font(fam, 8.0f * px, FontStyle.Bold, GraphicsUnit.Pixel);
            _fMono = new Font("Consolas", 8.2f * px, FontStyle.Regular, GraphicsUnit.Pixel);
            _fInput = new Font("Consolas", 9.0f * px, FontStyle.Regular, GraphicsUnit.Pixel);

            if (_tbTarget != null) { _tbTarget.Font = null; _tbTarget.Font = _fInput; }
            if (_tbProxy != null) { _tbProxy.Font = null; _tbProxy.Font = _fInput; }

            if (o0 != null) o0.Dispose(); if (o1 != null) o1.Dispose(); if (o2 != null) o2.Dispose();
            if (o3 != null) o3.Dispose(); if (o3b != null) o3b.Dispose(); if (o4 != null) o4.Dispose();
            if (o5 != null) o5.Dispose(); if (o6 != null) o6.Dispose(); if (o7 != null) o7.Dispose();
            if (o8 != null) o8.Dispose(); if (o9 != null) o9.Dispose();
        }

        private void DisposeFonts()
        {
            if (_fTitle != null) { _fTitle.Dispose(); _fTitle = null; }
            if (_fVer != null) { _fVer.Dispose(); _fVer = null; }
            if (_fSub != null) { _fSub.Dispose(); _fSub = null; }
            if (_fHero != null) { _fHero.Dispose(); _fHero = null; }
            if (_fHeroV6 != null) { _fHeroV6.Dispose(); _fHeroV6 = null; }
            if (_fCardTitle != null) { _fCardTitle.Dispose(); _fCardTitle = null; }
            if (_fBody != null) { _fBody.Dispose(); _fBody = null; }
            if (_fSmall != null) { _fSmall.Dispose(); _fSmall = null; }
            if (_fPill != null) { _fPill.Dispose(); _fPill = null; }
            if (_fMono != null) { _fMono.Dispose(); _fMono = null; }
            if (_fInput != null) { _fInput.Dispose(); _fInput = null; }
        }

        private void InitInputs()
        {
            _tbTarget = new TextBox
            {
                BorderStyle = BorderStyle.None,
                Font = _fInput,
                BackColor = _th.InputBg,
                ForeColor = _th.Text
            };
            _tbProxy = new TextBox
            {
                BorderStyle = BorderStyle.None,
                Font = _fInput,
                BackColor = _th.InputBg,
                ForeColor = _th.Text
            };

            KeyEventHandler onEnter = delegate(object s, KeyEventArgs e)
            {
                if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; StartScan(false); }
            };
            _tbTarget.KeyDown += onEnter;
            _tbProxy.KeyDown += onEnter;

            Controls.Add(_tbTarget);
            Controls.Add(_tbProxy);
            LayoutInputs();
            UpdateInputCueBanners();
        }

        private void UpdateInputCueBanners()
        {
            WinNative.SetCueBanner(_tbTarget, Loc.T(_lang, "IPv4 / IPv6 / Domain (Blank = My IP)", "IPv4 / IPv6 / Domain (Boş = Kendi IP)", "输入 IPv4 / IPv6 / 域名（留空 = 测本机/代理）"));
            WinNative.SetCueBanner(_tbProxy, Loc.T(_lang, "socks5://127.0.0.1:7890 (optional)", "socks5://127.0.0.1:7890 (opsiyonel)", "socks5://127.0.0.1:7890（可选）"));
        }

        private void ApplyThemeColors()
        {
            _th = ThemePalette.Create(_themeName);
            BackColor = _th.Bg;
            ForeColor = _th.Text;
            if (_tbTarget != null) { _tbTarget.BackColor = _th.InputBg; _tbTarget.ForeColor = _th.Text; }
            if (_tbProxy != null) { _tbProxy.BackColor = _th.InputBg; _tbProxy.ForeColor = _th.Text; }
            if (IsHandleCreated) WinNative.ApplyTitleBarTheme(Handle, _th.IsDark, _th.Bg, _th.Text);
            Invalidate();
        }

        private void LayoutInputs()
        {
            if (_tbTarget == null || _tbProxy == null) return;
            int pad = S(16);
            int barY = S(56) + S(12);
            int rightReserve = S(320);
            int avail = Math.Max(S(260), ClientSize.Width - pad * 2 - rightReserve);
            int tW = (int)(avail * 0.50f);
            int pW = Math.Max(S(130), avail - tW - S(10));

            int tx = pad + S(62);
            int innerY = barY + S(7);
            int ih = S(18);
            _tbTarget.SetBounds(tx, innerY, Math.Max(S(80), tW - S(68)), ih);

            int px = pad + tW + S(10) + S(54);
            _tbProxy.SetBounds(px, innerY, Math.Max(S(70), pW - S(60)), ih);
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            LayoutInputs();
            ClampScroll();
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            _scale = ComputeScale();
            RebuildFonts();
            ApplyClampedBounds(false);
            LayoutInputs();
            UpdateInputCueBanners();
            WinNative.ApplyTitleBarTheme(Handle, _th.IsDark, _th.Bg, _th.Text);
            WinNative.AllowWakeMessage(Handle);
            if (!_launch.DemoMode) StartScan(string.IsNullOrEmpty(_tbTarget.Text));
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == WinNative.WM_DPICHANGED)
            {
                int newDpi = m.WParam.ToInt32() & 0xFFFF;
                if (newDpi >= 72 && newDpi <= 480)
                {
                    _scale = newDpi / 96f;
                    RebuildFonts();
                    ApplyClampedBounds(false);
                    try
                    {
                        if (m.LParam != IntPtr.Zero)
                        {
                            WinNative.RECT r = (WinNative.RECT)Marshal.PtrToStructure(m.LParam, typeof(WinNative.RECT));
                            Bounds = Rectangle.FromLTRB(r.Left, r.Top, r.Right, r.Bottom);
                        }
                    }
                    catch { }
                    LayoutInputs();
                    Invalidate();
                }
            }
            else if (WinNative.WM_SHOW_EXISTING != 0 && (uint)m.Msg == WinNative.WM_SHOW_EXISTING)
            {
                if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
                Activate();
                BringToFront();
                return;
            }
            base.WndProc(ref m);
        }

        protected override void OnMouseWheel(MouseEventArgs e)
        {
            base.OnMouseWheel(e);
            _scrollY -= (e.Delta > 0 ? S(48) : -S(48));
            ClampScroll();
            Invalidate();
        }

        private void ClampScroll()
        {
            int bodyTop = S(142);
            int viewH = Math.Max(S(200), ClientSize.Height - bodyTop - S(42));
            int maxScroll = Math.Max(0, _contentHeight - viewH);
            if (_scrollY < 0) _scrollY = 0;
            if (_scrollY > maxScroll) _scrollY = maxScroll;
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            base.OnKeyDown(e);
            if (e.KeyCode == Keys.F5) { StartScan(false); e.Handled = true; }
            else if (e.Control && e.KeyCode >= Keys.D1 && e.KeyCode <= Keys.D5)
            {
                _activeTab = (int)(e.KeyCode - Keys.D1);
                _scrollY = 0;
                Invalidate();
                e.Handled = true;
            }
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            _cancelFlag = true;
            base.OnFormClosing(e);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _cancelFlag = true;
                if (_uiTimer != null) { _uiTimer.Stop(); _uiTimer.Dispose(); _uiTimer = null; }
            }
            base.Dispose(disposing);
            if (disposing) DisposeFonts();
        }

        private void SafeUi(Action act)
        {
            if (IsDisposed || Disposing || !IsHandleCreated) return;
            try
            {
                BeginInvoke((MethodInvoker)delegate
                {
                    if (IsDisposed || Disposing) return;
                    act();
                });
            }
            catch { }
        }

        private void ShowToast(string msg, Color col)
        {
            _toastText = msg ?? "";
            _toastColor = col;
            _toastUntil = DateTime.UtcNow.AddSeconds(4.5);
            Invalidate();
        }

        private void StartScan(bool forceSelf)
        {
            if (_scanning) return;
            if (_launch.DemoMode)
            {
                _report = ForensicEngine.BuildDemoReport();
                ShowToast(Loc.T(_lang, "Demo forensic report loaded.", "Demo analiz raporu yüklendi.", "已加载演示检测报告。"), _th.Good);
                return;
            }

            if (forceSelf) _tbTarget.Text = "";
            string target = (_tbTarget.Text ?? "").Trim();
            string proxyRaw = (_tbProxy.Text ?? "").Trim();
            ProxySpec proxy = null;
            if (!string.IsNullOrEmpty(proxyRaw))
            {
                proxy = ProxySpec.Parse(proxyRaw);
                if (proxy == null)
                {
                    ShowToast(Loc.T(_lang, "Invalid proxy format. Use socks5://host:port or http://host:port",
                        "Geçersiz proxy biçimi. socks5://host:port veya http://host:port yazın.",
                        "代理格式无效，请使用 socks5://host:port 或 http://host:port"), _th.Danger);
                    return;
                }
            }

            _cfg.LastProxy = proxyRaw;
            _cfg.Save();

            _scanning = true;
            _cancelFlag = false;
            _progressPct = 4;
            _progressText = Loc.T(_lang, "Launching forensic probes...", "Adli ağ sorguları başlatılıyor...", "正在并发启动全链路检测...");
            Invalidate();

            bool traceOn = _cfg.IncludeTrace;
            ThreadPool.QueueUserWorkItem(delegate
            {
                IpForensicReport rep = _engine.RunFullScan(
                    target, proxy, traceOn,
                    delegate { return _cancelFlag; },
                    delegate(string msg, int pct)
                    {
                        _progressText = msg;
                        _progressPct = pct;
                        SafeUi(delegate { Invalidate(); });
                    });

                SafeUi(delegate
                {
                    _scanning = false;
                    if (_cancelFlag)
                    {
                        ShowToast(Loc.T(_lang, "Scan canceled.", "Tarama iptal edildi.", "检测已取消。"), _th.Warn);
                    }
                    else
                    {
                        _report = rep;
                        _scrollY = 0;
                        if (string.IsNullOrEmpty(rep.ResolvedIp) || rep.ResolvedIp == "(Unreachable)")
                        {
                            ShowToast(Loc.T(_lang, "Could not resolve IP (check internet or proxy).",
                                "IP çözülemedi (internet veya proxy bağlantısını kontrol edin).",
                                "无法解析目标 IP（请检查网络或代理设置）。"), _th.Danger);
                        }
                        else
                        {
                            ShowToast(Loc.T(_lang,
                                Loc.F("Checked {0} in {1} ms · Grade {2} ({3}/100 Risk)", rep.ResolvedIp, rep.ScanDurationMs, rep.PurityGrade, rep.CompositeRiskScore),
                                Loc.F("{0} analizi {1} ms · Not {2} (Risk {3}/100)", rep.ResolvedIp, rep.ScanDurationMs, rep.PurityGrade, rep.CompositeRiskScore),
                                Loc.F("已完成 {0} 深度体检（{1} ms）· 评级 {2}（风险 {3}/100）", rep.ResolvedIp, rep.ScanDurationMs, rep.PurityGrade, rep.CompositeRiskScore)),
                                RiskColor(rep.CompositeRiskScore));
                        }
                    }
                    Invalidate();
                });
            });
        }

        private Color RiskColor(int risk)
        {
            if (risk <= 22) return _th.Good;
            if (risk <= 50) return _th.Warn;
            return _th.Danger;
        }

        private int MeasurePillW(Graphics g, string text, Font f, int padX)
        {
            return (int)Math.Ceiling(g.MeasureString(text, f).Width) + S(padX * 2);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            g.Clear(_th.Bg);
            _hitRects.Clear();

            int pad = S(16);
            int right = ClientSize.Width - pad;

            using (StringFormat sfNear = new StringFormat(StringFormatFlags.NoWrap))
            using (StringFormat sfCenter = new StringFormat(StringFormatFlags.NoWrap))
            using (StringFormat sfFar = new StringFormat(StringFormatFlags.NoWrap))
            using (StringFormat sfWrap = new StringFormat())
            {
                sfNear.LineAlignment = StringAlignment.Center;
                sfNear.Trimming = StringTrimming.EllipsisCharacter;
                sfCenter.Alignment = StringAlignment.Center;
                sfCenter.LineAlignment = StringAlignment.Center;
                sfFar.Alignment = StringAlignment.Far;
                sfFar.LineAlignment = StringAlignment.Center;
                sfWrap.Trimming = StringTrimming.EllipsisWord;

                // ── 1. HEADER BAR ──
                int hdrH = S(54);
                using (SolidBrush bHdr = new SolidBrush(_th.Surface))
                using (Pen pB = new Pen(_th.Border, 1f))
                {
                    g.FillRectangle(bHdr, 0, 0, ClientSize.Width, hdrH);
                    g.DrawLine(pB, 0, hdrH - 1, ClientSize.Width, hdrH - 1);
                }

                RectangleF icoRc = new RectangleF(pad, S(12), S(30), S(30));
                ThemePalette.FillRounded(g, icoRc, S(8), _th.SurfaceAlt);
                ThemePalette.DrawRounded(g, icoRc, S(8), _th.Accent, 1.3f);
                DrawLensMark(g, icoRc);

                int titleX = pad + S(38);
                SizeF tSz = g.MeasureString("IPLens", _fTitle);
                using (SolidBrush bt = new SolidBrush(_th.Text))
                    g.DrawString("IPLens", _fTitle, bt, new RectangleF(titleX, S(5), tSz.Width + S(8), S(25)), sfNear);

                string verTxt = "v" + AppVersion;
                float vw = g.MeasureString(verTxt, _fVer).Width + S(10);
                RectangleF verRc = new RectangleF(titleX + tSz.Width + S(4), S(10), vw, S(17));
                ThemePalette.FillRounded(g, verRc, S(5), Color.FromArgb(26, _th.Accent));
                using (SolidBrush bv = new SolidBrush(_th.Accent))
                    g.DrawString(verTxt, _fVer, bv, verRc, sfCenter);

                int rx = right;
                int btnH = S(27);
                int btnY = (hdrH - btnH) / 2;

                int l1 = S(30), l2 = S(30), l3 = S(38);
                Rectangle langOuter = new Rectangle(rx - (l1 + l2 + l3), btnY, l1 + l2 + l3, btnH);
                ThemePalette.FillRounded(g, langOuter, S(6), _th.SurfaceAlt);
                ThemePalette.DrawRounded(g, langOuter, S(6), _th.Border, 1f);
                DrawLangSeg(g, new Rectangle(langOuter.X, btnY, l1, btnH), "EN", "en", sfCenter);
                DrawLangSeg(g, new Rectangle(langOuter.X + l1, btnY, l2, btnH), "TR", "tr", sfCenter);
                DrawLangSeg(g, new Rectangle(langOuter.X + l1 + l2, btnY, l3, btnH), "中文", "zh", sfCenter);
                rx = langOuter.Left - S(7);

                string thLbl = _themeName == "light" ? Loc.T(_lang, "Theme: Light", "Tema: Açık", "主题：浅色")
                    : (_themeName == "slate" ? Loc.T(_lang, "Theme: Slate", "Tema: Slate", "主题：深蓝")
                    : Loc.T(_lang, "Theme: Fluent", "Tema: Fluent", "主题：原生暗色"));
                int thW = MeasurePillW(g, thLbl, _fPill, 8);
                Rectangle thRc = new Rectangle(rx - thW, btnY, thW, btnH);
                DrawPill(g, "hdr_theme", thRc, thLbl, _th.Muted, false, sfCenter);
                rx = thRc.Left - S(7);

                string expJson = "JSON";
                int ejW = MeasurePillW(g, expJson, _fPill, 8);
                Rectangle ejRc = new Rectangle(rx - ejW, btnY, ejW, btnH);
                DrawPill(g, "hdr_json", ejRc, expJson, _th.Violet, false, sfCenter);
                rx = ejRc.Left - S(6);

                string expMd = Loc.T(_lang, "Copy MD", "MD Kopyala", "复制 MD");
                int emW = MeasurePillW(g, expMd, _fPill, 8);
                Rectangle emRc = new Rectangle(rx - emW, btnY, emW, btnH);
                DrawPill(g, "hdr_md", emRc, expMd, _th.Good, false, sfCenter);
                rx = emRc.Left - S(8);

                string subTxt = Loc.T(_lang, "IANA Genesis, 8-DB Purity, BGP/RPKI, RDAP/WHOIS, Shodan, DNSBL & SOCKS5 Suite",
                    "IANA Fabrika Çıkışı, 8-DB Saflık, BGP/RPKI, RDAP/WHOIS, Shodan, DNSBL & SOCKS5 Paketi",
                    "IANA 出厂溯源 · 8 库纯净度 · BGP/RPKI · RDAP/WHOIS · 暴露端口与 SOCKS5 全链路体检");
                using (SolidBrush bs = new SolidBrush(_th.Muted))
                    g.DrawString(subTxt, _fSub, bs, new RectangleF(titleX, S(30), Math.Max(S(80), rx - titleX - S(6)), S(18)), sfNear);

                // ── 2. TARGET & PROXY INPUT TOOLBAR ──
                int barY = hdrH + S(10);
                int barH = S(32);
                int rightReserve = S(320);
                int avail = Math.Max(S(260), ClientSize.Width - pad * 2 - rightReserve);
                int tW = (int)(avail * 0.50f);
                int pW = Math.Max(S(130), avail - tW - S(10));

                Rectangle targetBox = new Rectangle(pad, barY, tW, barH);
                ThemePalette.FillRounded(g, targetBox, S(6), _th.InputBg);
                ThemePalette.DrawRounded(g, targetBox, S(6), _th.BorderLight, 1f);
                using (SolidBrush bl = new SolidBrush(_th.Subtle))
                    g.DrawString(Loc.T(_lang, "Target:", "Hedef:", "目标:"), _fPill, bl, new RectangleF(targetBox.X + S(8), barY, S(52), barH), sfNear);

                Rectangle proxyBox = new Rectangle(targetBox.Right + S(10), barY, pW, barH);
                ThemePalette.FillRounded(g, proxyBox, S(6), _th.InputBg);
                ThemePalette.DrawRounded(g, proxyBox, S(6), _th.Border, 1f);
                using (SolidBrush bl = new SolidBrush(_th.Subtle))
                    g.DrawString(Loc.T(_lang, "Proxy:", "Proxy:", "代理:"), _fPill, bl, new RectangleF(proxyBox.X + S(8), barY, S(44), barH), sfNear);

                int bx = proxyBox.Right + S(10);
                string scanLbl = _scanning ? Loc.T(_lang, "Stop", "Durdur", "停止") : Loc.T(_lang, "Check IP", "Analiz Et", "开始检测");
                int scanW = MeasurePillW(g, scanLbl, _fPill, 11);
                Rectangle scanRc = new Rectangle(bx, barY, scanW, barH);
                DrawActionBtn(g, _scanning ? "act_stop" : "act_scan", scanRc, scanLbl, _scanning ? _th.Danger : _th.Accent, true, sfCenter);
                bx = scanRc.Right + S(6);

                string myLbl = Loc.T(_lang, "My IP", "IP'm", "测本机");
                int myW = MeasurePillW(g, myLbl, _fPill, 9);
                Rectangle myRc = new Rectangle(bx, barY, myW, barH);
                DrawActionBtn(g, "act_myip", myRc, myLbl, _th.Good, false, sfCenter);
                bx = myRc.Right + S(6);

                string trLbl = Loc.T(_lang, "Trace: ", "Rota: ", "路由: ") + (_cfg.IncludeTrace ? Loc.T(_lang, "ON", "AÇIK", "开") : Loc.T(_lang, "OFF", "KAPALI", "关"));
                int trW = Math.Min(right - bx, MeasurePillW(g, trLbl, _fPill, 7));
                if (trW >= S(54))
                {
                    Rectangle trRc = new Rectangle(bx, barY, trW, barH);
                    DrawPill(g, "act_trace", trRc, trLbl, _cfg.IncludeTrace ? _th.Accent : _th.Muted, _cfg.IncludeTrace, sfCenter);
                }

                // ── 3. 5 NAVIGATION TABS + PROGRESS BAR ──
                int tabY = barY + barH + S(10);
                int tabH = S(30);
                string[] tabs = new string[]
                {
                    Loc.T(_lang, "Overview & Purity", "Özet & Saflık", "总览与纯净度"),
                    Loc.T(_lang, "Genesis, BGP & RDAP", "Fabrika Çıkışı & BGP", "出厂溯源与 BGP"),
                    Loc.T(_lang, "Security & DNSBL", "Güvenlik & Servisler", "安全、端口与黑名单"),
                    Loc.T(_lang, "Route & TLS", "Rota & TLS", "路由与 TLS 证书"),
                    Loc.T(_lang, "Proxy & Unlock", "Proxy & Erişim", "代理与流媒体/AI")
                };
                int tx = pad;
                for (int i = 0; i < tabs.Length; i++)
                {
                    int tw = MeasurePillW(g, tabs[i], _fPill, 10);
                    Rectangle tr = new Rectangle(tx, tabY, tw, tabH);
                    DrawPill(g, "tab_" + i, tr, tabs[i], _th.Accent, _activeTab == i, sfCenter);
                    tx = tr.Right + S(6);
                }

                if (_scanning)
                {
                    int progW = Math.Max(S(110), right - tx - S(8));
                    if (progW >= S(110))
                    {
                        Rectangle pt = new Rectangle(right - progW, tabY + S(10), progW, S(8));
                        ThemePalette.FillRounded(g, pt, S(4), _th.SurfaceAlt);
                        int fw = Math.Max(S(8), (int)(pt.Width * (_progressPct / 100.0)));
                        ThemePalette.FillRounded(g, new Rectangle(pt.X, pt.Y, fw, pt.Height), S(4), _th.Accent);
                    }
                }

                // ── 4. MAIN SCROLLABLE BODY ──
                int bodyTop = tabY + tabH + S(10);
                int footerH = S(36);
                Rectangle bodyClip = new Rectangle(pad, bodyTop, ClientSize.Width - pad * 2, Math.Max(S(180), ClientSize.Height - bodyTop - footerH - S(6)));

                Region oldClip = g.Clip;
                g.SetClip(bodyClip);
                int yEnd = PaintTabBody(g, bodyClip, sfNear, sfCenter, sfFar, sfWrap);
                _contentHeight = Math.Max(0, yEnd - (bodyClip.Y - _scrollY));
                g.Clip = oldClip;

                if (_contentHeight > bodyClip.Height + S(8))
                {
                    int trackH = bodyClip.Height;
                    int thumbH = Math.Max(S(28), (int)((trackH * (double)trackH) / _contentHeight));
                    int maxSc = Math.Max(1, _contentHeight - trackH);
                    int thumbY = bodyClip.Y + (int)((trackH - thumbH) * ((double)_scrollY / maxSc));
                    ThemePalette.FillRounded(g, new RectangleF(ClientSize.Width - S(8), thumbY, S(4), thumbH), S(2), _th.BorderLight);
                }

                // ── 5. FOOTER STATUS BAR ──
                int fy = ClientSize.Height - footerH;
                using (Pen pf = new Pen(_th.Border, 1f))
                    g.DrawLine(pf, 0, fy, ClientSize.Width, fy);

                bool showToast = !string.IsNullOrEmpty(_toastText) && DateTime.UtcNow < _toastUntil;
                string footLeft = _scanning ? (_progressText + " (" + _progressPct + "%)")
                    : (showToast ? _toastText
                    : Loc.T(_lang,
                        "Dual-Stack IPv4/IPv6 + Auto Clash Fake-IP DoH Bypass · Ctrl+1..5 switch tabs · Mouse wheel scrolls",
                        "Çift Yığın IPv4/IPv6 + Clash Fake-IP DoH Aşımı · Ctrl+1..5 sekme · Fare tekerleği ile kaydırın",
                        "支持 IPv4/IPv6 双栈与 Clash Fake-IP 自动 DoH 穿透 · Ctrl+1..5 切页 · 鼠标滚轮上下滚动"));
                using (SolidBrush bfl = new SolidBrush(_scanning ? _th.Accent : (showToast ? _toastColor : _th.Muted)))
                    g.DrawString(footLeft, _fSmall, bfl, new RectangleF(pad, fy, ClientSize.Width - pad * 2 - S(160), footerH), sfNear);

                string footRight = Loc.T(_lang, "Zero-Key · MIT Open Source", "Anahtarsız · MIT Açık Kaynak", "免 Key · MIT 开源");
                using (SolidBrush bfr = new SolidBrush(_th.Subtle))
                    g.DrawString(footRight, _fSmall, bfr, new RectangleF(right - S(160), fy, S(160), footerH), sfFar);
            }
        }

        private int PaintTabBody(Graphics g, Rectangle area, StringFormat sfNear, StringFormat sfCenter, StringFormat sfFar, StringFormat sfWrap)
        {
            int x = area.X;
            int w = area.Width;
            int y = area.Y - _scrollY;

            if (_report == null || string.IsNullOrEmpty(_report.ResolvedIp))
            {
                Rectangle emptyRc = new Rectangle(x, area.Y, w, area.Height);
                ThemePalette.FillRounded(g, emptyRc, S(10), _th.Surface);
                ThemePalette.DrawRounded(g, emptyRc, S(10), _th.Border, 1f);
                string msg = _scanning
                    ? Loc.T(_lang, "Running deep parallel IP forensic probes...", "Derin paralel IP adli sorguları çalışıyor...", "正在并发执行全链路 IP 深度体检...")
                    : Loc.T(_lang, "Enter an IPv4, IPv6, domain, or click My IP to start a full forensic checkup.",
                        "Tam adli analiz için bir IPv4, IPv6, domain yazın veya IP'm butonuna tıklayın.",
                        "输入任意 IPv4、IPv6、域名或点击「测本机」立即开始深度体检。");
                using (SolidBrush b = new SolidBrush(_th.Muted))
                    g.DrawString(msg, _fBody, b, emptyRc, sfCenter);
                return area.Bottom;
            }

            if (_activeTab == 0) return PaintOverviewTab(g, x, y, w, sfNear, sfCenter, sfFar, sfWrap);
            if (_activeTab == 1) return PaintBgpRdapTab(g, x, y, w, sfNear, sfCenter, sfFar);
            if (_activeTab == 2) return PaintSecurityTab(g, x, y, w, sfNear, sfCenter, sfFar);
            if (_activeTab == 3) return PaintRouteTlsTab(g, x, y, w, sfNear, sfCenter, sfFar);
            return PaintProxyUnlockTab(g, x, y, w, sfNear, sfCenter, sfFar);
        }

        // ── TAB 0: OVERVIEW, PURITY SCORE, FLAGS, RISK FACTORS & 8-DB GEO CROSS-CHECK ──
        private int PaintOverviewTab(Graphics g, int x, int y, int w, StringFormat sfNear, StringFormat sfCenter, StringFormat sfFar, StringFormat sfWrap)
        {
            IpForensicReport r = _report;
            Color rcCol = RiskColor(r.CompositeRiskScore);

            int heroH = S(114);
            Rectangle heroRc = new Rectangle(x, y, w, heroH);
            ThemePalette.FillRounded(g, heroRc, S(10), _th.Surface);
            ThemePalette.DrawRounded(g, heroRc, S(10), _th.Border, 1f);
            ThemePalette.FillRounded(g, new RectangleF(x + S(1), y + S(12), S(4), heroH - S(24)), S(2), rcCol);

            int gb = S(78);
            Rectangle gradeRc = new Rectangle(x + S(16), y + S(18), gb, gb);
            ThemePalette.FillRounded(g, gradeRc, S(12), Color.FromArgb(24, rcCol));
            ThemePalette.DrawRounded(g, gradeRc, S(12), rcCol, 1.5f);
            using (SolidBrush bg = new SolidBrush(rcCol))
            {
                g.DrawString(r.PurityGrade, _fHero, bg, new RectangleF(gradeRc.X, gradeRc.Y + S(10), gb, S(34)), sfCenter);
                g.DrawString(Loc.F("Risk {0}/100", r.CompositeRiskScore), _fSmall, bg, new RectangleF(gradeRc.X, gradeRc.Y + S(48), gb, S(18)), sfCenter);
            }

            int mx = gradeRc.Right + S(16);
            int mw = w - (mx - x) - S(16);
            Font ipFont = r.ResolvedIp.Length > 18 ? _fHeroV6 : _fHero;
            int maxIpW = Math.Min(S(340), Math.Max(S(140), mw - S(260)));
            int actualIpW = Math.Min(maxIpW, (int)Math.Ceiling(g.MeasureString(r.ResolvedIp, ipFont).Width) + S(4));
            using (SolidBrush bt = new SolidBrush(_th.Text))
                g.DrawString(r.ResolvedIp, ipFont, bt, new RectangleF(mx, y + S(12), actualIpW + S(4), S(30)), sfNear);

            int px = mx + actualIpW + S(8);
            string cpTxt = Loc.T(_lang, "Copy", "Kopyala", "复制");
            int cpW = MeasurePillW(g, cpTxt, _fPill, 7);
            if (px + cpW < x + w - S(12))
            {
                DrawPill(g, "act_copy_ip", new Rectangle(px, y + S(16), cpW, S(22)), cpTxt, _th.Accent, false, sfCenter);
                px += cpW + S(6);
            }
            string natTxt = r.FlagBogon ? Loc.T(_lang, "Reserved Space", "Ayrılmış Alan", "保留地址段")
                : (r.IsBroadcastIp
                    ? Loc.T(_lang, "Broadcast IP", "Broadcast IP", "广播 IP")
                    : Loc.T(_lang, "Native IP", "Yerel (Native) IP", "原生 IP"));
            int nw = MeasurePillW(g, natTxt, _fSmall, 8);
            if (px + nw < x + w - S(12))
            {
                DrawBadge(g, new RectangleF(px, y + S(17), nw, S(21)), natTxt, (r.IsBroadcastIp || r.FlagBogon) ? _th.Warn : _th.Good, sfCenter);
                px += nw + S(6);
            }
            string typeTxt = r.IpTypeLabel(_lang);
            int tw = MeasurePillW(g, typeTxt, _fSmall, 8);
            if (px + tw < x + w - S(12))
            {
                DrawBadge(g, new RectangleF(px, y + S(17), tw, S(21)), typeTxt, r.FlagDatacenter || r.FlagVpn || r.FlagProxy ? _th.Violet : _th.Accent, sfCenter);
                px += tw + S(6);
            }
            if (r.BypassedFakeIpViaDoh)
            {
                string dohTxt = Loc.T(_lang, "DoH Real-IP", "DoH Gerçek IP", "DoH 穿透真实IP");
                int dw = MeasurePillW(g, dohTxt, _fSmall, 7);
                if (px + dw < x + w - S(12))
                {
                    DrawBadge(g, new RectangleF(px, y + S(17), dw, S(21)), dohTxt, _th.Good, sfCenter);
                    px += dw + S(6);
                }
            }
            else if (!string.IsNullOrEmpty(r.ProxyUsed))
            {
                string prTxt = "Via " + r.ProxyUsed;
                int pw = MeasurePillW(g, prTxt, _fSmall, 7);
                if (px + pw < x + w - S(12))
                    DrawBadge(g, new RectangleF(px, y + S(17), pw, S(21)), prTxt, _th.Accent, sfCenter);
            }

            string locLine = string.Join(" · ", NonEmpty(new string[] {
                (r.City + (string.IsNullOrEmpty(r.Region) ? "" : ", " + r.Region)).Trim(' ', ','),
                r.Country + (string.IsNullOrEmpty(r.CountryCode) ? "" : " (" + r.CountryCode + ")"),
                r.Timezone,
                r.Coordinates
            }));
            using (SolidBrush bm = new SolidBrush(_th.Muted))
                g.DrawString(locLine, _fBody, bm, new RectangleF(mx, y + S(46), mw, S(20)), sfNear);

            string genesisHint = r.Genesis.Available && !string.IsNullOrEmpty(r.Genesis.Block)
                ? ("IANA " + r.Genesis.Block + (string.IsNullOrEmpty(r.Genesis.AllocationDate) ? "" : " (" + r.Genesis.AllocationDate + ")"))
                : "";
            string asnLine = string.Join("  |  ", NonEmpty(new string[] {
                ((string.IsNullOrEmpty(r.Asn) ? "" : r.Asn + " · ") + r.Isp + (!string.IsNullOrEmpty(r.Org) && r.Org != r.Isp ? (" (" + r.Org + ")") : "")).Trim(),
                r.NativeReason,
                genesisHint
            }));
            using (SolidBrush bs = new SolidBrush(_th.Subtle))
                g.DrawString(asnLine, _fSmall, bs, new RectangleF(mx, y + S(68), mw, S(18)), sfNear);

            int fx = mx;
            int fy = y + S(88);
            DrawFlagChip(g, ref fx, fy, x + w - S(12), "Datacenter", r.FlagDatacenter, _th.Warn, sfCenter);
            DrawFlagChip(g, ref fx, fy, x + w - S(12), "Anycast", r.FlagAnycast, _th.Accent, sfCenter);
            DrawFlagChip(g, ref fx, fy, x + w - S(12), "VPN", r.FlagVpn, _th.Danger, sfCenter);
            DrawFlagChip(g, ref fx, fy, x + w - S(12), "Proxy", r.FlagProxy, _th.Danger, sfCenter);
            DrawFlagChip(g, ref fx, fy, x + w - S(12), "Tor", r.FlagTor, _th.Danger, sfCenter);
            DrawFlagChip(g, ref fx, fy, x + w - S(12), "Mobile", r.FlagMobile, _th.Accent, sfCenter);
            DrawFlagChip(g, ref fx, fy, x + w - S(12), "RPKI:" + (string.IsNullOrEmpty(r.Bgp.RpkiStatus) ? "N/A" : r.Bgp.RpkiStatus.ToUpperInvariant()),
                string.Equals(r.Bgp.RpkiStatus, "invalid", StringComparison.OrdinalIgnoreCase), _th.Danger, sfCenter);
            DrawFlagChip(g, ref fx, fy, x + w - S(12), Loc.F("DNSBL {0}/{1}", r.DnsblListedCount, r.DnsblRows.Count), r.DnsblListedCount > 0, _th.Danger, sfCenter);

            y += heroH + S(12);

            int colGap = S(12);
            int halfW = (w - colGap) / 2;
            int factorRows = Math.Max(5, Math.Min(6, r.ScoreFactors.Count));
            int midH = S(42) + factorRows * S(25) + S(8);

            Rectangle leftCard = new Rectangle(x, y, halfW, midH);
            DrawCardShell(g, leftCard, Loc.T(_lang, "Transparent Risk Score Breakdown", "Şeffaf Risk Puanı Dökümü", "透明风险扣分明细（零黑箱）"), _th.Accent, sfNear);
            int ly = leftCard.Y + S(38);
            for (int i = 0; i < r.ScoreFactors.Count && i < 6; i++)
            {
                ScoreFactor sf = r.ScoreFactors[i];
                string lbl = Loc.T(_lang, sf.LabelEn, sf.LabelTr, sf.LabelZh);
                string deltaTxt = sf.Delta > 0 ? ("+" + sf.Delta) : "0";
                Color dCol = sf.Delta > 0 ? _th.Danger : _th.Good;
                using (SolidBrush b1 = new SolidBrush(_th.Text))
                using (SolidBrush b2 = new SolidBrush(dCol))
                using (SolidBrush b3 = new SolidBrush(_th.Subtle))
                {
                    g.DrawString(lbl, _fSmall, b1, new RectangleF(leftCard.X + S(14), ly, halfW - S(162), S(20)), sfNear);
                    g.DrawString(sf.Source, _fSmall, b3, new RectangleF(leftCard.Right - S(150), ly, S(104), S(20)), sfFar);
                    g.DrawString(deltaTxt, _fPill, b2, new RectangleF(leftCard.Right - S(44), ly, S(32), S(20)), sfFar);
                }
                ly += S(25);
            }

            Rectangle rightCard = new Rectangle(x + halfW + colGap, y, w - halfW - colGap, midH);
            DrawCardShell(g, rightCard, Loc.T(_lang, "Multi-Engine Purity & Factory Summary", "Çoklu Motor Saflık & Fabrika Özeti", "多引擎风控与出厂溯源摘要"), _th.Good, sfNear);
            int ry = rightCard.Y + S(38);
            if (r.IpPureFraudScore.HasValue)
            {
                DrawKvRow(g, rightCard, ref ry, Loc.T(_lang, "IPPure Fraud", "IPPure Sahtekarlık", "IPPure 欺诈分"),
                    r.IpPureFraudScore.Value + "/100 (" + (r.IpPureResidential == true ? Loc.T(_lang, "Residential", "Ev ISP", "住宅家宽") : Loc.T(_lang, "Hosting", "Sunucu", "机房托管")) + ")", sfNear, sfFar);
            }
            else
            {
                string genRow = r.Genesis.Available
                    ? (r.Genesis.Block + " · " + r.Genesis.Designation + (string.IsNullOrEmpty(r.Genesis.AllocationDate) ? "" : " (" + r.Genesis.AllocationDate + ")"))
                    : (string.IsNullOrEmpty(r.Rdap.Status) ? "N/A" : r.Rdap.Status);
                DrawKvRow(g, rightCard, ref ry, Loc.T(_lang, "IANA Genesis Origin", "IANA Fabrika Çıkışı", "IANA 出厂源头分配"), genRow, sfNear, sfFar);
            }
            DrawKvRow(g, rightCard, ref ry, Loc.T(_lang, "ipquery / proxycheck", "ipquery / proxycheck", "第三方风控评分"),
                (r.IpQueryRiskScore.HasValue ? ("ipquery:" + r.IpQueryRiskScore.Value) : "ipquery:-") + "  ·  " +
                (r.ProxyCheckRiskScore.HasValue ? ("pcheck:" + r.ProxyCheckRiskScore.Value + (string.IsNullOrEmpty(r.ProxyCheckType) ? "" : " (" + r.ProxyCheckType + ")")) : "pcheck:-"), sfNear, sfFar);
            DrawKvRow(g, rightCard, ref ry, Loc.T(_lang, "BGP / First Seen", "BGP / İlk Görülme", "BGP 前缀与首次出现"),
                r.Bgp.Available ? (r.Bgp.Prefix + " · " + (string.IsNullOrEmpty(r.Bgp.BgpFirstSeen) ? ("RPKI " + r.Bgp.RpkiStatus.ToUpperInvariant()) : (r.Bgp.BgpFirstSeen + " · RPKI " + r.Bgp.RpkiStatus.ToUpperInvariant()))) : "N/A", sfNear, sfFar);
            DrawKvRow(g, rightCard, ref ry, Loc.T(_lang, "ICMP Ping / TTL", "ICMP Ping / TTL", "ICMP 延迟与 TTL"),
                r.PingAvgMs >= 0 ? Loc.F("{0} ms (jitter {1} ms · TTL {2})", r.PingAvgMs, r.PingJitterMs, r.PingTtl) : Loc.T(_lang, "No ICMP reply", "ICMP yanıtı yok", "禁 Ping / 无响应"), sfNear, sfFar);
            DrawKvRow(g, rightCard, ref ry, Loc.T(_lang, "Live / Shodan Ports", "Canlı / Shodan Port", "实时开放 / Shodan 端口"),
                Loc.T(_lang,
                    Loc.F("{0} live · {1} Shodan · {2} CVE", r.LiveServices.Count, r.Shodan.OpenPorts.Count, r.Shodan.Vulns.Count),
                    Loc.F("{0} canlı · {1} Shodan · {2} CVE", r.LiveServices.Count, r.Shodan.OpenPorts.Count, r.Shodan.Vulns.Count),
                    Loc.F("{0} 实时开放 · {1} Shodan · {2} CVE", r.LiveServices.Count, r.Shodan.OpenPorts.Count, r.Shodan.Vulns.Count)), sfNear, sfFar);

            y += midH + S(12);

            int rowH = S(26);
            int tblH = S(42) + S(24) + Math.Max(1, r.GeoCrossCheck.Count) * rowH + S(10);
            Rectangle tblCard = new Rectangle(x, y, w, tblH);
            DrawCardShell(g, tblCard, Loc.T(_lang, "Multi-Database GeoIP & Purity Cross-Check (" + r.GeoCrossCheck.Count + " Sources)",
                "Çoklu Veritabanı GeoIP & Saflık Çapraz Doğrulaması (" + r.GeoCrossCheck.Count + " Kaynak)",
                "多库 GeoIP 定位与风控交叉验证（" + r.GeoCrossCheck.Count + " 个独立数据源）"), _th.Violet, sfNear);

            int ty = tblCard.Y + S(38);
            int c1 = x + S(14), c2 = x + S(130), c3 = x + S(290), c4 = x + S(470), c5 = x + w - S(210);
            DrawTableHeader(g, x + S(10), ty, w - S(20), S(22),
                new string[] {
                    Loc.T(_lang, "Source", "Kaynak", "数据源"),
                    Loc.T(_lang, "Country / Region", "Ülke / Bölge", "国家 / 地区"),
                    Loc.T(_lang, "City", "Şehir", "城市"),
                    Loc.T(_lang, "ISP / Organization", "ISP / Kurum", "运营商 / 所属机构"),
                    Loc.T(_lang, "Risk / Type Flags", "Risk / Tür Bayrakları", "属性与风控标记")
                },
                new int[] { c1, c2, c3, c4, c5 }, sfNear);
            ty += S(25);

            for (int i = 0; i < r.GeoCrossCheck.Count; i++)
            {
                GeoDbRow gr = r.GeoCrossCheck[i];
                if (i % 2 == 1)
                    ThemePalette.FillRounded(g, new RectangleF(x + S(10), ty, w - S(20), rowH - S(2)), S(4), _th.SurfaceAlt);
                using (SolidBrush bSrc = new SolidBrush(_th.Accent))
                using (SolidBrush bTxt = new SolidBrush(_th.Text))
                using (SolidBrush bMut = new SolidBrush(_th.Muted))
                {
                    g.DrawString(gr.Source, _fMono, bSrc, new RectangleF(c1, ty, S(112), rowH), sfNear);
                    g.DrawString((gr.CountryCode + " · " + gr.Region).Trim(' ', '·'), _fSmall, bTxt, new RectangleF(c2, ty, S(156), rowH), sfNear);
                    g.DrawString(gr.City, _fSmall, bTxt, new RectangleF(c3, ty, S(175), rowH), sfNear);
                    g.DrawString(gr.IspOrOrg, _fSmall, bMut, new RectangleF(c4, ty, Math.Max(S(80), c5 - c4 - S(8)), rowH), sfNear);
                    g.DrawString(gr.Flags, _fSmall, bTxt, new RectangleF(c5, ty, S(198), rowH), sfNear);
                }
                ty += rowH;
            }

            return y + tblH + S(12);
        }

        // ── TAB 1: IANA FACTORY GENESIS, ALLOCATION CHRONOLOGY, PACKET IDENTITY, BGP/RPKI & RDAP/WHOIS ──
        private int PaintBgpRdapTab(Graphics g, int x, int y, int w, StringFormat sfNear, StringFormat sfCenter, StringFormat sfFar)
        {
            IpForensicReport r = _report;

            // 1. Top Full-Width Card: IANA Factory Origin ("Fabrika Çıkışı") & Bit-Level Packet Identity!
            int genH = S(172);
            Rectangle genCard = new Rectangle(x, y, w, genH);
            DrawCardShell(g, genCard, Loc.T(_lang,
                "IANA Factory Origin (Genesis), Allocation Chronology & Packet Identity",
                "IANA Fabrika Çıkışı (Genesis), Tahsis Kronolojisi & Paket Kimliği",
                "IANA 出厂源头分配、历史流转时间线与底层包身份"), _th.Warn, sfNear);
            int gy = genCard.Y + S(40);

            string genStr = r.Genesis.Available
                ? (r.Genesis.Block + "  →  " + r.Genesis.Designation +
                   (string.IsNullOrEmpty(r.Genesis.AllocationDate) ? "" : ("  ·  " + r.Genesis.AllocationDate)) +
                   (string.IsNullOrEmpty(r.Genesis.Status) ? "" : ("  [" + r.Genesis.Status + "]")) +
                   (string.IsNullOrEmpty(r.Genesis.WhoisServer) ? "" : ("  ·  " + r.Genesis.WhoisServer)))
                : (string.IsNullOrEmpty(r.Bgp.IanaBlock) ? "N/A" : r.Bgp.IanaBlock);
            DrawKvRowWide(g, genCard, ref gy, Loc.T(_lang, "IANA Genesis Block", "IANA Fabrika Bloğu", "IANA 原始根地址块"), genStr, sfNear, sfFar);

            string chainStr = !string.IsNullOrEmpty(r.Genesis.AllocationChain)
                ? r.Genesis.AllocationChain
                : Loc.T(_lang, "Direct RIR Assignment", "Doğrudan RIR Tahsisi", "RIR 直接分配");
            DrawKvRowWide(g, genCard, ref gy, Loc.T(_lang, "Allocation Timeline", "Tahsis Kronolojisi", "历史分配流转链"), chainStr, sfNear, sfFar);

            DrawKvRowWide(g, genCard, ref gy, Loc.T(_lang, "BGP / CIDR Subnet", "Alt-Ağ (Subnet) Yapısı", "子网范围与容量"),
                string.IsNullOrEmpty(r.Packet.SubnetGeometry) ? "N/A" : r.Packet.SubnetGeometry, sfNear, sfFar);

            DrawKvRowWide(g, genCard, ref gy, Loc.T(_lang, "Numeric / Hex / ARPA", "Sayısal / Hex / ARPA", "十进制 / 十六进制 / ARPA"),
                r.Packet.IpVersion + "  ·  " + r.Packet.IntegerOrHex + "  ·  " + r.Packet.ReverseArpa, sfNear, sfFar);

            DrawKvRowWide(g, genCard, ref gy, Loc.T(_lang, "Binary Bits & Scope", "İkili (Binary) & Kapsam", "二进制位图与协议范围"),
                r.Packet.BinaryPrefix + "  ·  " + r.Packet.RfcScope, sfNear, sfFar);

            y += genH + S(12);

            // 2. Middle 2-Column Cards: RIPE Stat BGP/RPKI/First-Seen + Official RDAP/WHOIS Fusion
            int colGap = S(12);
            int halfW = (w - colGap) / 2;
            int cardH = S(292);

            Rectangle bgpCard = new Rectangle(x, y, halfW, cardH);
            DrawCardShell(g, bgpCard, Loc.T(_lang, "RIPE Stat — BGP Routing, First-Seen & RPKI", "RIPE Stat — BGP Anons, İlk Görülme & RPKI", "RIPE Stat — BGP 首次广播、全球可见度与 RPKI"), _th.Accent, sfNear);
            int cy = bgpCard.Y + S(40);
            DrawKvRow(g, bgpCard, ref cy, Loc.T(_lang, "BGP Prefix (CIDR)", "BGP Öneki (CIDR)", "BGP 广播前缀"), r.Bgp.Available ? (r.Bgp.Prefix + (r.Bgp.Announced ? " (Active)" : " (Withdrawn)")) : "N/A", sfNear, sfFar);
            DrawKvRow(g, bgpCard, ref cy, Loc.T(_lang, "BGP First / Last Seen", "BGP İlk / Son Görülme", "BGP 首次 / 最近出现"),
                string.IsNullOrEmpty(r.Bgp.BgpFirstSeen) ? "N/A" : (r.Bgp.BgpFirstSeen + "  →  " + (string.IsNullOrEmpty(r.Bgp.BgpLastSeen) ? "Now" : r.Bgp.BgpLastSeen)), sfNear, sfFar);
            string visTxt = r.Bgp.RisPeersTotal > 0
                ? Loc.F("{0}/{1} RIS Peers ({2}%)", r.Bgp.RisPeersSeeing, r.Bgp.RisPeersTotal, (r.Bgp.RisPeersSeeing * 100) / Math.Max(1, r.Bgp.RisPeersTotal))
                : "N/A";
            DrawKvRow(g, bgpCard, ref cy, Loc.T(_lang, "Global RIS Visibility", "Küresel BGP Görünürlüğü", "全球 RIS 路由可见度"), visTxt, sfNear, sfFar);
            DrawKvRow(g, bgpCard, ref cy, Loc.T(_lang, "Origin ASN", "Kaynak ASN", "源自治系统 ASN"), (r.Bgp.OriginAsn + " " + r.Bgp.AsnHolder).Trim(), sfNear, sfFar);
            DrawKvRow(g, bgpCard, ref cy, Loc.T(_lang, "RPKI ROA & IRR", "RPKI ROA & IRR Kaydı", "RPKI 签名与 IRR 路由库"),
                (string.IsNullOrEmpty(r.Bgp.RpkiStatus) ? "Unknown" : (r.Bgp.RpkiStatus.ToUpperInvariant() + " " + r.Bgp.RpkiMaxLength)).Trim() +
                (string.IsNullOrEmpty(r.Bgp.IrrRegistries) ? "" : (" · IRR:" + r.Bgp.IrrRegistries)), sfNear, sfFar);
            DrawKvRow(g, bgpCard, ref cy, Loc.T(_lang, "ASN Topology", "ASN Topolojisi", "ASN 互联拓扑"),
                r.Bgp.Available ? Loc.T(_lang, Loc.F("{0} Up · {1} Down · {2} Peers", r.Bgp.UpstreamsCount, r.Bgp.DownstreamsCount, r.Bgp.PeersTotalCount), Loc.F("{0} Üst · {1} Alt · {2} Komşu", r.Bgp.UpstreamsCount, r.Bgp.DownstreamsCount, r.Bgp.PeersTotalCount), Loc.F("上游 {0} · 下游 {1} · 邻居 {2}", r.Bgp.UpstreamsCount, r.Bgp.DownstreamsCount, r.Bgp.PeersTotalCount)) : "N/A", sfNear, sfFar);
            DrawKvRow(g, bgpCard, ref cy, Loc.T(_lang, "Authoritative RIR", "Yetkili RIR", "管辖注册局 RIR"), string.IsNullOrEmpty(r.Bgp.AuthoritativeRir) ? "N/A" : r.Bgp.AuthoritativeRir, sfNear, sfFar);
            DrawKvRow(g, bgpCard, ref cy, Loc.T(_lang, "IANA Block", "IANA Bloğu", "IANA 地址块"), string.IsNullOrEmpty(r.Bgp.IanaBlock) ? "N/A" : r.Bgp.IanaBlock, sfNear, sfFar);
            DrawKvRow(g, bgpCard, ref cy, Loc.T(_lang, "Abuse Contacts", "Abuse İletişim", "Abuse 投诉邮箱"), r.Bgp.AbuseContacts.Count > 0 ? string.Join(", ", r.Bgp.AbuseContacts.ToArray()) : "N/A", sfNear, sfFar);

            Rectangle rdapCard = new Rectangle(x + halfW + colGap, y, w - halfW - colGap, cardH);
            DrawCardShell(g, rdapCard, Loc.T(_lang, "Official RIR RDAP + Authoritative WHOIS", "Resmi RIR RDAP + Yetkili WHOIS Kaydı", "官方 RIR RDAP 与权威 WHOIS 档案"), _th.Good, sfNear);
            int ry = rdapCard.Y + S(40);
            DrawKvRow(g, rdapCard, ref ry, Loc.T(_lang, "NetName / Handle", "Ağ Adı / Kayıt Kodu", "网络名称与句柄"),
                string.Join(" · ", NonEmpty(new string[] { r.Rdap.NetName, r.Rdap.Handle })), sfNear, sfFar);
            DrawKvRow(g, rdapCard, ref ry, Loc.T(_lang, "Allocation Status", "Tahsis Statüsü", "地址块分配类型"), string.IsNullOrEmpty(r.Rdap.Status) ? "N/A" : r.Rdap.Status, sfNear, sfFar);
            DrawKvRow(g, rdapCard, ref ry, Loc.T(_lang, "Maintainer (mnt-by)", "Sorumlu (mnt-by)", "维护者句柄 (mnt-by)"), string.IsNullOrEmpty(r.Rdap.Maintainer) ? "N/A" : r.Rdap.Maintainer, sfNear, sfFar);
            DrawKvRow(g, rdapCard, ref ry, Loc.T(_lang, "IP Allocation Range", "IP Tahsis Aralığı", "IP 分配地址段"), string.IsNullOrEmpty(r.Rdap.IpRange) ? "N/A" : r.Rdap.IpRange, sfNear, sfFar);
            DrawKvRow(g, rdapCard, ref ry, Loc.T(_lang, "RDAP CIDR", "RDAP CIDR", "RDAP 子网段"), string.IsNullOrEmpty(r.Rdap.Cidr) ? "N/A" : r.Rdap.Cidr, sfNear, sfFar);
            DrawKvRow(g, rdapCard, ref ry, Loc.T(_lang, "RIR Country (Native)", "RIR Ülkesi (Native)", "RIR 注册国家"), string.IsNullOrEmpty(r.Rdap.RegisteredCountry) ? "N/A" : (r.Rdap.RegisteredCountry + " vs Geo " + r.CountryCode), sfNear, sfFar);
            DrawKvRow(g, rdapCard, ref ry, Loc.T(_lang, "Organization", "Organizasyon", "注册机构"), string.IsNullOrEmpty(r.Rdap.OrgName) ? "N/A" : r.Rdap.OrgName, sfNear, sfFar);
            DrawKvRow(g, rdapCard, ref ry, Loc.T(_lang, "Registered / Updated", "İlk Kayıt / Güncelleme", "注册 / 最近变更日期"),
                (string.IsNullOrEmpty(r.Rdap.RegDate) ? "-" : r.Rdap.RegDate) + "  /  " + (string.IsNullOrEmpty(r.Rdap.LastChanged) ? "-" : r.Rdap.LastChanged), sfNear, sfFar);
            DrawKvRow(g, rdapCard, ref ry, Loc.T(_lang, "RDAP Abuse Email", "RDAP Abuse E-posta", "RDAP 投诉邮箱"), string.IsNullOrEmpty(r.Rdap.AbuseEmail) ? "N/A" : r.Rdap.AbuseEmail, sfNear, sfFar);

            y += cardH + S(12);

            // 3. Bottom Card: Neighboring Upstream / Peer ASNs
            int nbH = S(92);
            Rectangle nbCard = new Rectangle(x, y, w, nbH);
            DrawCardShell(g, nbCard, Loc.T(_lang, "BGP Top Upstream & Peer Neighbors", "BGP Üst Akış & Komşu ASN'ler", "BGP 核心上游与互联邻居 ASN"), _th.Violet, sfNear);
            int nx = x + S(14);
            int ny = nbCard.Y + S(42);
            if (r.Bgp.TopNeighbors.Count == 0)
            {
                using (SolidBrush bm = new SolidBrush(_th.Muted))
                    g.DrawString(Loc.T(_lang, "No neighbor ASN topology data returned.", "Komşu ASN topoloji verisi dönmedi.", "暂无上游/邻居 ASN 拓扑记录。"),
                        _fSmall, bm, new RectangleF(nx, ny, w - S(28), S(24)), sfNear);
            }
            else
            {
                for (int i = 0; i < r.Bgp.TopNeighbors.Count; i++)
                {
                    string nb = r.Bgp.TopNeighbors[i];
                    int nw = MeasurePillW(g, nb, _fMono, 8);
                    if (nx + nw > x + w - S(14)) break;
                    DrawBadge(g, new RectangleF(nx, ny, nw, S(24)), nb, nb.StartsWith("UP:") ? _th.Accent : _th.Violet, sfCenter);
                    nx += nw + S(8);
                }
            }
            return y + nbH + S(12);
        }

        // ── TAB 2: LIVE TCP SERVICES & BANNERS, SHODAN INTERNETDB, PTR/FCRDNS & 14 LIVE DNSBLs ──
        private int PaintSecurityTab(Graphics g, int x, int y, int w, StringFormat sfNear, StringFormat sfCenter, StringFormat sfFar)
        {
            IpForensicReport r = _report;
            int colGap = S(12);
            int halfW = (w - colGap) / 2;
            int topH = S(178);

            Rectangle shCard = new Rectangle(x, y, halfW, topH);
            DrawCardShell(g, shCard, Loc.T(_lang, "Shodan InternetDB — Exposed Ports & CVEs", "Shodan InternetDB — Açık Portlar & CVE'ler", "Shodan InternetDB — 暴露端口与已知漏洞"), _th.Warn, sfNear);
            int sy = shCard.Y + S(40);
            string portsTxt = r.Shodan.OpenPorts.Count == 0 ? Loc.T(_lang, "(none indexed)", "(kayıt yok)", "（无索引端口）") : string.Join(", ", r.Shodan.OpenPorts.ConvertAll(delegate(int p) { return p.ToString(); }).ToArray());
            DrawKvRow(g, shCard, ref sy, Loc.T(_lang, "Indexed Open Ports", "İndeksli Açık Portlar", "索引开放端口"), portsTxt, sfNear, sfFar);
            DrawKvRow(g, shCard, ref sy, Loc.T(_lang, "Threat / Service Tags", "Tehdit / Servis Etiketleri", "风险与服务标签"), r.Shodan.Tags.Count == 0 ? Loc.T(_lang, "(none)", "(yok)", "（无）") : string.Join(", ", r.Shodan.Tags.ToArray()), sfNear, sfFar);
            DrawKvRow(g, shCard, ref sy, Loc.T(_lang, "Passive Hostnames", "Pasif Host Adları", "被动解析域名"), r.Shodan.Hostnames.Count == 0 ? Loc.T(_lang, "(none)", "(yok)", "（无）") : string.Join(", ", r.Shodan.Hostnames.ToArray()), sfNear, sfFar);
            DrawKvRow(g, shCard, ref sy, Loc.T(_lang, "CPE Fingerprints", "CPE Parmak İzleri", "CPE 软件指纹"), r.Shodan.Cpes.Count == 0 ? Loc.T(_lang, "(none)", "(yok)", "（无）") : string.Join(", ", r.Shodan.Cpes.ToArray()), sfNear, sfFar);
            DrawKvRow(g, shCard, ref sy, Loc.T(_lang, "Known CVEs", "Bilinen CVE Zafiyetleri", "已知 CVE 漏洞"), r.Shodan.Vulns.Count == 0 ? Loc.T(_lang, "0 CVEs (Clean)", "0 CVE (Temiz)", "0 个 CVE（安全）") : (r.Shodan.Vulns.Count + ": " + string.Join(", ", r.Shodan.Vulns.ToArray())), sfNear, sfFar);

            Rectangle dnsCard = new Rectangle(x + halfW + colGap, y, w - halfW - colGap, topH);
            DrawCardShell(g, dnsCard, Loc.T(_lang, "DNS Identity (PTR / FCrDNS) & Blacklist Summary", "DNS Kimliği (PTR / FCrDNS) & Kara Liste Özeti", "反向解析 (PTR / FCrDNS) 与黑名单汇总"), _th.Good, sfNear);
            int dy = dnsCard.Y + S(40);
            DrawKvRow(g, dnsCard, ref dy, Loc.T(_lang, "Reverse DNS (PTR)", "Ters DNS (PTR)", "反向解析 PTR"), string.IsNullOrEmpty(r.ReversePtr) ? Loc.T(_lang, "(no PTR record)", "(PTR kaydı yok)", "（无 PTR 记录）") : r.ReversePtr, sfNear, sfFar);
            DrawKvRow(g, dnsCard, ref dy, Loc.T(_lang, "Forward-Confirmed rDNS", "İleri Doğrulamalı rDNS", "前向确认 FCrDNS"), r.ForwardConfirmedRdns ? Loc.T(_lang, "PASS (Verified)", "GEÇTİ (Doğrulandı)", "通过 (双向一致)") : Loc.T(_lang, "Not confirmed", "Doğrulanmadı", "未通过 / 无 PTR"), sfNear, sfFar);
            DrawKvRow(g, dnsCard, ref dy, Loc.T(_lang, "DNSBL Hits (Listed)", "Kara Liste İsabeti", "黑名单命中数"), r.DnsblListedCount + Loc.T(_lang, " Listed", " Listeli", " 个命中"), sfNear, sfFar);
            DrawKvRow(g, dnsCard, ref dy, Loc.T(_lang, "DNSBL Clean", "Temiz Listeler", "未命中（安全）"), r.DnsblCleanCount + Loc.T(_lang, " Clean", " Temiz", " 个通过"), sfNear, sfFar);
            DrawKvRow(g, dnsCard, ref dy, Loc.T(_lang, "Skipped / IPv4-Only", "Atlanan / Genel DNS", "跳过（公共DNS/仅v4）"), r.DnsblSkippedCount.ToString(), sfNear, sfFar);

            y += topH + S(12);

            // Live Active TCP Services & OS / Server Banners Card!
            int svRows = Math.Max(1, (r.LiveServices.Count + 1) / 2);
            int svH = S(44) + svRows * S(26) + S(10);
            Rectangle svCard = new Rectangle(x, y, w, svH);
            DrawCardShell(g, svCard, Loc.T(_lang,
                "Live Active TCP Ports & SSH / HTTP Server Banners (Real-Time Probe)",
                "Canlı Açık TCP Portları & SSH / HTTP Sunucu Banner İzleri (Anlık Yoklama)",
                "实时 TCP 开放端口与 SSH 系统 / HTTP 服务指纹（秒测新开 VPS）"), _th.Violet, sfNear);

            if (r.LiveServices.Count == 0)
            {
                using (SolidBrush bm = new SolidBrush(_th.Muted))
                    g.DrawString(Loc.T(_lang,
                        "No standard TCP ports (21, 22, 25, 53, 80, 443, 3389, 8080, 8443) accepted direct connection.",
                        "Standart TCP portlarında (21, 22, 25, 53, 80, 443, 3389, 8080, 8443) doğrudan açık yanıt yok.",
                        "常规端口 (21, 22, 25, 53, 80, 443, 3389, 8080, 8443) 未检测到开放连接或被防火墙隐藏。"),
                        _fSmall, bm, new RectangleF(x + S(14), svCard.Y + S(40), w - S(28), S(24)), sfNear);
            }
            else
            {
                int scolW = (w - S(36)) / 2;
                for (int i = 0; i < r.LiveServices.Count; i++)
                {
                    LiveServiceRow ls = r.LiveServices[i];
                    int col = i % 2;
                    int row = i / 2;
                    int sx = x + S(14) + col * (scolW + S(12));
                    int sry = svCard.Y + S(40) + row * S(26);
                    ThemePalette.FillRounded(g, new RectangleF(sx, sry, scolW, S(24)), S(4), _th.SurfaceAlt);
                    string pTag = ls.Port + "/" + ls.ServiceName;
                    int pW = MeasurePillW(g, pTag, _fMono, 6);
                    DrawBadge(g, new RectangleF(sx + S(4), sry + S(2), pW, S(20)), pTag, _th.Good, sfCenter);
                    string bTxt = string.IsNullOrEmpty(ls.Banner) ? Loc.T(_lang, "OPEN (TCP SYN-ACK)", "AÇIK (TCP SYN-ACK)", "开放 (TCP 已连接)") : ls.Banner;
                    using (SolidBrush bt = new SolidBrush(_th.Text))
                        g.DrawString(bTxt, _fMono, bt, new RectangleF(sx + pW + S(12), sry, Math.Max(S(60), scolW - pW - S(18)), S(24)), sfNear);
                }
            }

            y += svH + S(12);

            // 14 Live DNSBL Matrix
            int rowsPerCol = (r.DnsblRows.Count + 1) / 2;
            int rowH = S(26);
            int blH = S(44) + Math.Max(1, rowsPerCol) * rowH + S(10);
            Rectangle blCard = new Rectangle(x, y, w, blH);
            DrawCardShell(g, blCard, Loc.T(_lang, "14 Live DNSBL Blacklist Audit (IPv4 & IPv6 Nibble UDP DNS)", "14 Canlı DNSBL Kara Liste Denetimi (IPv4 & IPv6 UDP DNS)", "14 个权威 DNSBL 黑名单实时直查（支持 IPv4 与 IPv6）"), _th.Accent, sfNear);

            int colW = (w - S(36)) / 2;
            for (int i = 0; i < r.DnsblRows.Count; i++)
            {
                DnsblRow dr = r.DnsblRows[i];
                int col = i / rowsPerCol;
                int row = i % rowsPerCol;
                int rx = x + S(14) + col * (colW + S(12));
                int ry = blCard.Y + S(40) + row * rowH;

                if (row % 2 == 1)
                    ThemePalette.FillRounded(g, new RectangleF(rx, ry, colW, rowH - S(2)), S(4), _th.SurfaceAlt);

                Color stCol = dr.Status == "Listed" ? _th.Danger : (dr.Status == "Skipped" ? _th.Warn : (dr.Status == "IPv4Only" ? _th.Subtle : _th.Good));
                string stTxt = dr.Status == "Listed" ? (Loc.T(_lang, "LISTED ", "LİSTELİ ", "命中 ") + dr.ReturnCode)
                    : (dr.Status == "Skipped" ? Loc.T(_lang, "Public DNS", "Genel DNS", "公共DNS跳过")
                    : (dr.Status == "IPv4Only" ? Loc.T(_lang, "IPv4-Only", "Sadece IPv4", "仅支持IPv4")
                    : Loc.T(_lang, "CLEAN", "TEMİZ", "未命中")));
                using (SolidBrush bz = new SolidBrush(_th.Text))
                using (SolidBrush bs = new SolidBrush(stCol))
                {
                    g.DrawString(dr.Zone, _fMono, bz, new RectangleF(rx + S(6), ry, colW - S(104), rowH), sfNear);
                    g.DrawString(stTxt, _fPill, bs, new RectangleF(rx + colW - S(100), ry, S(94), rowH), sfFar);
                }
            }
            return y + blH + S(12);
        }

        // ── TAB 3: DUAL-STACK ICMP PING, HOP-BY-HOP ASN TRACEROUTE & LIVE TLS :443 CERTIFICATE ──
        private int PaintRouteTlsTab(Graphics g, int x, int y, int w, StringFormat sfNear, StringFormat sfCenter, StringFormat sfFar)
        {
            IpForensicReport r = _report;
            int colGap = S(12);
            int halfW = (w - colGap) / 2;
            int topH = S(198);

            Rectangle pingCard = new Rectangle(x, y, halfW, topH);
            DrawCardShell(g, pingCard, Loc.T(_lang, "Native Win32 ICMPv4/v6 Ping & Backbone Path", "Yerel Win32 ICMPv4/v6 Ping & Omurga Hattı", "原生 Win32 双栈 ICMP 延迟、抖动与骨干网"), _th.Accent, sfNear);
            int py = pingCard.Y + S(40);
            int loss = r.PingSent > 0 ? ((r.PingSent - r.PingReceived) * 100 / r.PingSent) : 0;
            DrawKvRow(g, pingCard, ref py, Loc.T(_lang, "Latency (Min/Avg/Max)", "Gecikme (Min/Ort/Maks)", "往返延迟 (最小/平均/最大)"), r.PingAvgMs >= 0 ? Loc.F("{0} / {1} / {2} ms", r.PingMinMs, r.PingAvgMs, r.PingMaxMs) : Loc.T(_lang, "ICMP Blocked / Timeout", "ICMP Engelli / Zaman Aşımı", "禁 Ping / 超时"), sfNear, sfFar);
            DrawKvRow(g, pingCard, ref py, Loc.T(_lang, "Jitter / Packet Loss", "Jitter / Paket Kaybı", "网络抖动 / 丢包率"), r.PingAvgMs >= 0 ? Loc.F("{0} ms  ·  {1}% ({2}/{3})", r.PingJitterMs, loss, r.PingReceived, r.PingSent) : "100%", sfNear, sfFar);
            DrawKvRow(g, pingCard, ref py, Loc.T(_lang, "Reply TTL / OS Hint", "Yanıt TTL / OS Tahmini", "响应 TTL / 系统推断"), r.PingTtl > 0 ? (r.PingTtl + " (" + r.OsTtlHint + ")") : "N/A", sfNear, sfFar);
            DrawKvRow(g, pingCard, ref py, Loc.T(_lang, "Detected Backbones", "Tespit Edilen Omurga", "识别到的骨干网线路"), r.DetectedBackbones.Count > 0 ? string.Join(" → ", r.DetectedBackbones.ToArray()) : Loc.T(_lang, "(Direct / Standard ISP)", "(Doğrudan / Standart ISP)", "（普通直连 / 标准运营商）"), sfNear, sfFar);
            DrawKvRow(g, pingCard, ref py, Loc.T(_lang, "Protocol Stack", "Protokol Yığını", "探测协议栈"), r.Packet.IpVersion, sfNear, sfFar);

            Rectangle tlsCard = new Rectangle(x + halfW + colGap, y, w - halfW - colGap, topH);
            DrawCardShell(g, tlsCard, Loc.T(_lang, "Live TCP :443 TLS Certificate & HTTPS Server", "Canlı TCP :443 TLS Sertifikası & HTTPS Sunucusu", "实时 TCP :443 TLS 证书链与 HTTPS 服务指纹"), _th.Good, sfNear);
            int ty = tlsCard.Y + S(40);
            if (!r.Tls.Reachable)
            {
                DrawKvRow(g, tlsCard, ref ty, Loc.T(_lang, "Status", "Durum", "端口状态"), Loc.T(_lang, "Port 443 closed or non-TLS", "Port 443 kapalı veya TLS yok", "443 端口未开放或非 TLS"), sfNear, sfFar);
            }
            else
            {
                string protoChain = r.Tls.Protocol + " · " + (r.Tls.ChainValid ? Loc.T(_lang, "Trusted", "Güvenilir", "受信任") : Loc.T(_lang, "Untrusted", "Öz-İmzalı", "未受信任")) +
                    (string.IsNullOrEmpty(r.Tls.HttpsServerBanner) ? "" : (" · " + r.Tls.HttpsServerBanner));
                DrawKvRow(g, tlsCard, ref ty, Loc.T(_lang, "Protocol & Server", "Protokol & Sunucu", "协议与 Server 头"), protoChain, sfNear, sfFar);
                DrawKvRow(g, tlsCard, ref ty, Loc.T(_lang, "Subject", "Konu (Subject)", "证书主体 Subject"), r.Tls.Subject, sfNear, sfFar);
                DrawKvRow(g, tlsCard, ref ty, Loc.T(_lang, "Issuer", "Sertifika Makamı", "签发机构 Issuer"), r.Tls.Issuer, sfNear, sfFar);
                DrawKvRow(g, tlsCard, ref ty, Loc.T(_lang, "Validity", "Geçerlilik Süresi", "有效期范围"), r.Tls.NotBefore + " → " + r.Tls.NotAfter + Loc.F(" ({0}d)", r.Tls.DaysRemaining), sfNear, sfFar);
                DrawKvRow(g, tlsCard, ref ty, "SAN", string.IsNullOrEmpty(r.Tls.SanSummary) ? "(none)" : r.Tls.SanSummary, sfNear, sfFar);
            }

            y += topH + S(12);

            int rowH = S(26);
            int trH = S(42) + S(24) + Math.Max(1, r.Traceroute.Count) * rowH + S(10);
            Rectangle trCard = new Rectangle(x, y, w, trH);
            DrawCardShell(g, trCard, Loc.T(_lang, "Hop-by-Hop ICMPv4/v6 Traceroute with ASN & CN2 / 9929 / CMIN2 Tagging",
                "ASN & Omurga Etiketli Hop-by-Hop ICMPv4/v6 Traceroute",
                "逐跳去程路由追踪（支持 IPv4/IPv6，自动标注 CN2 GIA / AS9929 / CMIN2）"), _th.Violet, sfNear);

            int hy = trCard.Y + S(38);
            int c1 = x + S(14), c2 = x + S(62), c3 = x + S(214), c4 = x + S(292), c5 = x + w - S(168);
            DrawTableHeader(g, x + S(10), hy, w - S(20), S(22),
                new string[] {
                    Loc.T(_lang, "Hop", "Atlama", "跳数"),
                    Loc.T(_lang, "Router IP", "Yönlendirici IP", "节点 IP"),
                    Loc.T(_lang, "RTT", "Gecikme", "延迟"),
                    Loc.T(_lang, "ASN & Location", "ASN & Konum", "ASN 与地理位置"),
                    Loc.T(_lang, "Backbone", "Omurga", "线路级别")
                },
                new int[] { c1, c2, c3, c4, c5 }, sfNear);
            hy += S(25);

            if (r.Traceroute.Count == 0)
            {
                using (SolidBrush bm = new SolidBrush(_th.Muted))
                    g.DrawString(Loc.T(_lang, "Traceroute disabled or no ICMP replies.", "Rota takibi kapalı veya ICMP yanıtı yok.", "路由追踪已关闭或目标禁 Ping。"),
                        _fSmall, bm, new RectangleF(c1, hy, w - S(28), rowH), sfNear);
            }
            else
            {
                for (int i = 0; i < r.Traceroute.Count; i++)
                {
                    HopRow h = r.Traceroute[i];
                    if (i % 2 == 1)
                        ThemePalette.FillRounded(g, new RectangleF(x + S(10), hy, w - S(20), rowH - S(2)), S(4), _th.SurfaceAlt);
                    using (SolidBrush bNum = new SolidBrush(_th.Subtle))
                    using (SolidBrush bIp = new SolidBrush(_th.Text))
                    using (SolidBrush bRtt = new SolidBrush(h.RttMs >= 0 && h.RttMs < 80 ? _th.Good : (h.RttMs < 180 ? _th.Warn : _th.Danger)))
                    using (SolidBrush bAsn = new SolidBrush(_th.Muted))
                    {
                        g.DrawString("#" + h.Hop, _fMono, bNum, new RectangleF(c1, hy, S(42), rowH), sfNear);
                        g.DrawString(h.Ip, _fMono, bIp, new RectangleF(c2, hy, S(148), rowH), sfNear);
                        g.DrawString(h.RttMs >= 0 ? (h.RttMs + " ms") : "*", _fMono, h.RttMs >= 0 ? bRtt : bNum, new RectangleF(c3, hy, S(72), rowH), sfNear);
                        g.DrawString(h.AsnTag, _fSmall, bAsn, new RectangleF(c4, hy, Math.Max(S(100), c5 - c4 - S(8)), rowH), sfNear);
                    }
                    if (!string.IsNullOrEmpty(h.BackboneBadge))
                    {
                        bool prem = h.BackboneBadge.IndexOf("CN2", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    h.BackboneBadge.IndexOf("9929", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    h.BackboneBadge.IndexOf("CMIN2", StringComparison.OrdinalIgnoreCase) >= 0;
                        DrawBadge(g, new RectangleF(c5, hy + S(2), S(152), S(20)), h.BackboneBadge, prem ? _th.Good : _th.Accent, sfCenter);
                    }
                    hy += rowH;
                }
            }
            return y + trH + S(12);
        }

        // ── TAB 4: PROXY / VPN EXIT, LEAK AUDIT & 10 AI / STREAMING UNLOCK MATRIX ──
        private int PaintProxyUnlockTab(Graphics g, int x, int y, int w, StringFormat sfNear, StringFormat sfCenter, StringFormat sfFar)
        {
            IpForensicReport r = _report;
            int topH = S(170);
            int colGap = S(12);
            int halfW = (w - colGap) / 2;

            Rectangle leakCard = new Rectangle(x, y, halfW, topH);
            DrawCardShell(g, leakCard, Loc.T(_lang, "Exit Environment & Privacy Leak Audit", "Çıkış Ortamı & Gizlilik Sızıntı Denetimi", "出口环境与 DNS / 时区 / IPv6 泄漏检查"), _th.Warn, sfNear);
            int ly = leakCard.Y + S(40);
            DrawKvRow(g, leakCard, ref ly, Loc.T(_lang, "Active Proxy Mode", "Aktif Proxy Modu", "当前出口通道"), string.IsNullOrEmpty(r.ProxyUsed) ? (string.IsNullOrEmpty(r.SystemProxyDetected) ? Loc.T(_lang, "Direct Connection", "Doğrudan Bağlantı", "本地直连") : Loc.T(_lang, "System Proxy (", "Sistem Proxy (", "系统代理 (") + r.SystemProxyDetected + ")") : r.ProxyUsed, sfNear, sfFar);
            DrawKvRow(g, leakCard, ref ly, Loc.T(_lang, "IPv6 Exit / Split Leak", "IPv6 Çıkışı / Sızıntı", "IPv6 出口与分流检测"), string.IsNullOrEmpty(r.ExitIpv6) ? Loc.T(_lang, "No IPv6 Exit (IPv4 Only)", "IPv6 Çıkışı Yok (Sadece IPv4)", "无 IPv6 出口（纯 IPv4）") : (r.ExitIpv6 + (r.Ipv6SplitLeak ? Loc.T(_lang, " [SPLIT LEAK!]", " [SIZINTI!]", " [分流泄漏!]") : Loc.T(_lang, " (Aligned)", " (Uyumlu)", "（一致）"))), sfNear, sfFar);
            DrawKvRow(g, leakCard, ref ly, Loc.T(_lang, "Windows vs IP Timezone", "Sistem vs IP Saat Dilimi", "系统时区与出口一致性"), r.TimezoneMismatch ? (Loc.T(_lang, "MISMATCH: ", "UYUMSUZ: ", "不一致：") + r.WindowsTimezoneId + " ≠ " + r.Timezone) : (Loc.T(_lang, "Aligned (", "Uyumlu (", "一致 (") + r.Timezone + ")"), sfNear, sfFar);
            DrawKvRow(g, leakCard, ref ly, Loc.T(_lang, "Local Windows DNS", "Yerel Windows DNS", "本机网卡 DNS"), r.LocalDnsServers.Count > 0 ? string.Join(", ", r.LocalDnsServers.ToArray()) : "(DHCP)", sfNear, sfFar);

            Rectangle cfCard = new Rectangle(x + halfW + colGap, y, w - halfW - colGap, topH);
            DrawCardShell(g, cfCard, Loc.T(_lang, "Cloudflare Edge Trace Telemetry", "Cloudflare Edge Trace Telemetrisi", "Cloudflare 边缘节点 Trace 详情"), _th.Accent, sfNear);
            int cy = cfCard.Y + S(40);
            DrawKvRow(g, cfCard, ref cy, Loc.T(_lang, "Edge PoP (Colo)", "Edge Veri Merkezi (Colo)", "接入机房节点 (Colo)"), string.IsNullOrEmpty(r.CfColo) ? Loc.T(_lang, "N/A (Run My IP / Proxy)", "Yok (IP'm / Proxy çalıştırın)", "仅测本机/代理时返回") : r.CfColo, sfNear, sfFar);
            DrawKvRow(g, cfCard, ref cy, Loc.T(_lang, "CF Geo Location", "CF Ülke Kodu", "CF 识别地区"), string.IsNullOrEmpty(r.CfLoc) ? "N/A" : r.CfLoc, sfNear, sfFar);
            DrawKvRow(g, cfCard, ref cy, "Cloudflare WARP", string.IsNullOrEmpty(r.CfWarp) ? "N/A" : r.CfWarp.ToUpperInvariant(), sfNear, sfFar);
            DrawKvRow(g, cfCard, ref cy, Loc.T(_lang, "Negotiated TLS / HTTP", "TLS / HTTP Protokolü", "协商 TLS 与 HTTP 协议"), string.IsNullOrEmpty(r.CfTls) ? "N/A" : (r.CfTls + " · " + r.CfHttp), sfNear, sfFar);

            y += topH + S(12);

            int rowH = S(28);
            int rows = Math.Max(1, r.PlatformProbes.Count);
            int pmH = S(42) + S(24) + rows * rowH + S(10);
            Rectangle pmCard = new Rectangle(x, y, w, pmH);
            DrawCardShell(g, pmCard, Loc.T(_lang, "AI & Streaming Platform Reachability (Direct or Through Entered SOCKS5/HTTP Proxy)",
                "AI & Streaming Platform Erişim Testi (Doğrudan veya Girilen SOCKS5/HTTP Proxy Üzerinden)",
                "10 大 AI 与流媒体平台可用性探测（直连或经由输入的 SOCKS5 / HTTP 代理）"), _th.Good, sfNear);

            int py = pmCard.Y + S(38);
            int c1 = x + S(14), c2 = x + S(210), c3 = x + S(340), c4 = x + w - S(95);
            DrawTableHeader(g, x + S(10), py, w - S(20), S(22),
                new string[] {
                    Loc.T(_lang, "Platform", "Platform", "目标平台"),
                    Loc.T(_lang, "Status", "Durum", "解锁状态"),
                    Loc.T(_lang, "Region / Detail", "Bölge / Detay", "识别地区与详情"),
                    Loc.T(_lang, "Latency", "Gecikme", "响应耗时")
                },
                new int[] { c1, c2, c3, c4 }, sfNear);
            py += S(25);

            if (r.PlatformProbes.Count == 0)
            {
                using (SolidBrush bm = new SolidBrush(_th.Muted))
                    g.DrawString(Loc.T(_lang, "Platform unlock tests require outbound traffic through the IP — click 'My IP' or enter its socks5:// / http:// proxy.",
                        "Platform erişim testleri o IP'den dışarı trafik çıkmasını gerektirir — 'IP'm'e basın veya proxy adresini girin.",
                        "流媒体/AI 解锁探测需流量从该 IP 发出 —— 请留空目标测本机，或在代理栏填入该节点的 socks5:// 或 http:// 地址。"),
                        _fSmall, bm, new RectangleF(c1, py, w - S(28), rowH), sfNear);
            }
            else
            {
                for (int i = 0; i < r.PlatformProbes.Count; i++)
                {
                    PlatformProbeRow pr = r.PlatformProbes[i];
                    if (i % 2 == 1)
                        ThemePalette.FillRounded(g, new RectangleF(x + S(10), py, w - S(20), rowH - S(2)), S(4), _th.SurfaceAlt);
                    Color sc = pr.Status == "Unlocked" ? _th.Good : (pr.Status == "Originals" || pr.Status == "Restricted" ? _th.Warn : _th.Danger);
                    string stDisp = pr.Status == "Unlocked" ? Loc.T(_lang, "Unlocked", "Açık", "已解锁")
                        : (pr.Status == "Originals" ? Loc.T(_lang, "Originals", "Orijinaller", "仅自制剧")
                        : (pr.Status == "Restricted" ? Loc.T(_lang, "Restricted", "Kısıtlı", "地区受限")
                        : (pr.Status == "Blocked" ? Loc.T(_lang, "Blocked", "Engelli", "已封锁")
                        : Loc.T(_lang, "Timeout", "Zaman Aşımı", "连接超时"))));
                    using (SolidBrush bt = new SolidBrush(_th.Text))
                    using (SolidBrush bm = new SolidBrush(_th.Muted))
                    {
                        g.DrawString(pr.Platform, _fPill, bt, new RectangleF(c1, py, S(190), rowH), sfNear);
                        DrawBadge(g, new RectangleF(c2, py + S(3), S(104), S(20)), stDisp, sc, sfCenter);
                        g.DrawString(pr.RegionOrDetail, _fSmall, bm, new RectangleF(c3, py, Math.Max(S(100), c4 - c3 - S(8)), rowH), sfNear);
                        g.DrawString(pr.LatencyMs >= 0 ? (pr.LatencyMs + " ms") : "-", _fMono, bm, new RectangleF(c4, py, S(82), rowH), sfFar);
                    }
                    py += rowH;
                }
            }
            return y + pmH + S(12);
        }

        // ── DRAWING HELPERS ──
        private void DrawCardShell(Graphics g, Rectangle rc, string title, Color stripe, StringFormat sfNear)
        {
            ThemePalette.FillRounded(g, rc, S(9), _th.Surface);
            ThemePalette.DrawRounded(g, rc, S(9), _th.Border, 1f);
            ThemePalette.FillRounded(g, new RectangleF(rc.X + S(12), rc.Y + S(12), S(3.5f), S(16)), S(2), stripe);
            using (SolidBrush bt = new SolidBrush(_th.Text))
                g.DrawString(title, _fCardTitle, bt, new RectangleF(rc.X + S(22), rc.Y + S(9), rc.Width - S(32), S(22)), sfNear);
            using (Pen pd = new Pen(_th.Border, 1f))
                g.DrawLine(pd, rc.X + S(12), rc.Y + S(33), rc.Right - S(12), rc.Y + S(33));
        }

        private void DrawKvRow(Graphics g, Rectangle card, ref int y, string key, string val, StringFormat sfNear, StringFormat sfFar)
        {
            int keyW = S(148);
            using (SolidBrush bk = new SolidBrush(_th.Subtle))
            using (SolidBrush bv = new SolidBrush(_th.Text))
            {
                g.DrawString(key, _fSmall, bk, new RectangleF(card.X + S(14), y, keyW, S(22)), sfNear);
                g.DrawString(val ?? "", _fMono, bv, new RectangleF(card.X + S(14) + keyW, y, Math.Max(S(80), card.Width - keyW - S(28)), S(22)), sfFar);
            }
            y += S(25);
        }

        private void DrawKvRowWide(Graphics g, Rectangle card, ref int y, string key, string val, StringFormat sfNear, StringFormat sfFar)
        {
            int keyW = S(168);
            using (SolidBrush bk = new SolidBrush(_th.Subtle))
            using (SolidBrush bv = new SolidBrush(_th.Text))
            {
                g.DrawString(key, _fSmall, bk, new RectangleF(card.X + S(14), y, keyW, S(22)), sfNear);
                g.DrawString(val ?? "", _fMono, bv, new RectangleF(card.X + S(14) + keyW, y, Math.Max(S(120), card.Width - keyW - S(28)), S(22)), sfFar);
            }
            y += S(25);
        }

        private void DrawTableHeader(Graphics g, int x, int y, int w, int h, string[] labels, int[] xs, StringFormat sfNear)
        {
            ThemePalette.FillRounded(g, new RectangleF(x, y, w, h), S(4), _th.SurfaceAlt);
            using (SolidBrush bh = new SolidBrush(_th.Subtle))
            {
                for (int i = 0; i < labels.Length; i++)
                {
                    int cw = (i < labels.Length - 1) ? Math.Max(S(40), xs[i + 1] - xs[i] - S(4)) : Math.Max(S(50), x + w - xs[i] - S(4));
                    g.DrawString(labels[i], _fSmall, bh, new RectangleF(xs[i], y, cw, h), sfNear);
                }
            }
        }

        private void DrawBadge(Graphics g, RectangleF rc, string text, Color col, StringFormat sfCenter)
        {
            ThemePalette.FillRounded(g, rc, S(5), Color.FromArgb(_th.IsDark ? 28 : 22, col));
            ThemePalette.DrawRounded(g, rc, S(5), Color.FromArgb(_th.IsDark ? 115 : 140, col), 1f);
            using (SolidBrush b = new SolidBrush(col))
                g.DrawString(text, _fSmall, b, rc, sfCenter);
        }

        private void DrawFlagChip(Graphics g, ref int x, int y, int maxX, string label, bool active, Color activeCol, StringFormat sfCenter)
        {
            Color col = active ? activeCol : _th.Subtle;
            string txt = (active ? "● " : "○ ") + label;
            int w = MeasurePillW(g, txt, _fSmall, 6);
            if (x + w > maxX) return;
            ThemePalette.FillRounded(g, new RectangleF(x, y, w, S(18)), S(4), active ? Color.FromArgb(26, activeCol) : _th.SurfaceAlt);
            using (SolidBrush b = new SolidBrush(col))
                g.DrawString(txt, _fSmall, b, new RectangleF(x, y, w, S(18)), sfCenter);
            x += w + S(5);
        }

        private void DrawLensMark(Graphics g, RectangleF rc)
        {
            float cx = rc.X + rc.Width * 0.45f;
            float cy = rc.Y + rc.Height * 0.45f;
            float r = rc.Width * 0.24f;
            using (Pen p = new Pen(_th.Accent, 2f))
            using (SolidBrush b = new SolidBrush(_th.Good))
            {
                p.StartCap = LineCap.Round; p.EndCap = LineCap.Round;
                g.DrawEllipse(p, cx - r, cy - r, r * 2, r * 2);
                g.DrawLine(p, cx + r * 0.7f, cy + r * 0.7f, rc.Right - S(6), rc.Bottom - S(6));
                g.FillEllipse(b, cx - 2.2f, cy - 2.2f, 4.4f, 4.4f);
            }
        }

        private void DrawLangSeg(Graphics g, Rectangle rc, string label, string code, StringFormat sfCenter)
        {
            string id = "lang_" + code;
            _hitRects[id] = rc;
            bool active = string.Equals(_lang, code, StringComparison.OrdinalIgnoreCase);
            bool hov = _hoverId == id;
            if (active)
                ThemePalette.FillRounded(g, new Rectangle(rc.X + 2, rc.Y + 2, rc.Width - 4, rc.Height - 4), S(4), _th.Accent);
            else if (hov)
                ThemePalette.FillRounded(g, new Rectangle(rc.X + 2, rc.Y + 2, rc.Width - 4, rc.Height - 4), S(4), _th.Hover);
            using (SolidBrush b = new SolidBrush(active ? Color.White : (hov ? _th.Text : _th.Muted)))
                g.DrawString(label, _fPill, b, rc, sfCenter);
        }

        private void DrawPill(Graphics g, string id, Rectangle rc, string text, Color accent, bool active, StringFormat sfCenter)
        {
            _hitRects[id] = rc;
            bool hov = _hoverId == id;
            Color fill = active ? Color.FromArgb(_th.IsDark ? 34 : 24, accent) : (hov ? _th.Hover : _th.SurfaceAlt);
            Color stroke = active ? accent : (hov ? _th.BorderLight : _th.Border);
            Color fg = active ? accent : (hov ? _th.Text : _th.Muted);
            ThemePalette.FillRounded(g, rc, S(6), fill);
            ThemePalette.DrawRounded(g, rc, S(6), stroke, 1f);
            using (SolidBrush bt = new SolidBrush(fg))
                g.DrawString(text, _fPill, bt, rc, sfCenter);
        }

        private void DrawActionBtn(Graphics g, string id, Rectangle rc, string text, Color accent, bool primary, StringFormat sfCenter)
        {
            _hitRects[id] = rc;
            bool hov = _hoverId == id;
            Color fill, stroke, fg;
            if (primary)
            {
                fill = hov ? accent : Color.FromArgb(225, accent);
                stroke = accent;
                fg = Color.White;
            }
            else
            {
                fill = hov ? Color.FromArgb(40, accent) : Color.FromArgb(16, accent);
                stroke = hov ? accent : Color.FromArgb(110, accent);
                fg = hov ? _th.Text : accent;
            }
            ThemePalette.FillRounded(g, rc, S(6), fill);
            ThemePalette.DrawRounded(g, rc, S(6), stroke, 1f);
            using (SolidBrush bt = new SolidBrush(fg))
                g.DrawString(text, _fPill, bt, rc, sfCenter);
        }

        private static string[] NonEmpty(string[] arr)
        {
            List<string> o = new List<string>();
            for (int i = 0; i < arr.Length; i++) if (!string.IsNullOrEmpty(arr[i])) o.Add(arr[i]);
            return o.ToArray();
        }

        private string HitTest(Point pt)
        {
            foreach (KeyValuePair<string, Rectangle> kv in _hitRects)
                if (kv.Value.Contains(pt)) return kv.Key;
            return "";
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            string h = HitTest(e.Location);
            if (h != _hoverId)
            {
                _hoverId = h;
                Cursor = string.IsNullOrEmpty(h) ? Cursors.Default : Cursors.Hand;
                Invalidate();
            }
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            if (!string.IsNullOrEmpty(_hoverId)) { _hoverId = ""; Cursor = Cursors.Default; Invalidate(); }
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (e.Button != MouseButtons.Left) return;
            string id = HitTest(e.Location);
            if (string.IsNullOrEmpty(id)) return;

            if (id == "lang_en" || id == "lang_tr" || id == "lang_zh")
            {
                string next = id.Substring(5);
                if (_lang != next)
                {
                    _lang = next; _cfg.Language = next;
                    if (!_launch.DemoMode) _cfg.Save();
                    RebuildFonts(); UpdateInputCueBanners(); Invalidate();
                }
            }
            else if (id == "act_copy_ip")
            {
                if (_report != null && !string.IsNullOrEmpty(_report.ResolvedIp))
                {
                    try
                    {
                        Clipboard.SetText(_report.ResolvedIp);
                        ShowToast(Loc.T(_lang, "Copied IP: " + _report.ResolvedIp, "IP kopyalandı: " + _report.ResolvedIp, "已复制 IP：" + _report.ResolvedIp), _th.Good);
                    }
                    catch { }
                }
            }
            else if (id == "hdr_theme")
            {
                _themeName = (_themeName == "fluent") ? "light" : ((_themeName == "light") ? "slate" : "fluent");
                _cfg.Theme = _themeName;
                if (!_launch.DemoMode) _cfg.Save();
                ApplyThemeColors();
            }
            else if (id == "hdr_md")
            {
                if (_report == null || string.IsNullOrEmpty(_report.ResolvedIp)) return;
                try
                {
                    Clipboard.SetText(_report.ToMarkdownReport(_lang));
                    ShowToast(Loc.T(_lang, "Full Markdown forensic report copied to clipboard!", "Tam Markdown raporu panoya kopyalandı!", "完整 Markdown 体检报告已复制到剪贴板！"), _th.Good);
                }
                catch { }
            }
            else if (id == "hdr_json")
            {
                if (_report == null || string.IsNullOrEmpty(_report.ResolvedIp)) return;
                using (SaveFileDialog sfd = new SaveFileDialog())
                {
                    sfd.Filter = "JSON Report (*.json)|*.json|Markdown (*.md)|*.md";
                    sfd.FileName = "IPLens_" + _report.ResolvedIp.Replace(':', '_') + ".json";
                    if (sfd.ShowDialog(this) == DialogResult.OK)
                    {
                        try
                        {
                            string content = sfd.FileName.EndsWith(".md", StringComparison.OrdinalIgnoreCase)
                                ? _report.ToMarkdownReport(_lang) : _report.ToJsonReport();
                            File.WriteAllText(sfd.FileName, content, new UTF8Encoding(false));
                            ShowToast(Loc.T(_lang, "Saved report: " + Path.GetFileName(sfd.FileName), "Rapor kaydedildi: " + Path.GetFileName(sfd.FileName), "报告已保存：" + Path.GetFileName(sfd.FileName)), _th.Good);
                        }
                        catch (Exception ex) { ShowToast("Save failed: " + ex.Message, _th.Danger); }
                    }
                }
            }
            else if (id == "act_scan") StartScan(false);
            else if (id == "act_stop") { _cancelFlag = true; }
            else if (id == "act_myip") StartScan(true);
            else if (id == "act_trace")
            {
                _cfg.IncludeTrace = !_cfg.IncludeTrace;
                if (!_launch.DemoMode) _cfg.Save();
                Invalidate();
            }
            else if (id.StartsWith("tab_"))
            {
                int idx;
                if (int.TryParse(id.Substring(4), out idx) && idx >= 0 && idx <= 4)
                {
                    _activeTab = idx;
                    _scrollY = 0;
                    Invalidate();
                }
            }
        }
    }

    internal static class Program
    {
        [STAThread]
        private static void Main(string[] args)
        {
            WinNative.EnableDpiAwareness();
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            LaunchConfig launch = LaunchConfig.Parse(args);
            Mutex mutex = null;
            bool ownsMutex = false;

            if (!launch.DemoMode)
            {
                try
                {
                    mutex = new Mutex(true, @"Local\IPLens_SingleInstance_v1", out ownsMutex);
                    if (!ownsMutex)
                    {
                        if (WinNative.WM_SHOW_EXISTING != 0)
                            WinNative.PostMessage(WinNative.HWND_BROADCAST, WinNative.WM_SHOW_EXISTING, IntPtr.Zero, IntPtr.Zero);
                        return;
                    }
                }
                catch { }
            }

            try
            {
                Application.Run(new MainForm(launch));
            }
            finally
            {
                if (mutex != null)
                {
                    if (ownsMutex) { try { mutex.ReleaseMutex(); } catch { } }
                    mutex.Dispose();
                }
            }
        }
    }
}
