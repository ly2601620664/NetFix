// NetFix 桌面客户端 —— 原生 WinForms（.NET Framework 4.x，系统自带 csc 编译，C# 5 语法）
// 引擎 NetFix.ps1 作为嵌入资源释放到 %LOCALAPPDATA%\NetFix\engine，所有诊断/修复逻辑由引擎完成。
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Drawing.Text;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace NetFix
{
    static class Program
    {
        [DllImport("user32.dll")] private static extern bool SetProcessDPIAware();
        [DllImport("user32.dll")] private static extern IntPtr GetDC(IntPtr h);
        [DllImport("user32.dll")] private static extern int ReleaseDC(IntPtr h, IntPtr dc);
        [DllImport("gdi32.dll")] private static extern int GetDeviceCaps(IntPtr hdc, int i);
        [DllImport("dwmapi.dll")] internal static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);
        internal const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;

        [STAThread]
        static void Main(string[] args)
        {
            Engine.TracePath = ArgValue(args, "--trace");
            Engine.Log("Main enter; args=" + JoinArgs(args) + "; temp=" + Path.GetTempPath() + "; local=" + Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) + "; dpi=" + SystemDpi());
            try { SetProcessDPIAware(); } catch { }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.ThreadException += delegate(object s, System.Threading.ThreadExceptionEventArgs e) { ShowErr(e.Exception); };
            AppDomain.CurrentDomain.UnhandledException += delegate(object s, UnhandledExceptionEventArgs e) { ShowErr(e.ExceptionObject as Exception); };

            bool noElevate = Has(args, "--noelevate");
            bool dryRun = Has(args, "--dryrun");
            bool noMsg = Has(args, "--nomsg");
            string selfShot = ArgValue(args, "--selfshot");
            string auto = ArgValue(args, "--autorun");

            bool elevateFailed = false;
            if (!noElevate && !IsAdmin())
            {
                List<string> pass = new List<string>();
                foreach (string a in args) if (!a.Equals("--noelevate", StringComparison.OrdinalIgnoreCase)) pass.Add(a);
                ProcessStartInfo psi = new ProcessStartInfo(Application.ExecutablePath, JoinArgs(pass.ToArray()));
                psi.Verb = "runas"; psi.UseShellExecute = true; psi.WorkingDirectory = Environment.CurrentDirectory;
                bool relaunched = false;
                try { Process p = Process.Start(psi); relaunched = (p != null); if (relaunched) { Engine.Log("runas relaunch pid=" + p.Id); p.Dispose(); } }
                catch (Exception ex) { Engine.Log("runas relaunch failed: " + ex.GetType().Name + ": " + ex.Message); }
                if (relaunched) return;
                // 用户取消 UAC 或提权失败：不再直接退出（表现为"启动后自己消失"），改为非管理员继续运行，
                // 引擎会自动跳过需要提权的步骤，界面顶部胶囊会显示"非管理员"。
                elevateFailed = true;
            }
            Engine.Log("before EnsureEngine; admin=" + IsAdmin() + "; elevateFailed=" + elevateFailed + "; selfShot=" + (selfShot ?? "") + "; autorun=" + (auto ?? ""));
            Engine.ForcedDir = ArgValue(args, "--engine");
            Engine.EnsureEngine();
            Engine.Log("after EnsureEngine; ready=" + Engine.Ready);
            Application.Run(new MainForm(selfShot, dryRun, noMsg, auto, elevateFailed));
            Engine.Log("Main exit");
        }

        static void ShowErr(Exception ex)
        {
            try { Engine.Log("ShowErr: " + (ex == null ? "null" : ex.ToString())); } catch { }
            try { File.WriteAllText(Path.Combine(Path.GetTempPath(), "netfix-error.log"), ex == null ? "unknown" : ex.ToString()); } catch { }
            MessageBox.Show("NetFix 出错：\r\n" + (ex == null ? "" : ex.Message) + "\r\n\r\n详情已写入 %TEMP%\\netfix-error.log", "NetFix", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        static bool Has(string[] args, string key)
        {
            foreach (string a in args) if (a.Equals(key, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }
        static string ArgValue(string[] args, string key)
        {
            for (int i = 0; i < args.Length - 1; i++) if (args[i].Equals(key, StringComparison.OrdinalIgnoreCase)) return args[i + 1];
            return null;
        }
        static string JoinArgs(string[] a)
        {
            StringBuilder sb = new StringBuilder();
            foreach (string s in a) { if (sb.Length > 0) sb.Append(' '); sb.Append(QuoteArg(s)); }
            return sb.ToString();
        }
        // 按 CommandLineToArgvW 规则转义：内嵌 " → \"，引号前的反斜杠翻倍，末尾反斜杠翻倍（含 ' 或末尾 \ 的 --engine 路径也不会断裂）
        internal static string QuoteArg(string s)
        {
            if (string.IsNullOrEmpty(s)) return "\"\"";
            if (!s.Contains(" ") && !s.Contains("\"") && !s.EndsWith("\\")) return s;
            StringBuilder sb = new StringBuilder(); sb.Append('"'); int bs = 0;
            foreach (char c in s)
            {
                if (c == '\\') { bs++; continue; }
                if (c == '"') sb.Append('\\', bs * 2 + 1); else if (bs > 0) sb.Append('\\', bs);
                sb.Append(c); bs = 0;
            }
            if (bs > 0) sb.Append('\\', bs * 2);
            sb.Append('"');
            return sb.ToString();
        }
        [DllImport("wtsapi32.dll", SetLastError = true)] private static extern bool WTSQuerySessionInformation(IntPtr hServer, int sessionId, int infoClass, out IntPtr buffer, out int bytesReturned);
        [DllImport("wtsapi32.dll")] private static extern void WTSFreeMemory(IntPtr p);
        const int WTSUserName = 5;
        // 当前交互会话的登录用户名（仅作 trace 参考：微软账户常返回显示名，比对以 SID 为准）
        internal static string SessionUserName()
        {
            IntPtr buf; int len;
            try
            {
                if (!WTSQuerySessionInformation(IntPtr.Zero, Process.GetCurrentProcess().SessionId, WTSUserName, out buf, out len)) return null;
                try { return (buf == IntPtr.Zero || len < 2) ? null : Marshal.PtrToStringUni(buf); } finally { WTSFreeMemory(buf); }
            }
            catch { return null; }
        }
        [DllImport("kernel32.dll")] private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr h);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool GetTokenInformation(IntPtr token, int cls, IntPtr info, int len, out int retLen);
        const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000, TOKEN_QUERY = 0x0008; const int TokenUser = 1;
        static string ProcessOwnerSid(int pid)
        {
            IntPtr hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid); if (hp == IntPtr.Zero) return null;
            try
            {
                IntPtr tok; if (!OpenProcessToken(hp, TOKEN_QUERY, out tok)) return null;
                try
                {
                    int len; GetTokenInformation(tok, TokenUser, IntPtr.Zero, 0, out len); if (len <= 0) return null;
                    IntPtr buf = Marshal.AllocHGlobal(len);
                    try
                    {
                        if (!GetTokenInformation(tok, TokenUser, buf, len, out len)) return null;
                        return new SecurityIdentifier(Marshal.ReadIntPtr(buf)).Value;
                    }
                    finally { Marshal.FreeHGlobal(buf); }
                }
                finally { CloseHandle(tok); }
            }
            finally { CloseHandle(hp); }
        }
        // 交互会话用户 SID：取同一会话内 explorer.exe（桌面 shell）的所属用户；没有 shell 时返回 null
        internal static string SessionUserSid()
        {
            try
            {
                int sess = Process.GetCurrentProcess().SessionId;
                foreach (Process p in Process.GetProcessesByName("explorer"))
                {
                    using (p)
                    {
                        try { if (p.SessionId != sess) continue; string s = ProcessOwnerSid(p.Id); if (!string.IsNullOrEmpty(s)) return s; }
                        catch { }
                    }
                }
            }
            catch { }
            return null;
        }
        internal static bool IsAdmin()
        {
            using (WindowsIdentity id = WindowsIdentity.GetCurrent()) { return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator); }
        }
        // 系统 DPI（进程已声明 dpiAware，所以这里拿到的就是真实值：96 / 120 / 144 …）
        internal static int SystemDpi()
        {
            try { IntPtr dc = GetDC(IntPtr.Zero); int d = GetDeviceCaps(dc, 88); ReleaseDC(IntPtr.Zero, dc); return d <= 0 ? 96 : d; }
            catch { return 96; }
        }
    }

    static class Theme
    {
        public static readonly Color Bg     = Color.FromArgb(20, 22, 27);
        public static readonly Color Card   = Color.FromArgb(30, 33, 40);
        public static readonly Color Border = Color.FromArgb(42, 46, 55);
        public static readonly Color Head   = Color.FromArgb(38, 42, 51);
        public static readonly Color Text   = Color.FromArgb(229, 231, 235);
        public static readonly Color Muted  = Color.FromArgb(156, 163, 175);
        public static readonly Color Blue   = Color.FromArgb(59, 130, 246);
        public static readonly Color Green  = Color.FromArgb(34, 197, 94);
        public static readonly Color Amber  = Color.FromArgb(245, 158, 11);
        public static readonly Color Red    = Color.FromArgb(239, 68, 68);
        public static readonly Color LogBg  = Color.FromArgb(15, 17, 21);

        public static readonly Font Font  = new Font("Microsoft YaHei UI", 9.5f);
        public static readonly Font Small = new Font("Microsoft YaHei UI", 8.5f);
        public static readonly Font Big   = new Font("Segoe UI", 17f, FontStyle.Bold);
        public static readonly Font Title = new Font("Microsoft YaHei UI", 15f, FontStyle.Bold);
        public static readonly Font Mono  = new Font("Consolas", 9.5f);

        // 当前 Graphics 的 DPI 缩放系数（物理像素 / 逻辑像素），自绘代码用它缩放偏移量
        public static float K(Graphics g) { try { return g.DpiX / 96f; } catch { return 1f; } }

        public static GraphicsPath Round(Rectangle r, int radius)
        {
            GraphicsPath gp = new GraphicsPath();
            int d = radius * 2;
            if (d > r.Width) d = r.Width; if (d > r.Height) d = r.Height;
            if (d < 1) d = 1;
            gp.AddArc(r.X, r.Y, d, d, 180, 90);
            gp.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            gp.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            gp.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            gp.CloseFigure();
            return gp;
        }
        public static string Truncate(Graphics g, string s, Font f, float maxW)
        {
            if (string.IsNullOrEmpty(s)) return "";
            if (g.MeasureString(s, f).Width <= maxW) return s;
            while (s.Length > 1 && g.MeasureString(s + "…", f).Width > maxW) s = s.Substring(0, s.Length - 1);
            return s + "…";
        }
        public static void StyleDoubleBuffered(Control c)
        {
            MethodInfo mi = typeof(Control).GetMethod("SetStyle", BindingFlags.Instance | BindingFlags.NonPublic);
            if (mi == null) return;
            mi.Invoke(c, new object[] { ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true });
            mi.Invoke(c, new object[] { ControlStyles.Selectable, false });
        }
    }

    // ---------------- 引擎：释放嵌入的 NetFix.ps1 并以子进程运行 ----------------
    static class Engine
    {
        public const string Version = "1.2.0";
        public static string Dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetFix", "engine");
        public static string Ps1 = Path.Combine(Dir, "NetFix.ps1");
        public static string TracePath;
        public static string ForcedDir;
        public static bool Ready { get { return File.Exists(Ps1); } }

        public static void EnsureEngine()
        {
            byte[] res = ReadResource();
            if (res == null) return;
            List<string> candidates = new List<string>();
            if (!string.IsNullOrEmpty(ForcedDir)) candidates.Add(ForcedDir);
            candidates.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetFix", "engine"));
            candidates.Add(Path.Combine(Path.GetTempPath(), "NetFix", "engine"));
            candidates.Add(Path.Combine(Path.GetDirectoryName(Application.ExecutablePath), "engine"));
            foreach (string dir in candidates)
            {
                try
                {
                    Directory.CreateDirectory(dir);
                    Ps1 = Path.Combine(dir, "NetFix.ps1");
                    bool need = true;
                    if (File.Exists(Ps1)) { try { need = !Same(File.ReadAllBytes(Ps1), res); } catch { need = true; } }
                    if (need) File.WriteAllBytes(Ps1, res);
                    Dir = dir; Log("engine ready at " + Ps1 + " (" + res.Length + " bytes, need=" + need + ")"); return;
                }
                catch (Exception ex) { Log("engine dir " + dir + " unusable: " + ex.GetType().Name); }
            }
            Log("no writable engine dir found");
        }
        static byte[] ReadResource()
        {
            try
            {
                Assembly asm = Assembly.GetExecutingAssembly();
                string name = null;
                foreach (string n in asm.GetManifestResourceNames()) if (n.EndsWith("NetFix.ps1", StringComparison.OrdinalIgnoreCase)) { name = n; break; }
                if (name == null) { Log("no resource named NetFix.ps1"); return null; }
                using (Stream s = asm.GetManifestResourceStream(name))
                {
                    if (s == null) { Log("stream null for " + name); return null; }
                    byte[] res = new byte[s.Length]; int read = 0, n2;
                    while (read < res.Length && (n2 = s.Read(res, read, res.Length - read)) > 0) read += n2;
                    return res;
                }
            }
            catch (Exception ex) { Log("ReadResource failed: " + ex.GetType().Name + ": " + ex.Message); return null; }
        }
        internal static void Log(string s)
        {
            try { string p = TracePath ?? Path.Combine(Path.GetTempPath(), "netfix-engine.log"); File.AppendAllText(p, DateTime.Now.ToString("HH:mm:ss ") + s + "\r\n"); } catch { }
        }
        static bool Same(byte[] a, byte[] b)
        {
            if (a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false;
            return true;
        }

        // PowerShell 单引号字面量：' → ''（Ps1 / -JsonOut 路径含 ' 时不断裂）
        public static string PsQuote(string s) { return "'" + (s ?? "").Replace("'", "''") + "'"; }

        // 仍走 -Command（-EncodedCommand 会让 PS 5.1 把 Write-Host 输出序列化成 CLIXML 写到 stderr，破坏实时日志）；
        // 命令串内只允许单引号字面量（PsQuote），外层双引号内不会出现 " 或未转义的 '
        public static int Run(string engineArgs, Action<string> onLine, out string err)
        {
            string cmd = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; & " + PsQuote(Ps1) + " " + engineArgs;
            ProcessStartInfo psi = new ProcessStartInfo("powershell.exe", "-NoProfile -ExecutionPolicy Bypass -Command \"" + cmd + "\"");
            psi.RedirectStandardOutput = true; psi.RedirectStandardError = true; psi.UseShellExecute = false; psi.CreateNoWindow = true;
            psi.StandardOutputEncoding = Encoding.UTF8; psi.StandardErrorEncoding = Encoding.UTF8;
            using (Process p = new Process())
            {
                p.StartInfo = psi; p.Start();
                Log("engine started pid=" + p.Id);
                Task<string> errTask = Task.Run<string>(delegate { try { return p.StandardError.ReadToEnd(); } catch { return ""; } });
                string line;
                while ((line = p.StandardOutput.ReadLine()) != null) { if (onLine != null) onLine(line); }
                p.WaitForExit();
                try { err = errTask.Result; } catch { err = ""; }
                Log("engine exited code=" + p.ExitCode + " errLen=" + (err == null ? 0 : err.Length));
                if (!string.IsNullOrEmpty(err)) { string head = err.Trim(); if (head.Length > 400) head = head.Substring(0, 400); Log("engine stderr head: " + head.Replace("\r", " ").Replace("\n", " | ")); }
                return p.ExitCode;
            }
        }
    }

    // ---------------- 引擎 JSON 结果 ----------------
    class Result
    {
        public string Ts = ""; public bool IsAdmin; public bool DryRun; public bool Diag; public bool Deep; public string BackupDir = "";
        public List<Dictionary<string, object>> Findings = new List<Dictionary<string, object>>();
        public List<Dictionary<string, object>> FindingsAfter = new List<Dictionary<string, object>>();   // 修复后复检（引擎 v1.1.1+ 输出，结构同 Findings）
        public List<Dictionary<string, object>> Actions = new List<Dictionary<string, object>>();

        public static string S(Dictionary<string, object> d, string k)
        {
            if (d == null) return "";
            object v; if (d.TryGetValue(k, out v) && v != null) return v.ToString();
            return "";
        }
        public Dictionary<string, object> Find(string name) { return Find(Findings, name); }
        public Dictionary<string, object> FindPrefix(string prefix) { return FindPrefix(Findings, prefix); }
        public static Dictionary<string, object> Find(List<Dictionary<string, object>> list, string name)
        {
            foreach (Dictionary<string, object> f in list) if (S(f, "项目") == name) return f;
            return null;
        }
        public static Dictionary<string, object> FindPrefix(List<Dictionary<string, object>> list, string prefix)
        {
            foreach (Dictionary<string, object> f in list) if (S(f, "项目").StartsWith(prefix, StringComparison.Ordinal)) return f;
            return null;
        }
        public static int Count(List<Dictionary<string, object>> list, string status)
        {
            int n = 0; foreach (Dictionary<string, object> f in list) if (S(f, "状态") == status) n++;
            return n;
        }
        // Actions 中"结果"不以 OK / 演练 开头的步骤：失败类（失败…）与跳过类（跳过…）分开统计
        public int FailedSteps { get { return CountActions(false); } }
        public int SkippedSteps { get { return CountActions(true); } }
        int CountActions(bool skipped)
        {
            int n = 0;
            foreach (Dictionary<string, object> a in Actions)
            {
                string s = S(a, "结果").Trim();
                if (s.Length == 0 || s.StartsWith("OK", StringComparison.OrdinalIgnoreCase) || s.StartsWith("演练", StringComparison.Ordinal)) continue;
                if (s.StartsWith("跳过", StringComparison.Ordinal) == skipped) n++;
            }
            return n;
        }
        public static Result Load(string path)
        {
            try
            {
                if (!File.Exists(path)) return null;
                JavaScriptSerializer js = new JavaScriptSerializer(); js.MaxJsonLength = 8 * 1024 * 1024; js.RecursionLimit = 32;
                Dictionary<string, object> o = js.DeserializeObject(File.ReadAllText(path, Encoding.UTF8)) as Dictionary<string, object>;
                if (o == null) return null;
                Result r = new Result(); object v;
                if (o.TryGetValue("Ts", out v) && v != null) r.Ts = v.ToString();
                if (o.TryGetValue("IsAdmin", out v)) r.IsAdmin = IsTrue(v);
                if (o.TryGetValue("DryRun", out v)) r.DryRun = IsTrue(v);
                if (o.TryGetValue("Diag", out v)) r.Diag = IsTrue(v);
                if (o.TryGetValue("Deep", out v)) r.Deep = IsTrue(v);
                if (o.TryGetValue("BackupDir", out v) && v != null) r.BackupDir = v.ToString();
                if (o.TryGetValue("Findings", out v)) r.Findings = ListOf(v);
                if (o.TryGetValue("FindingsAfter", out v)) r.FindingsAfter = ListOf(v);
                if (o.TryGetValue("Actions", out v)) r.Actions = ListOf(v);
                return r;
            }
            catch { return null; }
        }
        static bool IsTrue(object v) { if (v is bool) return (bool)v; return v != null && v.ToString() == "true"; }
        static List<Dictionary<string, object>> ListOf(object v)
        {
            List<Dictionary<string, object>> l = new List<Dictionary<string, object>>();
            object[] arr = v as object[]; if (arr == null) return l;
            foreach (object o in arr) { Dictionary<string, object> d = o as Dictionary<string, object>; if (d != null) l.Add(d); }
            return l;
        }
    }

    // ---------------- 自绘控件 ----------------
    sealed class StatCard : Control
    {
        public string Title = ""; public string Sub = "";
        string _value = "—"; Color _state = Theme.Muted;
        public StatCard()
        {
            Theme.StyleDoubleBuffered(this); BackColor = Theme.Bg; Size = new Size(280, 96);
        }
        public void Set(string value, string sub, Color c) { _value = value ?? "—"; Sub = sub ?? ""; _state = c; Invalidate(); }
        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics; g.SmoothingMode = SmoothingMode.AntiAlias; g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            float k = Theme.K(g);
            Rectangle r = new Rectangle(0, 0, Width - 1, Height - 1);
            using (GraphicsPath gp = Theme.Round(r, (int)(12 * k)))
            {
                using (SolidBrush b = new SolidBrush(Theme.Card)) g.FillPath(b, gp);
                using (Pen p = new Pen(Theme.Border)) g.DrawPath(p, gp);
            }
            using (SolidBrush b = new SolidBrush(Theme.Muted)) g.DrawString(Title, Theme.Small, b, 14 * k, 11 * k);
            using (SolidBrush b = new SolidBrush(_state)) g.FillEllipse(b, 14 * k, 46 * k, 10 * k, 10 * k);
            using (SolidBrush b = new SolidBrush(_state)) g.DrawString(_value, Theme.Big, b, 31 * k, 32 * k);
            using (SolidBrush b = new SolidBrush(Theme.Muted)) g.DrawString(Theme.Truncate(g, Sub, Theme.Small, Width - 28 * k), Theme.Small, b, 14 * k, Height - 26 * k);
        }
    }

    sealed class RoundButton : Control
    {
        public bool Primary; public Color Accent = Theme.Blue;
        bool _hover, _down;
        public RoundButton()
        {
            Theme.StyleDoubleBuffered(this); Cursor = Cursors.Hand; Size = new Size(150, 40); Font = Theme.Font; BackColor = Theme.Bg;
        }
        // 按文字测宽（传入 DPI 系数：测得的是物理像素，控件尺寸是逻辑值，AutoScale 会再放大一次）
        public void FitWidth(float k)
        {
            int tw;
            try { tw = TextRenderer.MeasureText(Text, Font).Width; } catch { tw = Text.Length * 14; }
            Width = Math.Max(120, (int)(tw / Math.Max(0.5f, k)) + 44);
        }
        protected override void OnMouseEnter(EventArgs e) { _hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { _hover = false; _down = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnMouseDown(MouseEventArgs e) { _down = true; Invalidate(); base.OnMouseDown(e); }
        protected override void OnMouseUp(MouseEventArgs e) { _down = false; Invalidate(); base.OnMouseUp(e); }
        protected override void OnEnabledChanged(EventArgs e) { Invalidate(); base.OnEnabledChanged(e); }
        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics; g.SmoothingMode = SmoothingMode.AntiAlias; g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            float k = Theme.K(g);
            Rectangle r = new Rectangle(0, 0, Width - 1, Height - 1);
            Color fill = Primary ? (_hover ? ControlPaint.Light(Accent, 0.12f) : (_down ? ControlPaint.Dark(Accent, 0.1f) : Accent)) : (_hover ? Color.FromArgb(38, 42, 50) : Theme.Card);
            Color fore = Enabled ? (Primary ? Color.White : Theme.Text) : Theme.Muted;
            if (!Enabled && Primary) fill = Color.FromArgb(60, 70, 90);
            using (GraphicsPath gp = Theme.Round(r, (int)(10 * k)))
            {
                using (SolidBrush b = new SolidBrush(fill)) g.FillPath(b, gp);
                if (!Primary) using (Pen p = new Pen(Theme.Border)) g.DrawPath(p, gp);
            }
            SizeF sz = g.MeasureString(Text, Font);
            using (SolidBrush b = new SolidBrush(fore)) g.DrawString(Text, Font, b, (Width - sz.Width) / 2, (Height - sz.Height) / 2);
        }
    }

    sealed class PillProgress : Control
    {
        public enum PState { Idle, Running, Done }
        PState _state = PState.Idle; float _t; Timer _timer;
        public PillProgress()
        {
            Theme.StyleDoubleBuffered(this); Height = 6; BackColor = Theme.Bg;
            _timer = new Timer(); _timer.Interval = 30; _timer.Tick += delegate { _t += 0.035f; if (_t > 1f) _t = 0f; Invalidate(); };
        }
        public void SetState(PState s) { _state = s; if (s == PState.Running) _timer.Start(); else { _timer.Stop(); _t = 0; } Invalidate(); }
        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics; g.SmoothingMode = SmoothingMode.AntiAlias;
            float k = Theme.K(g);
            Rectangle track = new Rectangle(0, 0, Width - 1, Height - 1);
            using (GraphicsPath gp = Theme.Round(track, (int)(3 * k))) using (SolidBrush b = new SolidBrush(Theme.Border)) g.FillPath(b, gp);
            if (_state == PState.Done)
            {
                using (GraphicsPath gp = Theme.Round(track, (int)(3 * k))) using (SolidBrush b = new SolidBrush(Theme.Green)) g.FillPath(b, gp);
            }
            else if (_state == PState.Running)
            {
                int w = Math.Max((int)(40 * k), Width / 4);
                int x = (int)((Width - w) * _t);
                Rectangle knob = new Rectangle(x, 0, w, Height - 1);
                using (GraphicsPath gp = Theme.Round(knob, (int)(3 * k))) using (SolidBrush b = new SolidBrush(Theme.Blue)) g.FillPath(b, gp);
            }
        }
    }

    // ---------------- 主窗口 ----------------
    sealed class MainForm : Form
    {
        // 底部区固定行高（逻辑像素 @96 DPI）：选项行 / 按钮行 / 进度条 / 状态文字
        const int OptRow = 30, BtnRow = 50, ProgRow = 10, StatusRow = 24;

        readonly string _selfShot; readonly bool _dryRun; readonly bool _noMsg; readonly bool _elevateFailed;
        bool _busy, _shotTaken, _fitting;
        float _k = 1f;                                  // DPI 系数（物理 / 逻辑）
        Image _iconImg;
        StatCard _cProxy, _cDns, _cNet;
        DataGridView _grid; RichTextBox _log; PillProgress _progress; Label _status;
        RoundButton _btnDiag, _btnFix, _btnDeep;
        CheckBox _chkTun, _chkDns, _chkRenew;
        Panel _cards, _header; TableLayoutPanel _bottom, _mid;
        Label _gridCaption; bool _otherAccount;

        public MainForm(string selfShot, bool dryRun, bool noMsg, string auto, bool elevateFailed)
        {
            _selfShot = selfShot; _dryRun = dryRun; _noMsg = noMsg; _elevateFailed = elevateFailed;
            _k = Program.SystemDpi() / 96f;
            Text = "NetFix 网络急救";
            BackColor = Theme.Bg; ForeColor = Theme.Text; Font = Theme.Font;
            StartPosition = FormStartPosition.CenterScreen;
            // 运行时设置 AutoScaleMode=Dpi 会把 AutoScaleDimensions 直接置为当前 DPI，之后框架不再缩放任何控件（实测 .NET 4.8），
            // 所以这里关闭框架自动缩放，构造末尾按系统 DPI 手动 Scale 一次，OnLoad 再按工作区收窄。
            AutoScaleMode = AutoScaleMode.None;
            try { Icon ic = Icon.ExtractAssociatedIcon(Application.ExecutablePath); if (ic != null) { Icon = ic; _iconImg = ic.ToBitmap(); } } catch { }

            // 构造阶段全部用逻辑尺寸（96 DPI，末尾统一 Scale 放大）；先按屏幕工作区做一次收窄，OnLoad 再按真实边框精调
            Rectangle wa = WorkingArea();
            int maxW = Math.Max(600, (int)((wa.Width - 40) / _k)), maxH = Math.Max(420, (int)((wa.Height - 40) / _k));
            ClientSize = new Size(Math.Min(980, maxW), Math.Min(700, maxH));
            MinimumSize = new Size(Math.Min(860, maxW), Math.Min(560, maxH));

            _header = BuildHeader(); _cards = BuildCards(); Control middle = BuildMiddle(); _bottom = BuildBottom();
            // 停靠顺序：先加 Fill，再按 Bottom → Top 逆序加入，Fill 最后占满剩余区域
            Controls.Add(middle); Controls.Add(_bottom); Controls.Add(_cards); Controls.Add(_header);
            // 上面全部是逻辑尺寸（96 DPI），这里一次性按系统 DPI 放大（等价于框架 AutoScale 应做的事）
            if (Math.Abs(_k - 1f) > 0.001f) { _fitting = true; Scale(new SizeF(_k, _k)); _fitting = false; }

            FormClosing += delegate(object s, FormClosingEventArgs e) { Engine.Log("form closing: reason=" + e.CloseReason + " busy=" + _busy + " shotTaken=" + _shotTaken); };
            Engine.Log("ctor end: client=" + ClientSize + " bottomH=" + _bottom.Height);
            Shown += async delegate
            {
                Engine.Log("form shown: bounds=" + Bounds + " client=" + ClientSize + " min=" + MinimumSize + " workArea=" + WorkingArea());
                Engine.Log("layout: header=" + _header.Bounds + " cards=" + _cards.Bounds + " bottom=" + _bottom.Bounds + " mid=" + _mid.Bounds + " left=" + _grid.Parent.Bounds);
                ApplyDpiMetrics();
                _otherAccount = CheckOtherAccount();
                if (!Engine.Ready) { MessageBox.Show(this, "引擎释放失败：" + Engine.Ps1, "NetFix"); return; }
                if (_elevateFailed) LogLine("提示：未获得管理员权限，需要提权的修复步骤会被跳过（可关闭后右键 → 以管理员身份运行）", Theme.Amber);
                if (_otherAccount) LogLine("提示：当前以管理员账号 " + Environment.UserName + " 运行，系统代理属于该账号；如修复无效，请用原登录账号以管理员运行", Theme.Amber);
                await RunMode(auto == "fix" || auto == "deep" ? auto : "diag");
                if (_selfShot != null && !_shotTaken) { Engine.Log("selfshot -> Close()"); Shot(); }
            };
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            // Win10 1809+ / Win11：标题栏跟随深色主题（旧系统调用失败则忽略）
            try { int on = 1; Program.DwmSetWindowAttribute(Handle, Program.DWMWA_USE_IMMERSIVE_DARK_MODE, ref on, 4); } catch { }
            Engine.Log("handle created: client=" + ClientSize + " bounds=" + Bounds + " bottomH=" + _bottom.Height + " row0=" + _bottom.RowStyles[0].Height);
        }

        protected override void OnLoad(EventArgs e)
        {
            base.OnLoad(e);
            _k = DpiK();
            FitToScreen();
            ApplyDpiMetrics();
            CenterToScreen();
            Engine.Log("form load: dpiK=" + _k.ToString("0.00") + " bounds=" + Bounds + " client=" + ClientSize + " min=" + MinimumSize);
        }

        float DpiK()
        {
            try { SizeF d = CurrentAutoScaleDimensions; if (d.Width > 1f) return d.Width / 96f; } catch { }
            return Program.SystemDpi() / 96f;
        }
        Rectangle WorkingArea()
        {
            try { return Screen.FromPoint(Cursor.Position).WorkingArea; } catch { return Screen.PrimaryScreen.WorkingArea; }
        }
        int Px(int v) { return (int)Math.Round(v * _k); }

        // 窗口（含边框）不超过 工作区 - 40；最小尺寸约 860x560（逻辑值），小屏时跟着收缩
        void FitToScreen()
        {
            Rectangle wa = WorkingArea();
            int maxOuterW = Math.Max(400, wa.Width - 40), maxOuterH = Math.Max(300, wa.Height - 40);
            MinimumSize = new Size(Math.Min(Px(860), maxOuterW), Math.Min(Px(560), maxOuterH));
            int newW = Math.Min(Width, maxOuterW), newH = Math.Min(Height, maxOuterH);
            if (newW != Width || newH != Height) { _fitting = true; Size = new Size(newW, newH); _fitting = false; }
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            if (_fitting || WindowState != FormWindowState.Normal) return;
            Rectangle wa = WorkingArea();
            if (Bounds.Width > wa.Width - 40 || Bounds.Height > wa.Height - 40)
            {
                _fitting = true;
                Size = new Size(Math.Min(Width, wa.Width - 40), Math.Min(Height, wa.Height - 40));
                _fitting = false;
            }
        }

        // Scale() 会放大控件 Bounds/Padding 和 TLP 绝对行高，但不处理表格行高/行模板；这里按 DPI 复核底部行高并补齐表格度量（幂等，可重复调用）
        void ApplyDpiMetrics()
        {
            int logicalTotal = OptRow + BtnRow + ProgRow + StatusRow;
            if (_bottom.Height >= Px(logicalTotal) - 2)
            {
                _bottom.SuspendLayout();
                _bottom.RowStyles[0].Height = Px(OptRow);
                _bottom.RowStyles[1].Height = Px(BtnRow);
                _bottom.RowStyles[2].Height = Px(ProgRow);
                _bottom.RowStyles[3].Height = Px(StatusRow);
                _bottom.Height = Px(logicalTotal);
                _bottom.ResumeLayout(true);
            }
            _grid.RowTemplate.Height = Math.Max(24, Px(30));
            _grid.ColumnHeadersHeight = Math.Max(24, Px(32));
            LayoutCards();
        }

        void Ui(Action a) { if (IsDisposed) return; try { if (InvokeRequired) BeginInvoke(a); else a(); } catch { } }

        // 以其他管理员凭据提权时 HKCU 指向管理员账号，原登录用户的系统代理清不到 —— 比对交互会话用户，不一致只提示、不阻断
        bool CheckOtherAccount()
        {
            try
            {
                string mine = WindowsIdentity.GetCurrent().User.Value; string sess = Program.SessionUserSid();
                if (string.IsNullOrEmpty(sess)) { Engine.Log("identity: current=" + Environment.UserName + " sid=" + mine + " session=<no shell in session> (name=" + Program.SessionUserName() + ")"); return false; }
                bool other = !string.Equals(mine, sess, StringComparison.OrdinalIgnoreCase);
                Engine.Log("identity: current=" + Environment.UserName + " sid=" + mine + " sessionSid=" + sess + " (name=" + Program.SessionUserName() + ") admin=" + Program.IsAdmin() + " other=" + other);
                return other && Program.IsAdmin();
            }
            catch { return false; }
        }

        Panel BuildHeader()
        {
            Panel h = new Panel(); h.Dock = DockStyle.Top; h.Height = 80; h.BackColor = Theme.Bg;
            Theme.StyleDoubleBuffered(h);
            h.Paint += delegate(object s, PaintEventArgs e)
            {
                Graphics g = e.Graphics; g.SmoothingMode = SmoothingMode.AntiAlias; g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
                float k = Theme.K(g);
                if (_iconImg != null) g.DrawImage(_iconImg, new RectangleF(22 * k, 18 * k, 44 * k, 44 * k));
                using (SolidBrush b = new SolidBrush(Theme.Text)) g.DrawString("NetFix 网络急救", Theme.Title, b, 80 * k, 13 * k);
                using (SolidBrush b = new SolidBrush(Theme.Muted)) g.DrawString("梯子退出后断网 · 变慢 · 换梯子不通 —— 一键修复，免重启", Theme.Small, b, 82 * k, 49 * k);
                string pill = "引擎 v" + Engine.Version + (Program.IsAdmin() ? (_otherAccount ? " · 管理员（其他账号）" : " · 管理员") : " · 非管理员") + (_dryRun ? " · 演练" : "");
                SizeF sz = g.MeasureString(pill, Theme.Small);
                RectangleF pr = new RectangleF(Width - sz.Width - 30 * k, 20 * k, sz.Width + 14 * k, 24 * k);
                using (GraphicsPath gp = Theme.Round(Rectangle.Round(pr), (int)(12 * k))) using (SolidBrush b = new SolidBrush(Theme.Card)) g.FillPath(b, gp);
                using (SolidBrush b = new SolidBrush(Theme.Muted)) g.DrawString(pill, Theme.Small, b, pr.X + 7 * k, pr.Y + 4 * k);
            };
            return h;
        }

        Panel BuildCards()
        {
            _cards = new Panel(); _cards.Dock = DockStyle.Top; _cards.Height = 108; _cards.BackColor = Theme.Bg;
            _cProxy = new StatCard(); _cProxy.Title = "系统代理"; _cProxy.Set("检测中", "WinINET / WinHTTP", Theme.Muted);
            _cDns = new StatCard(); _cDns.Title = "DNS 解析"; _cDns.Set("检测中", "正在测量…", Theme.Muted);
            _cNet = new StatCard(); _cNet.Title = "连通性"; _cNet.Set("检测中", "DNS + HTTP", Theme.Muted);
            _cards.Controls.Add(_cProxy); _cards.Controls.Add(_cDns); _cards.Controls.Add(_cNet);
            _cards.Resize += delegate { LayoutCards(); };
            return _cards;
        }

        void LayoutCards()
        {
            if (_cards == null || _cProxy == null) return;
            int w = _cards.Width; int gap = Px(12); int side = Px(16);
            int cw = Math.Max(60, (w - side * 2 - gap * 2) / 3); int ch = Math.Max(40, _cards.Height - Px(14));
            _cProxy.SetBounds(side, 0, cw, ch); _cDns.SetBounds(side + cw + gap, 0, cw, ch); _cNet.SetBounds(side + (cw + gap) * 2, 0, cw, ch);
        }

        Control BuildMiddle()
        {
            TableLayoutPanel mid = new TableLayoutPanel(); mid.Dock = DockStyle.Fill; mid.BackColor = Theme.Bg; mid.Margin = new Padding(0);
            mid.Padding = new Padding(16, 6, 16, 6);   // Padding/Margin 会被 Scale() 按 DPI 放大，这里一律写逻辑值
            mid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 56f)); mid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 44f));
            // 行必须显式 100%：否则隐式行按 AutoSize 取子面板原始高度，表格/日志只占一小条、下面全是空底色
            mid.RowCount = 1;
            mid.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));

            Panel left = BorderedPanel(); left.Dock = DockStyle.Fill;   // 必须显式 Fill：否则在单元格内只保持默认 300x150
            _grid = new DataGridView();
            _grid.Dock = DockStyle.Fill; _grid.Margin = new Padding(0); _grid.BackgroundColor = Theme.Card; _grid.BorderStyle = BorderStyle.None; _grid.GridColor = Theme.Border;
            _grid.EnableHeadersVisualStyles = false;
            _grid.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing; _grid.ColumnHeadersHeight = 32;
            _grid.ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.Single; _grid.CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal;
            _grid.ColumnHeadersDefaultCellStyle.BackColor = Theme.Head; _grid.ColumnHeadersDefaultCellStyle.ForeColor = Theme.Text; _grid.ColumnHeadersDefaultCellStyle.Font = Theme.Small;
            _grid.ColumnHeadersDefaultCellStyle.SelectionBackColor = Theme.Head; _grid.ColumnHeadersDefaultCellStyle.SelectionForeColor = Theme.Text;
            _grid.ColumnHeadersDefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleLeft; _grid.ColumnHeadersDefaultCellStyle.Padding = new Padding(Px(8), 0, 0, 0);
            _grid.DefaultCellStyle.BackColor = Theme.Card; _grid.DefaultCellStyle.ForeColor = Theme.Text; _grid.DefaultCellStyle.Font = Theme.Font;
            _grid.DefaultCellStyle.SelectionBackColor = Color.FromArgb(45, 59, 90); _grid.DefaultCellStyle.SelectionForeColor = Theme.Text;
            _grid.DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleLeft; _grid.DefaultCellStyle.WrapMode = DataGridViewTriState.False;
            _grid.DefaultCellStyle.Padding = new Padding(Px(8), 0, Px(4), 0);
            _grid.RowHeadersVisible = false; _grid.ReadOnly = true; _grid.AllowUserToAddRows = false; _grid.AllowUserToResizeRows = false;
            _grid.SelectionMode = DataGridViewSelectionMode.FullRowSelect; _grid.MultiSelect = false; _grid.RowTemplate.Height = 30;
            _grid.ShowCellToolTips = true;
            _grid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
            _grid.Columns.Add("cStatus", "状态"); _grid.Columns.Add("cName", "项目"); _grid.Columns.Add("cDetail", "详情"); _grid.Columns.Add("cTip", "建议");
            _grid.Columns[0].FillWeight = 42; _grid.Columns[1].FillWeight = 84; _grid.Columns[2].FillWeight = 150; _grid.Columns[3].FillWeight = 84;
            try { typeof(DataGridView).GetProperty("DoubleBuffered", BindingFlags.Instance | BindingFlags.NonPublic).SetValue(_grid, true, null); } catch { }
            left.Controls.Add(_grid); _gridCaption = MakeCaption("检测结果"); left.Controls.Add(_gridCaption);

            Panel right = BorderedPanel(); right.Dock = DockStyle.Fill;
            _log = new RichTextBox();
            _log.Dock = DockStyle.Fill; _log.Margin = new Padding(0); _log.BorderStyle = BorderStyle.None; _log.ReadOnly = true; _log.BackColor = Theme.LogBg; _log.ForeColor = Theme.Text;
            _log.Font = Theme.Mono; _log.WordWrap = false; _log.DetectUrls = false; _log.HideSelection = false; _log.ScrollBars = RichTextBoxScrollBars.Vertical;
            right.Controls.Add(_log); right.Controls.Add(MakeCaption("运行日志"));

            mid.Controls.Add(left, 0, 0); mid.Controls.Add(right, 1, 0);
            _mid = mid;
            return mid;
        }

        Label MakeCaption(string text)
        {
            Label c = new Label(); c.Text = text; c.Dock = DockStyle.Top; c.Height = 22; c.Margin = new Padding(0); c.BackColor = Theme.Card;
            c.ForeColor = Theme.Muted; c.Font = Theme.Small; c.TextAlign = ContentAlignment.BottomLeft; c.Padding = new Padding(10, 0, 0, 3);
            return c;
        }

        Panel BorderedPanel()
        {
            Panel p = new Panel(); p.BackColor = Theme.Card; p.Margin = new Padding(0); p.Padding = new Padding(1, 1, 1, 1);
            p.Paint += delegate(object s, PaintEventArgs e)
            {
                Graphics g = e.Graphics; g.SmoothingMode = SmoothingMode.AntiAlias;
                float k = Theme.K(g);
                Rectangle r = new Rectangle(0, 0, p.Width - 1, p.Height - 1);
                using (GraphicsPath gp = Theme.Round(r, (int)(10 * k))) using (Pen pen = new Pen(Theme.Border)) g.DrawPath(pen, gp);
            };
            return p;
        }

        // 底部区：TableLayoutPanel 单列四行，行序固定 = 选项(30) / 按钮(50) / 进度条(10) / 状态文字(24)，不再用 Dock=Top 互相压
        TableLayoutPanel BuildBottom()
        {
            TableLayoutPanel b = new TableLayoutPanel();
            b.Dock = DockStyle.Bottom; b.BackColor = Theme.Bg; b.Margin = new Padding(0); b.Padding = new Padding(0);
            b.ColumnCount = 1; b.RowCount = 4;
            b.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            b.RowStyles.Add(new RowStyle(SizeType.Absolute, OptRow));
            b.RowStyles.Add(new RowStyle(SizeType.Absolute, BtnRow));
            b.RowStyles.Add(new RowStyle(SizeType.Absolute, ProgRow));
            b.RowStyles.Add(new RowStyle(SizeType.Absolute, StatusRow));
            b.Height = OptRow + BtnRow + ProgRow + StatusRow;
            b.SuspendLayout();

            FlowLayoutPanel opts = new FlowLayoutPanel(); opts.Dock = DockStyle.Fill; opts.Margin = new Padding(0); opts.Padding = new Padding(16, 0, 16, 0);
            opts.BackColor = Theme.Bg; opts.WrapContents = false;
            _chkTun = MakeCheck("修复时禁用残留 TUN 网卡"); _chkDns = MakeCheck("强制 DNS 改回自动"); _chkRenew = MakeCheck("DHCP 续租");
            opts.Controls.Add(_chkTun); opts.Controls.Add(_chkDns); opts.Controls.Add(_chkRenew);
            Label tip = new Label(); tip.Text = "修复前自动备份，可回滚"; tip.AutoSize = true; tip.ForeColor = Theme.Muted; tip.Font = Theme.Small; tip.Margin = new Padding(18, 5, 0, 0); tip.BackColor = Theme.Bg;
            opts.Controls.Add(tip);
            b.Controls.Add(opts, 0, 0);

            FlowLayoutPanel btns = new FlowLayoutPanel(); btns.Dock = DockStyle.Fill; btns.Margin = new Padding(0); btns.Padding = new Padding(16, 4, 16, 0);
            btns.BackColor = Theme.Bg; btns.WrapContents = false;
            _btnDiag = MakeBtn("仅诊断", false); _btnDiag.Accent = Theme.Blue; _btnDiag.Click += async delegate { await RunMode("diag"); };
            _btnFix = MakeBtn("一键修复", true); _btnFix.Accent = Theme.Blue; _btnFix.Click += async delegate { await RunMode("fix"); };
            _btnDeep = MakeBtn("深度修复（替代重启）", true); _btnDeep.Accent = Theme.Amber; _btnDeep.Click += async delegate { await RunMode("deep"); };
            btns.Controls.Add(_btnDiag); btns.Controls.Add(_btnFix); btns.Controls.Add(_btnDeep);
            b.Controls.Add(btns, 0, 1);

            Panel pg = new Panel(); pg.Dock = DockStyle.Fill; pg.Margin = new Padding(0); pg.Padding = new Padding(16, 2, 16, 2); pg.BackColor = Theme.Bg;
            _progress = new PillProgress(); _progress.Dock = DockStyle.Fill; _progress.Margin = new Padding(0); pg.Controls.Add(_progress);
            b.Controls.Add(pg, 0, 2);

            _status = new Label(); _status.Dock = DockStyle.Fill; _status.Margin = new Padding(0); _status.AutoSize = false; _status.AutoEllipsis = true;
            _status.TextAlign = ContentAlignment.MiddleLeft; _status.Padding = new Padding(16, 0, 16, 0);
            _status.ForeColor = Theme.Muted; _status.Font = Theme.Small; _status.BackColor = Theme.Bg; _status.Text = "就绪" + (_dryRun ? " · 演练模式：不会修改任何设置" : "");
            b.Controls.Add(_status, 0, 3);

            b.ResumeLayout(true);
            return b;
        }
        CheckBox MakeCheck(string t)
        {
            CheckBox c = new CheckBox(); c.Text = t; c.AutoSize = true; c.ForeColor = Theme.Text; c.BackColor = Theme.Bg; c.Font = Theme.Font; c.Margin = new Padding(0, 4, 18, 0);
            c.UseVisualStyleBackColor = false;
            return c;
        }
        RoundButton MakeBtn(string t, bool primary)
        {
            RoundButton r = new RoundButton(); r.Text = t; r.Primary = primary; r.Margin = new Padding(0, 0, 10, 0);
            r.FitWidth(_k);
            return r;
        }

        void SetBusy(bool busy)
        {
            _btnDiag.Enabled = !busy; _btnFix.Enabled = !busy; _btnDeep.Enabled = !busy;
            _chkTun.Enabled = !busy; _chkDns.Enabled = !busy; _chkRenew.Enabled = !busy;
        }

        void LogLine(string s, Color? c)
        {
            Color col = c.HasValue ? c.Value : Theme.Text;
            if (!c.HasValue)
            {
                if (s.Contains("[FAIL]")) col = Theme.Red;
                else if (s.Contains("[WARN]")) col = Theme.Amber;
                else if (s.Contains("[OK]")) col = Theme.Green;
                else if (s.Contains("[INFO]") || s.Contains("dry-run")) col = Theme.Muted;
                else if (s.Contains("===")) col = Theme.Blue;
            }
            _log.SelectionStart = _log.TextLength; _log.SelectionColor = col; _log.AppendText(s + "\n"); _log.SelectionColor = Theme.Text; _log.SelectionStart = _log.TextLength; _log.ScrollToCaret();
        }

        // 引擎 JSON 输出位置：LOCALAPPDATA → TEMP → 引擎目录，取第一个真实可写的
        string TempJson()
        {
            string name = "netfix-" + Guid.NewGuid().ToString("N") + ".json";
            List<string> dirs = new List<string>();
            dirs.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetFix"));
            dirs.Add(Path.GetTempPath());
            dirs.Add(Engine.Dir);
            foreach (string d in dirs)
            {
                string p = Path.Combine(d, name);
                try { Directory.CreateDirectory(d); File.WriteAllText(p, ""); return p; } catch { }
            }
            return Path.Combine(Path.GetTempPath(), name);
        }

        async Task RunMode(string mode)
        {
            if (_busy) return;
            _busy = true; SetBusy(true); _log.Clear();
            string tmp = TempJson();
            string args = "-JsonOut " + Engine.PsQuote(tmp);
            if (mode == "diag") args += " -Diag -SkipBackup";
            if (mode == "deep") args += " -Deep -DisableTun";
            if (mode != "diag")
            {
                if (_chkDns.Checked) args += " -ResetDns";
                if (_chkRenew.Checked) args += " -Renew";
                if (mode == "fix" && _chkTun.Checked) args += " -DisableTun";
            }
            if (_dryRun) { args += " -DryRun"; if (mode != "diag") args += " -SkipBackup"; }    // 演练不改任何设置，无需备份（diag 已带 -SkipBackup）
            _progress.SetState(PillProgress.PState.Running);
            _status.Text = (mode == "diag" ? "正在诊断（只读）…" : (mode == "deep" ? "正在深度修复…" : "正在修复…")) + (_dryRun ? "  演练模式：不会修改任何设置" : "");
            if (mode != "diag") LogLine("提示：修复前请确认所有梯子 / 代理 / 抓包 / 加速器已退出", Theme.Amber);
            Engine.Log("RunMode start mode=" + mode + " args=" + args);

            Stopwatch sw = Stopwatch.StartNew(); string err = null; int code = -1;
            try
            {
                code = await Task.Run<int>(delegate
                {
                    return Engine.Run(args, delegate(string l) { Ui(delegate { LogLine(l, null); }); }, out err);
                });
            }
            catch (Exception ex) { LogLine("运行失败：" + ex.Message, Theme.Red); Engine.Log("RunMode exception: " + ex.GetType().Name + ": " + ex.Message); }
            sw.Stop();

            Result r = Result.Load(tmp); try { File.Delete(tmp); } catch { }
            if (!string.IsNullOrEmpty(err)) LogLine(err.Trim(), Theme.Muted);
            bool after = false; int failed = 0, skipped = 0;
            if (r != null)
            {
                // 修复 / 深度修复：引擎若给出修复后复检结果（FindingsAfter），表格与状态卡改用它；没有则回退到修复前的 Findings
                after = mode != "diag" && r.FindingsAfter.Count > 0;
                List<Dictionary<string, object>> list = after ? r.FindingsAfter : r.Findings;
                if (after)
                {
                    _gridCaption.Text = "修复后复检结果";
                    LogLine("=== 修复后复检：OK " + Result.Count(list, "OK") + " · WARN " + Result.Count(list, "WARN") + " · FAIL " + Result.Count(list, "FAIL") + " ===", Theme.Blue);
                }
                else _gridCaption.Text = mode == "diag" ? "检测结果" : "检测结果（引擎未提供修复后复检）";
                FillGrid(list); UpdateCards(list);
                failed = mode == "diag" ? 0 : r.FailedSteps; skipped = mode == "diag" ? 0 : r.SkippedSteps;
                if (!string.IsNullOrEmpty(r.BackupDir)) LogLine("备份目录：" + r.BackupDir, Theme.Muted);
            }
            else if (code != 0) LogLine("引擎退出码 " + code + (string.IsNullOrEmpty(err) ? "" : "：" + err.Trim()), Theme.Red);
            Engine.Log("RunMode end mode=" + mode + " code=" + code + " rows=" + (r == null ? -1 : r.Findings.Count) + " after=" + (r == null ? -1 : r.FindingsAfter.Count) + " failed=" + failed + " skipped=" + skipped + " ms=" + sw.ElapsedMilliseconds);

            _progress.SetState(PillProgress.PState.Done);
            string st = "完成 · " + sw.Elapsed.TotalSeconds.ToString("0.0") + " s";
            if (after) st += " · 修复后";
            if (failed > 0) { st += " · " + failed + " 步失败，详见日志"; _status.ForeColor = Theme.Red; }
            else if (skipped > 0) { st += " · " + skipped + " 步跳过，详见日志"; _status.ForeColor = Theme.Amber; }
            else _status.ForeColor = Theme.Muted;
            if (r != null && !r.IsAdmin && mode != "diag" && !_dryRun) st += " · 非管理员运行，需要提权的步骤被跳过";
            if (r != null && r.DryRun) st += " · 演练";
            if (_otherAccount && mode != "diag") st += " · 以管理员账号 " + Environment.UserName + " 运行，系统代理属于该账号";
            _status.Text = st;
            SetBusy(false); _busy = false;

            if (mode != "diag" && !_dryRun && !_noMsg)
            {
                if (failed > 0)
                    MessageBox.Show(this, "修复完成，但有 " + failed + " 步未成功" + (skipped > 0 ? "，另有 " + skipped + " 步被跳过" : "") + "。\n\n请查看左侧「运行日志」了解失败原因，然后：\n1. 打开浏览器测试网络\n2. 仍不通 → 以管理员身份重新运行，并确认梯子全部退出后再点「深度修复（替代重启）」", "NetFix · 部分步骤失败", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                else if (skipped > 0)
                    MessageBox.Show(this, "修复完成，" + skipped + " 步被跳过（详见运行日志）。\n\n1. 打开浏览器测试网络\n2. 仍慢 / 不通 → 以管理员身份运行，确认梯子全部退出后点「深度修复（替代重启）」", "NetFix · 部分步骤跳过", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                else
                    MessageBox.Show(this, "修复完成。\n\n1. 打开浏览器测试网络\n2. 仍慢 / 不通 → 点「深度修复（替代重启）」\n3. 还不行 → 确认梯子全部退出，勾选「禁用残留 TUN 网卡」后再深度修复", "NetFix", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }

        void FillGrid(List<Dictionary<string, object>> list)
        {
            _grid.SuspendLayout(); _grid.Rows.Clear();
            foreach (Dictionary<string, object> f in list)
            {
                string st = Result.S(f, "状态");
                int idx = _grid.Rows.Add(st, Result.S(f, "项目"), Result.S(f, "详情"), Result.S(f, "建议"));
                DataGridViewRow row = _grid.Rows[idx];
                Color bg = Theme.Card, fg = Theme.Text;
                if (st == "FAIL") { bg = Color.FromArgb(58, 29, 31); fg = Color.FromArgb(251, 191, 191); }
                else if (st == "WARN") { bg = Color.FromArgb(58, 46, 22); fg = Color.FromArgb(254, 243, 199); }
                else if (st == "INFO") { fg = Theme.Muted; }
                row.DefaultCellStyle.BackColor = bg; row.DefaultCellStyle.ForeColor = fg;
                row.DefaultCellStyle.SelectionBackColor = Color.FromArgb(45, 59, 90); row.DefaultCellStyle.SelectionForeColor = fg;
            }
            _grid.ResumeLayout();
            // 清除默认选中：否则首行被选中色覆盖，看不到 WARN/FAIL 行色
            try { _grid.CurrentCell = null; _grid.ClearSelection(); } catch { }
        }

        void UpdateCards(List<Dictionary<string, object>> list)
        {
            Dictionary<string, object> f = Result.Find(list, "系统代理(WinINET)");
            string st = Result.S(f, "状态"), det = Result.S(f, "详情");
            if (st == "OK") _cProxy.Set("干净", "WinINET / WinHTTP 正常", Theme.Green);
            else if (st == "FAIL") _cProxy.Set("死代理", det, Theme.Red);
            else _cProxy.Set(det.Contains("ProxyEnable=1") ? "代理开启" : "有残留", det, Theme.Amber);

            // 多块网卡时取状态最差的 DNS 项（FAIL > WARN > OK），同状态优先带延迟数值的
            Dictionary<string, object> d = null; int best = -1;
            foreach (Dictionary<string, object> x in list)
            {
                if (!Result.S(x, "项目").StartsWith("DNS ", StringComparison.Ordinal)) continue;
                string xs = Result.S(x, "状态");
                int rank = xs == "FAIL" ? 3 : (xs == "WARN" ? 2 : (xs == "OK" ? 1 : 0));
                if (rank > best) { best = rank; d = x; }
            }
            st = Result.S(d, "状态"); det = Result.S(d, "详情");
            Match m = Regex.Match(det, @"\((\d+)ms\)");
            string ms = m.Success ? (int.Parse(m.Groups[1].Value) >= 1000 ? ((double)int.Parse(m.Groups[1].Value) / 1000).ToString("0.0") + " s" : m.Groups[1].Value + " ms") : "";
            string servers = Regex.Replace(det, @"\s*\(\d+ms\)", "");
            if (d == null) _cDns.Set("—", "无活动网卡", Theme.Muted);
            else if (st == "OK") _cDns.Set(ms.Length > 0 ? ms : "自动获取", ms.Length > 0 ? servers : "DHCP 下发", Theme.Green);
            else if (st == "FAIL") _cDns.Set("失败", servers, Theme.Red);
            else _cDns.Set(ms.Length > 0 ? ms : "较慢", servers, Theme.Amber);

            Dictionary<string, object> c = Result.Find(list, "连通性");
            st = Result.S(c, "状态"); det = Result.S(c, "详情");
            if (st == "OK") _cNet.Set("正常", det, Theme.Green);
            else if (st == "FAIL") _cNet.Set("断网", det, Theme.Red);
            else _cNet.Set("部分异常", det, Theme.Amber);
        }

        void Shot()
        {
            try { using (Bitmap bmp = new Bitmap(Width, Height)) { DrawToBitmap(bmp, new Rectangle(0, 0, Width, Height)); bmp.Save(_selfShot, ImageFormat.Png); } } catch { }
            _shotTaken = true; Close();
        }
    }
}
