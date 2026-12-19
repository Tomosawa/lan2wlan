using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

public sealed class ServerSettings
{
    public long Revision { get; set; }
    public bool Public { get; set; }
    public string Host { get; set; }
    public int HTTPPort { get; set; }
    public int HTTPSPort { get; set; }
    public int RelayPort { get; set; }
    public int MetricsPort { get; set; }
    public bool UDPRelay { get; set; }
    public bool RegistrationOpen { get; set; }
    public string CertificateExpires { get; set; }
    public string CertificateFile { get; set; }
    public string PrivateKeyFile { get; set; }
}

internal sealed class SettingsWindow : Form
{
    private readonly CheckBox exposed = new CheckBox { Text = "允许其他设备访问（HTTPS / Relay）", AutoSize = true };
    private readonly CheckBox udp = new CheckBox { Text = "启用 UDP Relay（与 TLS Relay 使用相同端口）", AutoSize = true };
    private readonly CheckBox registration = new CheckBox { Text = "允许注册新账号", AutoSize = true };
    private readonly TextBox host = new TextBox { MaxLength = 253 };
    private readonly TextBox certificate = new TextBox();
    private readonly TextBox key = new TextBox();
    private readonly Button browseCertificate = Button("浏览…");
    private readonly Button browseKey = Button("浏览…");
    private readonly NumericUpDown http = Port();
    private readonly NumericUpDown https = Port();
    private readonly NumericUpDown relay = Port();
    private readonly NumericUpDown metrics = Port();
    private readonly Label services = Label("");
    private readonly Label message = Label("");
    private readonly Label expiry = Label("");
    private readonly Button save = Button("保存并启动");
    private readonly Button start = Button("启动");
    private readonly Button stop = Button("停止");
    private readonly Button token = Button("复制管理台令牌");
    private readonly Panel scroll = new Panel { Dock = DockStyle.Fill, AutoScroll = true };
    private readonly Timer refresh = new Timer { Interval = 1500 };
    private readonly JavaScriptSerializer json = new JavaScriptSerializer();
    private ServerSettings current;
    private bool busy;

    internal SettingsWindow()
    {
        Text = TrayProgram.Product + " · 设置";
        StartPosition = FormStartPosition.CenterScreen;
        AutoScaleMode = AutoScaleMode.Dpi;
        Font = SystemFonts.MessageBoxFont;
        MinimizeBox = false;
        ClientSize = new Size(680, 565);
        MinimumSize = new Size(560, 510);
        Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);

        var grid = new TableLayoutPanel
        {
            ColumnCount = 2, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Dock = DockStyle.Top, Padding = new Padding(22, 12, 22, 12)
        };
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 138));
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        AddWide(grid, Section("服务状态"));
        AddWide(grid, services);
        AddWide(grid, Buttons(start, stop, token));
        AddWide(grid, Section("地址与端口"));
        AddWide(grid, exposed);
        Add(grid, "服务端域名 / IP", host);
        Add(grid, "Control 本机 HTTP", http);
        Add(grid, "Control HTTPS", https);
        Add(grid, "Relay TLS / UDP", relay);
        Add(grid, "Relay 本机状态端口", metrics);
        AddWide(grid, udp);
        AddWide(grid, registration);
        AddWide(grid, Section("TLS 证书"));
        Add(grid, "PEM 完整证书链", FileInput(certificate, browseCertificate));
        Add(grid, "PEM 未加密私钥", FileInput(key, browseKey));
        AddWide(grid, expiry);
        AddWide(grid, Label("对外访问时，请在防火墙放行 HTTPS 和 Relay 端口。"));
        AddWide(grid, message);
        scroll.Controls.Add(grid);
        var close = Button("关闭");
        close.Click += delegate { Close(); };
        CancelButton = close;
        var footer = Buttons(close, save);
        footer.FlowDirection = FlowDirection.RightToLeft;
        footer.Padding = new Padding(20, 6, 20, 8);
        footer.Dock = DockStyle.Bottom;
        Controls.Add(scroll);
        Controls.Add(footer);

        exposed.CheckedChanged += delegate { UpdateMode(); };
        browseCertificate.Click += delegate { ChoosePem(certificate); };
        browseKey.Click += delegate { ChoosePem(key); };
        start.Click += async delegate { await Operate("start", null, "Control 与 Relay 已就绪。"); };
        stop.Click += async delegate { await Operate("stop", null, "服务已停止，下次开机时仍会自动启动。"); };
        save.Click += async delegate { await Save(); };
        token.Click += async delegate { await CopyToken(); };
        Shown += async delegate
        {
            RefreshStatus();
            refresh.Start();
            await RunBusy(async delegate { await LoadSettings(); });
        };
        refresh.Tick += delegate { RefreshStatus(); };
        FormClosing += delegate(object sender, FormClosingEventArgs e) { e.Cancel = busy; };
        FormClosed += delegate { refresh.Dispose(); };
        UpdateMode();
    }

    private static NumericUpDown Port()
    {
        return new NumericUpDown { Minimum = 1, Maximum = 65535, Width = 110 };
    }

    private static Button Button(string text)
    {
        return new Button { Text = text, AutoSize = true, MinimumSize = new Size(76, 28) };
    }

    private static Label Label(string text)
    {
        return new Label { Text = text, AutoSize = true, Margin = new Padding(3, 5, 3, 5) };
    }

    private Label Section(string text)
    {
        return new Label { Text = text, AutoSize = true, Font = new Font(Font, FontStyle.Bold),
            ForeColor = Color.FromArgb(20, 103, 99), Margin = new Padding(3, 12, 3, 5) };
    }

    private static FlowLayoutPanel Buttons(params Button[] buttons)
    {
        var panel = new FlowLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink };
        panel.Controls.AddRange(buttons);
        return panel;
    }

    private static void AddWide(TableLayoutPanel grid, Control control)
    {
        int row = grid.RowCount++;
        grid.Controls.Add(control, 0, row);
        grid.SetColumnSpan(control, 2);
    }

    private static void Add(TableLayoutPanel grid, string text, Control field)
    {
        int row = grid.RowCount++;
        var label = Label(text);
        label.Anchor = AnchorStyles.Left;
        field.Anchor = field is NumericUpDown ? AnchorStyles.Left : AnchorStyles.Left | AnchorStyles.Right;
        grid.Controls.Add(label, 0, row);
        grid.Controls.Add(field, 1, row);
    }

    private static Panel FileInput(TextBox field, Button browse)
    {
        var panel = new Panel { Height = 30, Margin = new Padding(3, 0, 3, 0) };
        browse.Dock = DockStyle.Right;
        field.Dock = DockStyle.Fill;
        panel.Controls.Add(field);
        panel.Controls.Add(browse);
        return panel;
    }

    private void ChoosePem(TextBox target)
    {
        using (var dialog = new OpenFileDialog
        {
            CheckFileExists = true,
            Filter = "PEM 文件 (*.pem;*.crt;*.key)|*.pem;*.crt;*.key|所有文件 (*.*)|*.*",
            RestoreDirectory = true
        })
        {
            if (dialog.ShowDialog(this) == DialogResult.OK)
                target.Text = dialog.FileName;
        }
    }

    private void UpdateMode()
    {
        bool edit = current != null && !busy;
        scroll.Enabled = !busy;
        exposed.Enabled = edit;
        save.Enabled = start.Enabled = stop.Enabled = token.Enabled = edit;
        host.Enabled = https.Enabled = exposed.Checked && edit;
        certificate.Enabled = key.Enabled = browseCertificate.Enabled = browseKey.Enabled = exposed.Checked && edit;
        http.Enabled = relay.Enabled = metrics.Enabled = udp.Enabled = registration.Enabled = edit;
        if (!exposed.Checked)
            expiry.Text = "本机模式使用自动生成的测试证书。保存时可更新。";
        else if (current != null && current.Public)
            expiry.Text = "当前证书有效期至 " + current.CertificateExpires + "。留空沿用。";
        else
            expiry.Text = "证书须匹配填写的服务端域名或 IP。";
    }

    private void RefreshStatus()
    {
        services.Text = "Control · " + TrayProgram.Status(TrayProgram.Control) +
            "     Relay · " + TrayProgram.Status(TrayProgram.Relay);
    }

    private async Task LoadSettings()
    {
        var settings = json.Deserialize<ServerSettings>(await Manager("settings", null));
        current = settings;
        exposed.Checked = settings.Public;
        host.Text = settings.Host == "localhost" ? "" : settings.Host;
        http.Value = settings.HTTPPort;
        https.Value = settings.HTTPSPort >= 1 && settings.HTTPSPort <= 65535 ? settings.HTTPSPort : 443;
        relay.Value = settings.RelayPort;
        metrics.Value = settings.MetricsPort;
        udp.Checked = settings.UDPRelay;
        registration.Checked = settings.RegistrationOpen;
        certificate.Clear();
        key.Clear();
    }

    private async Task Save()
    {
        var edit = new ServerSettings
        {
            Revision = current.Revision, Public = exposed.Checked, Host = host.Text.Trim(),
            HTTPPort = (int)http.Value, HTTPSPort = (int)https.Value, RelayPort = (int)relay.Value,
            MetricsPort = (int)metrics.Value, UDPRelay = udp.Checked,
            RegistrationOpen = registration.Checked,
            CertificateFile = exposed.Checked ? certificate.Text.Trim() : "",
            PrivateKeyFile = exposed.Checked ? key.Text.Trim() : ""
        };
        bool saved = await Operate("apply", json.Serialize(edit), "设置已保存。Control 与 Relay 已就绪。");
        if (saved)
            await RunBusy(async delegate { await LoadSettings(); }, false);
    }

    private async Task<bool> Operate(string command, string input, string success)
    {
        return await RunBusy(async delegate
        {
            await Manager(command, input);
            message.Text = success;
        });
    }

    private async Task CopyToken()
    {
        await RunBusy(async delegate
        {
            var value = (await Manager("admin-token", null)).Trim();
            Clipboard.SetText(value);
            message.Text = "管理台令牌已复制到剪贴板，请在使用后清除。";
        });
    }

    private async Task<bool> RunBusy(Func<Task> operation, bool resetStatus = true)
    {
        busy = true;
        if (resetStatus)
            message.Text = "正在处理…";
        UpdateMode();
        try
        {
            await operation();
            if (message.Text == "正在处理…")
                message.Text = "";
            return true;
        }
        catch (Exception error)
        {
            message.Text = "操作失败，详见错误提示。";
            MessageBox.Show(this, error.Message, TrayProgram.Product, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return false;
        }
        finally
        {
            busy = false;
            UpdateMode();
            RefreshStatus();
        }
    }

    private static Task<string> Manager(string command, string input)
    {
        return Task.Run(async delegate
        {
            var path = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "p2wlan-server-manager.exe");
            using (var process = Process.Start(new ProcessStartInfo(path, command)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = input != null,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            }))
            {
                var stdout = process.StandardOutput.ReadToEndAsync();
                var stderr = process.StandardError.ReadToEndAsync();
                if (input != null)
                {
                    // The Go helper reads UTF-8, regardless of the active Windows code page.
                    var payload = Encoding.UTF8.GetBytes(input);
                    await process.StandardInput.BaseStream.WriteAsync(payload, 0, payload.Length);
                    process.StandardInput.Close();
                }
                var output = await stdout;
                var error = await stderr;
                process.WaitForExit();
                if (process.ExitCode != 0)
                    throw new InvalidOperationException(error.Trim());
                return output;
            }
        });
    }
}
