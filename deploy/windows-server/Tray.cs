using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Security.Principal;
using System.ServiceProcess;
using System.Threading;
using System.Windows.Forms;

internal static class TrayProgram
{
    internal const string Product = "lan2wlan 服务端";
    internal const string Control = "Lan2WlanControl";
    internal const string Relay = "Lan2WlanRelay";

    [STAThread]
    private static void Main(string[] args)
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        if (args.Length == 1 && args[0] == "--settings")
        {
            using (var identity = WindowsIdentity.GetCurrent())
            {
                if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                {
                    OpenSettings();
                    return;
                }
            }
            using (var window = new SettingsWindow())
                Application.Run(window);
            return;
        }

        bool created;
        using (var mutex = new Mutex(true, @"Local\Lan2WlanServerTray", out created))
        {
            if (!created)
                return;
            using (Icon icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath))
            using (var menu = new ContextMenuStrip())
            using (var notify = new NotifyIcon())
            {
                var control = menu.Items.Add("");
                var relay = menu.Items.Add("");
                control.Enabled = relay.Enabled = false;
                menu.Opening += delegate
                {
                    control.Text = "Control · " + Status(Control);
                    relay.Text = "Relay · " + Status(Relay);
                };
                menu.Items.Add(new ToolStripSeparator());
                menu.Items.Add("服务端设置…", null, delegate { OpenSettings(); });
                menu.Items.Add("退出托盘", null, delegate { Application.ExitThread(); });
                notify.Icon = icon;
                notify.Text = Product;
                notify.ContextMenuStrip = menu;
                notify.MouseDoubleClick += delegate { OpenSettings(); };
                notify.Visible = true;
                Application.Run();
                notify.Visible = false;
            }
        }
    }

    internal static string Status(string name)
    {
        try
        {
            using (var service = new ServiceController(name))
            {
                switch (service.Status)
                {
                    case ServiceControllerStatus.Running: return "运行中";
                    case ServiceControllerStatus.Stopped: return "已停止";
                    case ServiceControllerStatus.StartPending: return "正在启动";
                    case ServiceControllerStatus.StopPending: return "正在停止";
                    default: return service.Status.ToString();
                }
            }
        }
        catch (InvalidOperationException)
        {
            return "状态不可用";
        }
    }

    private static void OpenSettings()
    {
        try
        {
            Process.Start(new ProcessStartInfo(Application.ExecutablePath, "--settings")
            {
                UseShellExecute = true,
                Verb = "runas"
            });
        }
        catch (Win32Exception error)
        {
            if (error.NativeErrorCode != 1223)
                MessageBox.Show(error.Message, Product, MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }
}
