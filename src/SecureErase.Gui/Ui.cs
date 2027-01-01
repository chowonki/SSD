using System.Runtime.InteropServices;
using SecureErase.Core;

namespace SecureErase.Gui;

/// <summary>Small layout / message-box helpers shared by all forms.</summary>
internal static class Ui
{
    public static readonly Color DangerColor = Color.FromArgb(0xB0, 0x10, 0x10);
    public static readonly Color SuccessColor = Color.FromArgb(0x1B, 0x7A, 0x2F);
    public static readonly Color CautionColor = Color.FromArgb(0xB3, 0x6B, 0x00);

    /// <summary>Configures DPI scaling for a hand-written form. Call first in the constructor.</summary>
    public static void InitForm(Form form)
    {
        form.AutoScaleDimensions = new SizeF(96F, 96F);
        form.AutoScaleMode = AutoScaleMode.Dpi;
        form.ShowInTaskbar = form is MainForm;
    }

    public static TableLayoutPanel Table(int columns, int rows)
    {
        var t = new TableLayoutPanel
        {
            ColumnCount = columns,
            RowCount = rows,
            Dock = DockStyle.Fill,
            Margin = Padding.Empty,
        };
        return t;
    }

    public static Label Text(string text, bool bold = false) => new()
    {
        Text = text,
        AutoSize = true,
        Anchor = AnchorStyles.Left,
        Margin = new Padding(3, 5, 3, 5),
        Font = bold ? new Font(Control.DefaultFont, FontStyle.Bold) : null,
        UseMnemonic = false,
    };

    /// <summary>A label that wraps inside a table cell (AutoSize row, Percent/Fill column).</summary>
    public static Label Wrapping(string text) => new()
    {
        Text = text,
        AutoSize = true,
        Dock = DockStyle.Fill,
        Margin = new Padding(3, 4, 3, 4),
        UseMnemonic = false,
    };

    public static Button Button(string text) => new()
    {
        Text = text,
        AutoSize = true,
        AutoSizeMode = AutoSizeMode.GrowOnly,
        MinimumSize = new Size(96, 30),
        Padding = new Padding(8, 2, 8, 2),
        Margin = new Padding(4),
    };

    public static ListView List(params string[] columns)
    {
        var lv = new ListView
        {
            View = View.Details,
            FullRowSelect = true,
            HideSelection = false,
            MultiSelect = false,
            ShowItemToolTips = true,
            Dock = DockStyle.Fill,
            HeaderStyle = ColumnHeaderStyle.Nonclickable,
        };
        foreach (string c in columns) lv.Columns.Add(c);
        // Column widths can only be fitted to their content once the native control exists.
        lv.HandleCreated += (_, _) => lv.BeginInvoke(() =>
        {
            if (!lv.IsDisposed) FitColumns(lv);
        });
        return lv;
    }

    /// <summary>Sizes every column to the larger of header and content (DPI independent).</summary>
    public static void FitColumns(ListView lv)
    {
        if (lv.Columns.Count == 0) return;
        if (lv.IsHandleCreated) lv.AutoResizeColumns(ColumnHeaderAutoResizeStyle.HeaderSize);
        else foreach (ColumnHeader c in lv.Columns) c.Width = -2;
    }

    public static TextBox ReadOnlyBox(string text = "") => new()
    {
        Text = text,
        ReadOnly = true,
        Multiline = true,
        ScrollBars = ScrollBars.Vertical,
        WordWrap = true,
        Dock = DockStyle.Fill,
        BackColor = SystemColors.Window,
        TabStop = false,
    };

    public static void Info(IWin32Window? owner, string text) =>
        MessageBox.Show(owner, text, Strings.ProductName, MessageBoxButtons.OK, MessageBoxIcon.Information);

    public static void Warn(IWin32Window? owner, string text) =>
        MessageBox.Show(owner, text, Strings.ProductName, MessageBoxButtons.OK, MessageBoxIcon.Warning);

    public static void Error(IWin32Window? owner, string text) =>
        MessageBox.Show(owner, text, Strings.ProductName, MessageBoxButtons.OK, MessageBoxIcon.Error);

    /// <summary>User-presentable description of an exception (Core exceptions already carry Korean text).</summary>
    public static string Describe(Exception ex) => ex switch
    {
        AggregateException { InnerExceptions.Count: 1 } agg => Describe(agg.InnerExceptions[0]),
        SecureEraseException see => see.Message,
        _ => $"{ex.GetType().Name}: {ex.Message}",
    };
}

/// <summary>Win32 calls used only by the GUI.</summary>
internal static class GuiNative
{
    public const uint EsSystemRequired = 0x00000001;
    public const uint EsContinuous = 0x80000000;

    /// <summary>Returns the previous state, or 0 on failure.</summary>
    [DllImport("kernel32.dll")]
    public static extern uint SetThreadExecutionState(uint esFlags);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ShutdownBlockReasonCreate(IntPtr hWnd, string reason);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ShutdownBlockReasonDestroy(IntPtr hWnd);
}
