namespace SecureErase.Gui;

/// <summary>Short explanation of the erase methods and their limits.</summary>
internal sealed class HelpDialog : Form
{
    public HelpDialog()
    {
        Ui.InitForm(this);
        SuspendLayout();

        Text = UiText.HelpTitle;
        StartPosition = FormStartPosition.CenterParent;
        MinimizeBox = false;
        MaximizeBox = false;
        ClientSize = new Size(720, 560);
        MinimumSize = new Size(480, 360);

        var root = Ui.Table(1, 2);
        root.Padding = new Padding(10);
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var body = Ui.ReadOnlyBox(UiText.HelpBody);
        root.Controls.Add(body, 0, 0);

        var close = Ui.Button(UiText.Close);
        close.Anchor = AnchorStyles.Right;
        close.DialogResult = DialogResult.OK;
        root.Controls.Add(close, 0, 1);

        Controls.Add(root);
        AcceptButton = close;
        CancelButton = close;

        ResumeLayout(false);
        PerformLayout();
        Shown += (_, _) =>
        {
            body.Select(0, 0);
            close.Focus();
        };
    }
}
