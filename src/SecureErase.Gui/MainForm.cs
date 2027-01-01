using SecureErase.Core;

namespace SecureErase.Gui;

/// <summary>Main window: disk list, details, method and option selection.</summary>
internal sealed class MainForm : Form
{
    private sealed record MethodOption(EraseMethod Method, RadioButton Radio)
    {
        /// <summary>Why the radio button is disabled (shown as a tooltip); empty when selectable.</summary>
        public string DisabledReason { get; set; } = "";
    }

    private sealed record PassPreset(string Name, OverwritePattern[] Passes)
    {
        public override string ToString() => Name;
    }

    private sealed record VerifyChoice(VerifyMode Mode)
    {
        public override string ToString() => Strings.VerifyModeName(Mode);
    }

    private readonly ISecureEraseService _service;

    private readonly ListView _diskList;
    private readonly ListView _volumeList;
    private readonly ListView _capabilityList;
    private readonly Button _refreshButton;
    private readonly Button _helpButton;
    private readonly Button _startButton;
    private readonly Label _infoLabel;
    private readonly Label _protectionLabel;
    private readonly Label _statusLabel;
    private readonly FlowLayoutPanel _methodPanel;
    private readonly List<MethodOption> _methodOptions = [];
    private readonly GroupBox _overwriteGroup;
    private readonly ComboBox _passCombo;
    private readonly ComboBox _verifyCombo;
    private readonly CheckBox _trimCheck;
    private readonly CheckBox _fallbackCheck;
    private readonly CheckBox _forceDismountCheck;
    private readonly Control _optionsPanel;
    private readonly ToolTip _toolTip = new() { AutoPopDelay = 20000 };
    private readonly ToolTip _disabledTip = new();
    private Control? _disabledTipTarget;

    private DiskInfo? _selectedDisk;
    private EraseCapabilities? _capabilities;
    private int _probeGeneration;
    private bool _busy;
    private bool _updatingMethods;

    public MainForm(ISecureEraseService service)
    {
        _service = service;
        Ui.InitForm(this);
        SuspendLayout();

        Text = UiText.MainTitle;
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(1180, 800);
        MinimumSize = new Size(900, 600);

        var root = Ui.Table(1, 4);
        root.Padding = new Padding(8);
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 30));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 70));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        // ---- header ----
        var header = Ui.Table(3, 1);
        header.Dock = DockStyle.Fill;
        header.AutoSize = true;
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        _refreshButton = Ui.Button(UiText.Refresh);
        _helpButton = Ui.Button(UiText.Help);
        header.Controls.Add(Ui.Text(UiText.DiskListCaption, bold: true), 0, 0);
        header.Controls.Add(_refreshButton, 1, 0);
        header.Controls.Add(_helpButton, 2, 0);
        root.Controls.Add(header, 0, 0);

        // ---- disk list ----
        _diskList = Ui.List(UiText.ColIndex, UiText.ColModel, UiText.ColSerial, UiText.ColSize, UiText.ColBus,
            UiText.ColMedia, UiText.ColLetters, UiText.ColStatus);
        _diskList.Margin = new Padding(3, 3, 3, 8);
        root.Controls.Add(_diskList, 0, 1);

        // ---- lower area: details (left) + options (right) ----
        var lower = Ui.Table(2, 1);
        lower.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 56));
        lower.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 44));
        lower.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.Controls.Add(lower, 0, 2);

        var detailsGroup = new GroupBox { Text = UiText.DetailsGroup, Dock = DockStyle.Fill, Padding = new Padding(6) };
        var details = Ui.Table(1, 6);
        details.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        details.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        details.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        details.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        details.RowStyles.Add(new RowStyle(SizeType.Percent, 35));
        details.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        details.RowStyles.Add(new RowStyle(SizeType.Percent, 65));
        _infoLabel = Ui.Wrapping(UiText.NoDiskSelected);
        _protectionLabel = Ui.Wrapping("");
        _protectionLabel.ForeColor = Ui.DangerColor;
        _protectionLabel.Visible = false;
        _volumeList = Ui.List(UiText.ColVolume, UiText.ColLabel, UiText.ColFileSystem, UiText.ColSize, UiText.ColNotes);
        _capabilityList = Ui.List(UiText.ColMethod, UiText.ColAvailability, UiText.ColLevel, UiText.ColEstimate, UiText.ColReason);
        details.Controls.Add(_infoLabel, 0, 0);
        details.Controls.Add(_protectionLabel, 0, 1);
        details.Controls.Add(Ui.Text(UiText.VolumesGroup, bold: true), 0, 2);
        details.Controls.Add(_volumeList, 0, 3);
        details.Controls.Add(Ui.Text(UiText.CapabilitiesGroup, bold: true), 0, 4);
        details.Controls.Add(_capabilityList, 0, 5);
        detailsGroup.Controls.Add(details);
        lower.Controls.Add(detailsGroup, 0, 0);

        var optionsGroup = new GroupBox { Text = UiText.OptionsGroup, Dock = DockStyle.Fill, Padding = new Padding(6) };
        var optionsScroll = new Panel { Dock = DockStyle.Fill, AutoScroll = true };
        var options = new TableLayoutPanel
        {
            ColumnCount = 1,
            RowCount = 5,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Dock = DockStyle.Top,
        };
        options.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (int i = 0; i < 5; i++) options.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        _optionsPanel = options;

        options.Controls.Add(Ui.Text(UiText.MethodGroup, bold: true), 0, 0);
        _methodPanel = new FlowLayoutPanel
        {
            FlowDirection = FlowDirection.TopDown,
            WrapContents = false,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Dock = DockStyle.Top,
            Margin = new Padding(3, 0, 3, 6),
        };
        AddMethodOption(EraseMethod.Auto, UiText.MethodAuto);
        foreach (var m in EraseMethods.AllConcrete.Where(m => m != EraseMethod.Overwrite))
            AddMethodOption(m, m.GetDisplayName());
        AddMethodOption(EraseMethod.Overwrite, UiText.MethodOverwrite);
        _methodPanel.MouseMove += OnMethodPanelMouseMove;
        _methodPanel.MouseLeave += (_, _) => HideDisabledTip();
        options.Controls.Add(_methodPanel, 0, 1);

        // Off by default, like the CLI: an hours-long overwrite (NIST Clear only on SSDs) must be an explicit choice.
        _fallbackCheck = new CheckBox { Text = UiText.FallbackToOverwrite, AutoSize = true, Checked = false, Margin = new Padding(6, 3, 3, 6) };
        options.Controls.Add(_fallbackCheck, 0, 2);

        _overwriteGroup = new GroupBox
        {
            Text = UiText.OverwriteGroup,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Dock = DockStyle.Top,
            Padding = new Padding(6),
        };
        var ow = new TableLayoutPanel { ColumnCount = 2, RowCount = 3, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Dock = DockStyle.Top };
        ow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        ow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (int i = 0; i < 3; i++) ow.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        _passCombo = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Dock = DockStyle.Fill };
        _passCombo.Items.AddRange(
        [
            new PassPreset(UiText.PresetZero1, [OverwritePattern.Zeros]),
            new PassPreset(UiText.PresetRandom1, [OverwritePattern.Random]),
            new PassPreset(UiText.PresetRandomZero2, [OverwritePattern.Random, OverwritePattern.Zeros]),
            new PassPreset(UiText.PresetThree, [OverwritePattern.Random, OverwritePattern.Random, OverwritePattern.Zeros]),
        ]);
        _passCombo.SelectedIndex = 0;
        _verifyCombo = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Dock = DockStyle.Fill };
        _verifyCombo.Items.AddRange([new VerifyChoice(VerifyMode.None), new VerifyChoice(VerifyMode.Sample), new VerifyChoice(VerifyMode.Full)]);
        _verifyCombo.SelectedIndex = 1;
        _trimCheck = new CheckBox { Text = UiText.TrimAfter, AutoSize = true, Checked = true };
        ow.Controls.Add(Ui.Text(UiText.PassesLabel), 0, 0);
        ow.Controls.Add(_passCombo, 1, 0);
        ow.Controls.Add(Ui.Text(UiText.VerifyLabel), 0, 1);
        ow.Controls.Add(_verifyCombo, 1, 1);
        ow.Controls.Add(_trimCheck, 0, 2);
        ow.SetColumnSpan(_trimCheck, 2);
        _overwriteGroup.Controls.Add(ow);
        options.Controls.Add(_overwriteGroup, 0, 3);

        _forceDismountCheck = new CheckBox { Text = UiText.ForceDismount, AutoSize = true, Margin = new Padding(6, 8, 3, 3) };
        options.Controls.Add(_forceDismountCheck, 0, 4);

        optionsScroll.Controls.Add(options);
        optionsGroup.Controls.Add(optionsScroll);
        lower.Controls.Add(optionsGroup, 1, 0);

        // ---- footer ----
        var footer = Ui.Table(2, 1);
        footer.AutoSize = true;
        footer.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        footer.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        _statusLabel = Ui.Wrapping(UiText.Loading);
        _statusLabel.TextAlign = ContentAlignment.MiddleLeft;
        _startButton = Ui.Button(UiText.Start);
        _startButton.MinimumSize = new Size(150, 36);
        _startButton.Font = new Font(Control.DefaultFont, FontStyle.Bold);
        _startButton.Enabled = false;
        footer.Controls.Add(_statusLabel, 0, 0);
        footer.Controls.Add(_startButton, 1, 0);
        root.Controls.Add(footer, 0, 3);

        Controls.Add(root);

        _refreshButton.Click += async (_, _) => await RefreshDisksAsync();
        _helpButton.Click += (_, _) =>
        {
            using var help = new HelpDialog();
            help.ShowDialog(this);
        };
        _startButton.Click += async (_, _) => await StartAsync();
        _diskList.SelectedIndexChanged += (_, _) => OnDiskSelectionChanged();
        _fallbackCheck.CheckedChanged += (_, _) => UpdateState();

        ResumeLayout(false);
        PerformLayout();
    }

    protected override async void OnShown(EventArgs e)
    {
        base.OnShown(e);
        await RefreshDisksAsync();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        // The erase itself runs inside a modal dialog that guards its own closing; this covers the planning phase.
        if (_busy && e.CloseReason == CloseReason.UserClosing) e.Cancel = true;
        base.OnFormClosing(e);
    }

    // ------------------------------------------------------------------------------------------------------------
    // Method radio buttons
    // ------------------------------------------------------------------------------------------------------------

    private void AddMethodOption(EraseMethod method, string text)
    {
        var radio = new RadioButton
        {
            Text = text,
            AutoSize = true,
            Margin = new Padding(3, 1, 3, 1),
            Checked = method == EraseMethod.Auto,
            Enabled = false,
            UseMnemonic = false,
        };
        var option = new MethodOption(method, radio);
        radio.CheckedChanged += (_, _) =>
        {
            if (radio.Checked && !_updatingMethods) UpdateState();
        };
        _methodOptions.Add(option);
        _methodPanel.Controls.Add(radio);
    }

    /// <summary>Disabled controls get no mouse events, so the parent shows the "why disabled" tooltip for them.</summary>
    private void OnMethodPanelMouseMove(object? sender, MouseEventArgs e)
    {
        var child = _methodPanel.GetChildAtPoint(e.Location, GetChildAtPointSkip.None);
        var option = child is null ? null : _methodOptions.FirstOrDefault(o => ReferenceEquals(o.Radio, child));
        if (option is { Radio.Enabled: false, DisabledReason.Length: > 0 })
        {
            if (!ReferenceEquals(_disabledTipTarget, child))
            {
                _disabledTipTarget = child;
                _disabledTip.Show(option.DisabledReason, _methodPanel, e.X + 16, e.Y + 20, 20000);
            }
        }
        else
        {
            HideDisabledTip();
        }
    }

    private void HideDisabledTip()
    {
        if (_disabledTipTarget is null) return;
        _disabledTipTarget = null;
        _disabledTip.Hide(_methodPanel);
    }

    private MethodOption? SelectedOption => _methodOptions.FirstOrDefault(o => o.Radio.Checked);

    private void ApplyCapabilitiesToMethods()
    {
        _updatingMethods = true;
        try
        {
            var disk = _selectedDisk;
            var caps = _capabilities;
            foreach (var option in _methodOptions)
            {
                string baseText = option.Method switch
                {
                    EraseMethod.Auto => UiText.MethodAuto,
                    EraseMethod.Overwrite => UiText.MethodOverwrite,
                    _ => option.Method.GetDisplayName(),
                };
                bool enabled;
                string reason;
                string tip = "";
                if (disk is null)
                {
                    enabled = false;
                    reason = UiText.HintSelectDisk;
                }
                else if (disk.IsProtected)
                {
                    enabled = false;
                    reason = disk.ProtectedReason;
                }
                else if (caps is null)
                {
                    enabled = false;
                    reason = UiText.Probing;
                }
                else if (option.Method == EraseMethod.Auto)
                {
                    enabled = caps.Selectable.Any();
                    reason = enabled ? "" : UiText.MethodAutoUnavailable;
                }
                else
                {
                    var cap = caps.Get(option.Method);
                    enabled = cap.IsSelectable;
                    string detail = ReasonText(cap);
                    reason = enabled ? "" : $"{Strings.AvailabilityName(cap.Availability)}: {detail}".TrimEnd(' ', ':');
                    if (cap.Availability == MethodAvailability.AvailableUnconfirmed)
                    {
                        baseText += UiText.MethodUnconfirmedSuffix;
                        tip = detail.Length > 0 ? detail : Strings.AvailabilityName(cap.Availability);
                    }
                }

                option.Radio.Text = baseText;
                option.Radio.Enabled = enabled;
                option.DisabledReason = reason;
                _toolTip.SetToolTip(option.Radio, tip);
            }

            // Never leave a disabled method selected: fall back to Auto, then to the first selectable one.
            var selected = SelectedOption;
            if (selected is null || !selected.Radio.Enabled)
            {
                var replacement = _methodOptions.FirstOrDefault(o => o.Radio.Enabled);
                if (replacement is not null) replacement.Radio.Checked = true;
                else _methodOptions[0].Radio.Checked = true;
            }
        }
        finally
        {
            _updatingMethods = false;
        }
        HideDisabledTip();
    }

    private static string ReasonText(MethodCapability cap)
    {
        string text = cap.BlockReasonText;
        if (text.Length == 0 && cap.BlockReason != CapabilityBlockReason.None) text = Strings.BlockReasonText(cap.BlockReason);
        if (cap.ProbeStatus is { } status)
        {
            string codes = status.ToString();
            if (codes.Length > 0) text = $"{text} ({codes})".Trim();
        }
        return text;
    }

    // ------------------------------------------------------------------------------------------------------------
    // Disk list
    // ------------------------------------------------------------------------------------------------------------

    private async Task RefreshDisksAsync()
    {
        if (_busy) return;
        var previous = _selectedDisk;
        SetBusy(true, UiText.Loading);
        IReadOnlyList<DiskInfo> disks;
        try
        {
            disks = await Task.Run(() => _service.GetDisks());
        }
        catch (Exception ex)
        {
            if (IsDisposed) return;
            SetBusy(false, null);
            PopulateDisks([], null);
            Ui.Error(this, UiText.EnumerationFailed(Ui.Describe(ex)));
            return;
        }
        if (IsDisposed) return;
        SetBusy(false, null);
        PopulateDisks(disks, previous);
    }

    private void PopulateDisks(IReadOnlyList<DiskInfo> disks, DiskInfo? previous)
    {
        _diskList.BeginUpdate();
        try
        {
            _diskList.Items.Clear();
            foreach (var disk in disks)
            {
                string media = disk.IsSsd switch { true => UiText.MediaSsd, false => UiText.MediaHdd, _ => Strings.Unknown };
                string model = string.Join(" ", new[] { disk.Vendor, disk.Model }.Where(s => !string.IsNullOrWhiteSpace(s)));
                var item = new ListViewItem(disk.Index.ToString(System.Globalization.CultureInfo.InvariantCulture))
                {
                    Tag = disk,
                    UseItemStyleForSubItems = true,
                };
                item.SubItems.Add(model.Length > 0 ? model : Strings.UnknownModel);
                item.SubItems.Add(disk.SerialNumber);
                item.SubItems.Add(Strings.FormatSize(disk.SizeBytes));
                item.SubItems.Add(disk.BusType.ToString());
                item.SubItems.Add(media);
                item.SubItems.Add(string.Join(", ", disk.DriveLetters));
                item.SubItems.Add(StatusText(disk));
                item.ToolTipText = StatusText(disk);
                if (disk.IsProtected || disk.IsReadOnly) item.ForeColor = SystemColors.GrayText;
                _diskList.Items.Add(item);
            }
            Ui.FitColumns(_diskList);
        }
        finally
        {
            _diskList.EndUpdate();
        }

        // Re-select the same physical disk only when index AND identity still match.
        _selectedDisk = null;
        if (previous is not null)
        {
            foreach (ListViewItem item in _diskList.Items)
            {
                if (item.Tag is DiskInfo d && d.Index == previous.Index && d.Identity.Matches(previous.Identity))
                {
                    item.Selected = true;
                    item.EnsureVisible();
                    break;
                }
            }
        }
        OnDiskSelectionChanged();
        if (_selectedDisk is null)
            _statusLabel.Text = UiText.DiskCount(disks.Count, disks.Count(d => !d.IsProtected && !d.IsReadOnly)) + " " + UiText.HintSelectDisk;
    }

    private static string StatusText(DiskInfo disk)
    {
        if (disk.IsProtected) return UiText.StatusProtectedPrefix + disk.ProtectedReason;
        if (disk.IsReadOnly) return UiText.StatusReadOnly;
        return disk.IsOffline ? $"{UiText.StatusErasable} ({UiText.StatusOffline})" : UiText.StatusErasable;
    }

    private async void OnDiskSelectionChanged()
    {
        var disk = _diskList.SelectedItems.Count == 1 ? _diskList.SelectedItems[0].Tag as DiskInfo : null;
        // Selecting an item programmatically raises the event too; do not probe the same snapshot twice.
        if (disk is not null && ReferenceEquals(disk, _selectedDisk))
        {
            UpdateState();
            return;
        }

        _selectedDisk = disk;
        _capabilities = null;
        int generation = ++_probeGeneration;
        ShowDiskDetails(disk);
        ShowCapabilities();
        UpdateState();
        if (disk is null) return;

        EraseCapabilities caps;
        try
        {
            caps = await Task.Run(() => _service.GetCapabilities(disk));
        }
        catch (Exception ex)
        {
            if (IsDisposed || generation != _probeGeneration) return;
            _capabilityList.Items.Clear();
            _capabilityList.Items.Add(new ListViewItem(Strings.ProbeOpenFailed(Ui.Describe(ex))) { ForeColor = Ui.DangerColor });
            Ui.FitColumns(_capabilityList);
            UpdateState();
            return;
        }
        if (IsDisposed || generation != _probeGeneration) return;
        _capabilities = caps;
        ShowCapabilities();
        UpdateState();
    }

    private void ShowDiskDetails(DiskInfo? disk)
    {
        _volumeList.BeginUpdate();
        try
        {
            _volumeList.Items.Clear();
            if (disk is null)
            {
                _infoLabel.Text = UiText.NoDiskSelected;
                _protectionLabel.Visible = false;
                return;
            }

            string trim = disk.TrimSupported switch { true => UiText.Supported, false => UiText.NotSupported, _ => Strings.Unknown };
            _infoLabel.Text = string.Join(Environment.NewLine,
                disk.DisplayName,
                $"{UiText.InfoSerial(disk.SerialNumber)}    {UiText.InfoFirmware(disk.FirmwareRevision)}",
                $"{UiText.InfoSectors(disk.LogicalSectorSize, disk.PhysicalSectorSize)}    " +
                $"{UiText.InfoPartitionStyle(PartitionStyleName(disk.PartitionStyle), disk.Partitions.Count)}    {UiText.InfoTrim(trim)}");

            string status = disk.IsProtected ? disk.ProtectedReason : disk.IsReadOnly ? Strings.ReadOnlyDisk : "";
            _protectionLabel.Text = status;
            _protectionLabel.Visible = status.Length > 0;

            if (disk.Volumes.Count == 0)
            {
                _volumeList.Items.Add(new ListViewItem(UiText.NoVolumes) { ForeColor = SystemColors.GrayText });
            }
            foreach (var volume in disk.Volumes)
            {
                var letters = volume.DriveLetters;
                string head = letters.Count > 0 ? string.Join(", ", letters)
                    : volume.MountPoints.Count > 0 ? volume.MountPoints[0] : volume.VolumeGuidPath;
                var item = new ListViewItem(head) { ToolTipText = volume.VolumeGuidPath };
                item.SubItems.Add(volume.Label);
                item.SubItems.Add(volume.FileSystem);
                item.SubItems.Add(volume.SizeBytes > 0 ? Strings.FormatSize(volume.SizeBytes) : Strings.Unknown);
                item.SubItems.Add(VolumeNotes(volume, disk.Index));
                _volumeList.Items.Add(item);
            }
            Ui.FitColumns(_volumeList);
        }
        finally
        {
            _volumeList.EndUpdate();
        }
    }

    internal static string VolumeNotes(VolumeInfo volume, int owningDisk)
    {
        var notes = new List<string>();
        if (volume.IsBootVolume) notes.Add(UiText.NoteBoot);
        if (volume.IsSystemVolume) notes.Add(UiText.NoteSystem);
        if (volume.HasPageFile) notes.Add(UiText.NotePageFile);
        if (volume.HostsRunningExecutable) notes.Add(UiText.NoteExecutable);
        if (volume.SpansMultipleDisks)
            notes.Add(UiText.NoteSpans(string.Join(", ", volume.DiskIndexes.Distinct().Where(i => i != owningDisk).Order())));
        return string.Join(", ", notes);
    }

    private static string PartitionStyleName(PartitionStyle style) => style switch
    {
        PartitionStyle.Mbr => "MBR",
        PartitionStyle.Gpt => "GPT",
        PartitionStyle.Raw => "RAW",
        _ => Strings.Unknown,
    };

    private void ShowCapabilities()
    {
        _capabilityList.BeginUpdate();
        try
        {
            _capabilityList.Items.Clear();
            if (_selectedDisk is not null && _capabilities is null)
            {
                _capabilityList.Items.Add(new ListViewItem(UiText.Probing) { ForeColor = SystemColors.GrayText });
            }
            else if (_capabilities is { } caps)
            {
                foreach (var cap in caps.Methods)
                {
                    string reason = ReasonText(cap);
                    var item = new ListViewItem(cap.Method.GetDisplayName()) { ToolTipText = reason };
                    item.SubItems.Add(Strings.AvailabilityName(cap.Availability));
                    item.SubItems.Add(Strings.SanitizationLevelName(cap.Method.GetSanitizationLevel()));
                    item.SubItems.Add(cap.EstimatedDuration is { } d ? Strings.FormatDuration(d) : UiText.Dash);
                    item.SubItems.Add(reason);
                    item.ForeColor = cap.Availability switch
                    {
                        MethodAvailability.Available => SystemColors.WindowText,
                        MethodAvailability.AvailableUnconfirmed => Ui.CautionColor,
                        _ => SystemColors.GrayText,
                    };
                    _capabilityList.Items.Add(item);
                }
            }
            Ui.FitColumns(_capabilityList);
        }
        finally
        {
            _capabilityList.EndUpdate();
        }
        ApplyCapabilitiesToMethods();
    }

    // ------------------------------------------------------------------------------------------------------------
    // State
    // ------------------------------------------------------------------------------------------------------------

    private void SetBusy(bool busy, string? status)
    {
        _busy = busy;
        UseWaitCursor = busy;
        _refreshButton.Enabled = !busy;
        _diskList.Enabled = !busy;
        _optionsPanel.Enabled = !busy;
        if (status is not null) _statusLabel.Text = status;
        UpdateState();
    }

    private void UpdateState()
    {
        var disk = _selectedDisk;
        var option = SelectedOption;
        var method = option?.Method ?? EraseMethod.Auto;

        _fallbackCheck.Enabled = method == EraseMethod.Auto;
        _overwriteGroup.Enabled = method == EraseMethod.Overwrite || (method == EraseMethod.Auto && _fallbackCheck.Checked);

        string hint;
        bool ready = false;
        if (disk is null) hint = UiText.HintSelectDisk;
        else if (disk.IsProtected) hint = UiText.HintProtected;
        else if (disk.IsReadOnly) hint = UiText.HintReadOnly;
        else if (_capabilities is null) hint = UiText.HintProbing;
        else if (option is null || !option.Radio.Enabled) hint = UiText.HintSelectMethod;
        else
        {
            hint = UiText.HintReady;
            ready = true;
        }

        _startButton.Enabled = ready && !_busy;
        if (!_busy) _statusLabel.Text = hint;
    }

    private EraseRequest BuildRequest(DiskInfo disk, EraseMethod method)
    {
        var preset = (PassPreset)_passCombo.SelectedItem!;
        var verify = (VerifyChoice)_verifyCombo.SelectedItem!;
        return EraseRequest.For(disk, method) with
        {
            Overwrite = new OverwriteOptions
            {
                Passes = preset.Passes.ToArray(),
                Verify = verify.Mode,
                TrimAfter = _trimCheck.Checked,
            },
            AllowOverwriteFallback = _fallbackCheck.Checked,
            ForceDismount = _forceDismountCheck.Checked,
        };
    }

    // ------------------------------------------------------------------------------------------------------------
    // Erase flow: plan -> confirm -> execute -> result
    // ------------------------------------------------------------------------------------------------------------

    private async Task StartAsync()
    {
        if (_busy || _selectedDisk is not { } disk || _capabilities is null) return;
        if (disk.IsProtected || disk.IsReadOnly) return;
        var option = SelectedOption;
        if (option is null || !option.Radio.Enabled) return;

        var request = BuildRequest(disk, option.Method);

        // 1. Plan (read-only; re-enumerates the disk and re-checks safety without the confirmation phrase).
        SetBusy(true, UiText.Planning);
        ErasePlan plan;
        try
        {
            plan = await Task.Run(() => _service.PlanAsync(request));
        }
        catch (Exception ex)
        {
            if (IsDisposed) return;
            SetBusy(false, null);
            Ui.Error(this, UiText.PlanFailed(Ui.Describe(ex)));
            return;
        }
        if (IsDisposed) return;
        SetBusy(false, null);

        if (!plan.Safety.Allowed)
        {
            Ui.Warn(this, plan.Safety.Message);
            await RefreshDisksAsync();
            return;
        }
        if (!plan.IsExecutable)
        {
            string reasons = string.Join("\r\n", plan.Skipped.Select(s =>
                $"- {s.Method.GetDisplayName()}: {Strings.AvailabilityName(s.Availability)}. {ReasonText(s)}".TrimEnd()));
            Ui.Warn(this, UiText.NoPlanSteps(reasons));
            return;
        }

        // 2. Typed confirmation.
        string typed;
        using (var confirm = new ConfirmDialog(plan, request, _service.GetConfirmationPhrase(plan.Disk)))
        {
            if (confirm.ShowDialog(this) != DialogResult.OK) return;
            typed = confirm.TypedPhrase;
        }

        // 3. Execute. The service validates everything again, including the phrase, right before acting.
        var finalRequest = request with { ConfirmationToken = typed };
        EraseResult? result;
        Exception? error;
        using (var progress = new ProgressForm(_service, finalRequest, plan.Disk))
        {
            progress.ShowDialog(this);
            result = progress.Result;
            error = progress.Error;
        }

        // 4. Result.
        if (result is not null)
        {
            using var dialog = new ResultDialog(result);
            dialog.ShowDialog(this);
        }
        else
        {
            Ui.Error(this, UiText.ExecuteCrashed(error is null ? Strings.Unknown : Ui.Describe(error)));
        }

        await RefreshDisksAsync();
    }
}
