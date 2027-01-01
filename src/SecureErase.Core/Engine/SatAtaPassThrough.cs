namespace SecureErase.Core;

/// <summary>
/// ATA pass-through tunnelled through SCSI (SAT, ATA PASS-THROUGH (16), opcode 85h) for USB-SATA bridges and other
/// stacks where IOCTL_ATA_PASS_THROUGH is not available.
/// <para>Non-data and data-out commands set CK_COND so the bridge returns the ATA registers in sense data; they are
/// decoded from the ATA Status Return descriptor (descriptor sense 72h/73h) or from fixed sense (70h/71h with ASC/ASCQ
/// 00h/1Dh, which carries no high-order bytes). Data-in commands are sent WITHOUT CK_COND (a CHECK CONDITION would
/// jeopardize the data transfer), so their result has <see cref="AtaCommandResult.RegistersValid"/> = false and the
/// caller must judge success by the SCSI status (Win32Error 0 + full data).</para>
/// </summary>
public sealed class SatAtaPassThrough : IAtaPassThrough
{
    private const byte OpcodeAtaPassThrough16 = 0x85;
    private const byte ProtocolNonData = 3;
    private const byte ProtocolPioIn = 4;
    private const byte ProtocolPioOut = 5;
    private const byte ScsiStatusGood = 0x00;
    private const byte ScsiStatusCheckCondition = 0x02;

    private readonly IScsiPassThrough _scsi;

    public SatAtaPassThrough(IScsiPassThrough scsi) => _scsi = scsi ?? throw new ArgumentNullException(nameof(scsi));

    /// <summary>Raw SCSI result of the most recent command (for logging sense data).</summary>
    public ScsiCommandResult? LastScsiResult { get; private set; }

    /// <summary>Builds the 16-byte ATA PASS-THROUGH CDB for <paramref name="command"/>.</summary>
    public static byte[] BuildCdb(AtaCommand command)
    {
        ArgumentNullException.ThrowIfNull(command);
        byte protocol = command.Direction switch
        {
            DataDirection.In => ProtocolPioIn,
            DataDirection.Out => ProtocolPioOut,
            _ => ProtocolNonData,
        };
        byte flags = command.Direction switch
        {
            // T_DIR=1 (from device), BYTE_BLOCK=1, T_LENGTH=2 (length in COUNT); no CK_COND for data-in.
            DataDirection.In => 0x0E,
            // CK_COND=1, T_DIR=0, BYTE_BLOCK=1, T_LENGTH=2.
            DataDirection.Out => 0x26,
            // CK_COND=1, T_DIR=1, BYTE_BLOCK=1, T_LENGTH=0 (same as smartmontools).
            _ => 0x2C,
        };

        var cdb = new byte[16];
        cdb[0] = OpcodeAtaPassThrough16;
        cdb[1] = (byte)((protocol << 1) | (command.Is48Bit ? 1 : 0));
        cdb[2] = flags;
        if (command.Is48Bit)
        {
            cdb[3] = (byte)(command.Features >> 8);
            cdb[5] = (byte)(command.Count >> 8);
            cdb[7] = (byte)(command.Lba >> 24);
            cdb[9] = (byte)(command.Lba >> 32);
            cdb[11] = (byte)(command.Lba >> 40);
        }
        cdb[4] = (byte)command.Features;
        cdb[6] = (byte)command.Count;
        cdb[8] = (byte)command.Lba;
        cdb[10] = (byte)(command.Lba >> 8);
        cdb[12] = (byte)(command.Lba >> 16);
        cdb[13] = command.Device;
        cdb[14] = command.Command;
        return cdb;
    }

    public AtaCommandResult Execute(AtaCommand command)
    {
        ArgumentNullException.ThrowIfNull(command);
        if (command.Direction == DataDirection.Out && (command.DataOut is null || command.DataOut.Length == 0 || command.DataOut.Length % 512 != 0))
            throw new ArgumentException("Data-out commands need a payload that is a multiple of 512 bytes.", nameof(command));
        if (command.Direction == DataDirection.In && (command.DataInLength <= 0 || command.DataInLength % 512 != 0))
            throw new ArgumentException("Data-in commands need a length that is a multiple of 512 bytes.", nameof(command));

        var scsi = _scsi.Execute(new ScsiCommand
        {
            Cdb = BuildCdb(command),
            Direction = command.Direction,
            DataOut = command.Direction == DataDirection.Out ? command.DataOut : null,
            DataInLength = command.Direction == DataDirection.In ? command.DataInLength : 0,
            TimeoutSeconds = command.TimeoutSeconds,
        });
        LastScsiResult = scsi;
        return Decode(command, scsi);
    }

    /// <summary>Translates a SCSI result into ATA terms. Never claims valid registers unless the sense data held them.</summary>
    public static AtaCommandResult Decode(AtaCommand command, ScsiCommandResult scsi)
    {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(scsi);
        if (scsi.Win32Error != 0) return new AtaCommandResult { Win32Error = scsi.Win32Error };

        var registers = TryDecodeRegisters(scsi.Sense);
        bool statusOk = scsi.ScsiStatus is ScsiStatusGood or ScsiStatusCheckCondition;

        if (command.Direction == DataDirection.In)
        {
            // Without CK_COND a successful data-in command ends with GOOD status and the full data.
            bool good = scsi.ScsiStatus == ScsiStatusGood && scsi.DataIn.Length == command.DataInLength;
            if (good) return new AtaCommandResult { Win32Error = 0, DataIn = scsi.DataIn };
            // Failed: expose registers if the bridge sent them, otherwise report a generic I/O error so that nobody
            // mistakes the (possibly stale) buffer for device data.
            return registers is not null && statusOk
                ? registers
                : new AtaCommandResult { Win32Error = Win32IoException.ErrorIoDevice };
        }

        if (registers is not null && statusOk) return registers;
        if (!statusOk) return new AtaCommandResult { Win32Error = Win32IoException.ErrorIoDevice };
        // GOOD (bridge ignored CK_COND) or CHECK CONDITION without ATA registers: outcome unknown to the caller.
        return new AtaCommandResult { Win32Error = 0, RegistersValid = false };
    }

    private static AtaCommandResult? TryDecodeRegisters(byte[] sense)
    {
        if (sense is null || sense.Length < 8) return null;
        int responseCode = sense[0] & 0x7F;

        if (responseCode is 0x72 or 0x73)
        {
            int end = Math.Min(sense.Length, 8 + sense[7]);
            for (int pos = 8; pos + 1 < end;)
            {
                int type = sense[pos];
                int len = sense[pos + 1];
                if (type == 0x09 && len >= 0x0C && pos + 14 <= sense.Length)
                {
                    var d = sense.AsSpan(pos, 14);
                    bool extend = (d[2] & 0x01) != 0;
                    ulong lba = d[7] | ((ulong)d[9] << 8) | ((ulong)d[11] << 16);
                    ushort count = d[5];
                    if (extend)
                    {
                        lba |= ((ulong)d[6] << 24) | ((ulong)d[8] << 32) | ((ulong)d[10] << 40);
                        count |= (ushort)(d[4] << 8);
                    }
                    return new AtaCommandResult
                    {
                        Win32Error = 0,
                        RegistersValid = true,
                        Error = d[3],
                        Count = count,
                        Lba = lba,
                        Device = d[12],
                        Status = d[13],
                        HighOrderValid = extend,
                    };
                }
                pos += 2 + len;
            }
            return null;
        }

        if (responseCode is 0x70 or 0x71)
        {
            // Fixed format: ATA PASS-THROUGH INFORMATION AVAILABLE is ASC 00h / ASCQ 1Dh.
            if (sense.Length < 14 || sense[12] != 0x00 || sense[13] != 0x1D) return null;
            return new AtaCommandResult
            {
                Win32Error = 0,
                RegistersValid = true,
                Error = sense[3],
                Status = sense[4],
                Device = sense[5],
                Count = sense[6],
                Lba = sense[9] | ((ulong)sense[10] << 8) | ((ulong)sense[11] << 16),
                HighOrderValid = false,
            };
        }
        return null;
    }
}
