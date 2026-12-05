namespace RosettaForge.Core.Disasm;

public enum InsGroup { Normal, Jump, CondJump, Call, Ret, Hlt, Syscall, Push, Pop, Lea, Mov, Nop, Int, Priv }

public static class GroupUtil
{
    public static bool IsBranch(this InsGroup g) => g is InsGroup.Jump or InsGroup.CondJump or InsGroup.Call or InsGroup.Ret;
    public static bool IsJump(this InsGroup g) => g is InsGroup.Jump or InsGroup.CondJump;
}

public sealed class Instruction
{
    public ulong Address;
    public int Size;
    public string Mnemonic = "";
    public string Operands = "";
    public InsGroup Group;
    public ulong Target;
    public long Immediate;
    public byte[] Bytes = Array.Empty<byte>();

    public string Text => string.IsNullOrEmpty(Operands) ? Mnemonic : Mnemonic + " " + Operands;
    public ulong End => Address + (ulong)Size;

    public override string ToString() => $"0x{Address:X8}  {Text}";
}
