namespace RosettaForge.Core.Ir;

public enum PTypeKind { Unknown, Void, Bool, I8, I16, I32, I64, U8, U16, U32, U64, F32, F64, Str, Ptr, Func }

public sealed class PType
{
    public PTypeKind Kind;
    public int Size;
    public bool Signed;
    public PType? Pointee;

    public static readonly PType Unknown = new() { Kind = PTypeKind.Unknown };
    public static readonly PType Void = new() { Kind = PTypeKind.Void };
    public static readonly PType Bool = new() { Kind = PTypeKind.Bool };
    public static readonly PType I8 = new() { Kind = PTypeKind.I8, Size = 1, Signed = true };
    public static readonly PType I16 = new() { Kind = PTypeKind.I16, Size = 2, Signed = true };
    public static readonly PType I32 = new() { Kind = PTypeKind.I32, Size = 4, Signed = true };
    public static readonly PType I64 = new() { Kind = PTypeKind.I64, Size = 8, Signed = true };
    public static readonly PType U8 = new() { Kind = PTypeKind.U8, Size = 1 };
    public static readonly PType U16 = new() { Kind = PTypeKind.U16, Size = 2 };
    public static readonly PType U32 = new() { Kind = PTypeKind.U32, Size = 4 };
    public static readonly PType U64 = new() { Kind = PTypeKind.U64, Size = 8 };
    public static readonly PType F32 = new() { Kind = PTypeKind.F32, Size = 4, Signed = true };
    public static readonly PType F64 = new() { Kind = PTypeKind.F64, Size = 8, Signed = true };
    public static readonly PType Str = new() { Kind = PTypeKind.Str };
    public static readonly PType UIntPtr = new() { Kind = PTypeKind.U64, Size = 8 };

    public static PType PointerTo(PType pointee, int size = 8) =>
        new() { Kind = PTypeKind.Ptr, Pointee = pointee, Size = size };

    public static PType IntOf(int size, bool signed)
    {
        return (size, signed) switch
        {
            (1, false) => U8, (1, true) => I8,
            (2, false) => U16, (2, true) => I16,
            (4, false) => U32, (4, true) => I32,
            (8, false) => U64, (8, true) => I64,
            _ => Unknown
        };
    }

    public bool IsIntegral => Kind is >= PTypeKind.I8 and <= PTypeKind.U64;
    public bool IsFloat => Kind is PTypeKind.F32 or PTypeKind.F64;

    public override string ToString() => Kind switch
    {
        PTypeKind.Void => "void",
        PTypeKind.Bool => "bool",
        PTypeKind.Str => "char*",
        PTypeKind.Ptr => (Pointee == null ? "void" : Pointee.ToString()) + "*",
        _ => (Signed ? "i" : "u") + Math.Max(Size, 1) * 8
    };
}

public sealed class PParam
{
    public string Name = "";
    public PType Type = PType.Unknown;
    public PParam() { }
    public PParam(string n, PType t) { Name = n; Type = t; }
}

public sealed class PFunction
{
    public string Name = "";
    public ulong Address;
    public PType ReturnType = PType.Unknown;
    public List<PParam> Params = new();
    public List<PStmt> Body = new();
    public List<PVarDecl> Locals = new();
    public bool IsVariadic;
    public string CallingConvention = "";
    public string? SourceNote;
}
