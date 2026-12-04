using DZen.Security.Cryptography;

namespace PQnet.Digest;

internal sealed class Shake128 : IDisposable
{
    internal const int Shake128Rate = 168;
    private readonly DZen.Security.Cryptography.Shake128 shake = new();

    internal void Absorb(ReadOnlySpan<byte> data) => shake.AppendData(data);
    internal void Absorb(ReadOnlySpan<byte> data, int length) => Absorb(data[..length]);
    internal void Absorb(ReadOnlySpan<byte> data, int offset, int length) => Absorb(data.Slice(offset, length));
    internal void FinalizeAbsorb() { }
    internal int SqueezeBlocks(Span<byte> output, int offset, int blocks)
    {
        int length = checked(blocks * Shake128Rate);
        shake.Squeeze(output.Slice(offset, length));
        return length;
    }
    internal void Squeeze(Span<byte> output) => shake.Squeeze(output);
    internal int Squeeze(Span<byte> output, int offset, int length)
    {
        shake.Squeeze(output.Slice(offset, length));
        return length;
    }
    internal void Init() => shake.Reset();
    internal void Hash(Span<byte> output, int outputLength, ReadOnlySpan<byte> input, int inputLength)
    {
        Init();
        Absorb(input, inputLength);
        shake.Squeeze(output[..outputLength]);
    }
    public void Dispose() => shake.Dispose();
}

internal sealed class Shake256 : IDisposable
{
    internal const int Shake256Rate = 136;
    private readonly DZen.Security.Cryptography.Shake256 shake = new();

    internal void Absorb(ReadOnlySpan<byte> data) => shake.AppendData(data);
    internal void Absorb(ReadOnlySpan<byte> data, int length) => Absorb(data[..length]);
    internal void Absorb(ReadOnlySpan<byte> data, int offset, int length) => Absorb(data.Slice(offset, length));
    internal void FinalizeAbsorb() { }
    internal int SqueezeBlocks(Span<byte> output, int offset, int blocks)
    {
        int length = checked(blocks * Shake256Rate);
        shake.Squeeze(output.Slice(offset, length));
        return length;
    }
    internal void Squeeze(Span<byte> output) => shake.Squeeze(output);
    internal int Squeeze(Span<byte> output, int offset, int length)
    {
        shake.Squeeze(output.Slice(offset, length));
        return length;
    }
    internal void Init() => shake.Reset();
    internal void Hash(Span<byte> output, int outputLength, ReadOnlySpan<byte> input, int inputLength)
    {
        Init();
        Absorb(input, inputLength);
        shake.Squeeze(output[..outputLength]);
    }
    public void Dispose() => shake.Dispose();
}
