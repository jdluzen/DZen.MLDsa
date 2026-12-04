using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace DZen.MLDsa;

internal static class Sha2Truncated
{
    private static readonly uint[] K256 =
    [
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    ];

    private static readonly ulong[] K512 =
    [
        0x428a2f98d728ae22,0x7137449123ef65cd,0xb5c0fbcfec4d3b2f,0xe9b5dba58189dbbc,
        0x3956c25bf348b538,0x59f111f1b605d019,0x923f82a4af194f9b,0xab1c5ed5da6d8118,
        0xd807aa98a3030242,0x12835b0145706fbe,0x243185be4ee4b28c,0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f,0x80deb1fe3b1696b1,0x9bdc06a725c71235,0xc19bf174cf692694,
        0xe49b69c19ef14ad2,0xefbe4786384f25e3,0x0fc19dc68b8cd5b5,0x240ca1cc77ac9c65,
        0x2de92c6f592b0275,0x4a7484aa6ea6e483,0x5cb0a9dcbd41fbd4,0x76f988da831153b5,
        0x983e5152ee66dfab,0xa831c66d2db43210,0xb00327c898fb213f,0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2,0xd5a79147930aa725,0x06ca6351e003826f,0x142929670a0e6e70,
        0x27b70a8546d22ffc,0x2e1b21385c26c926,0x4d2c6dfc5ac42aed,0x53380d139d95b3df,
        0x650a73548baf63de,0x766a0abb3c77b2a8,0x81c2c92e47edaee6,0x92722c851482353b,
        0xa2bfe8a14cf10364,0xa81a664bbc423001,0xc24b8b70d0f89791,0xc76c51a30654be30,
        0xd192e819d6ef5218,0xd69906245565a910,0xf40e35855771202a,0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8,0x1e376c085141ab53,0x2748774cdf8eeb99,0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63,0x4ed8aa4ae3418acb,0x5b9cca4f7763e373,0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc,0x78a5636f43172f60,0x84c87814a1f0ab72,0x8cc702081a6439ec,
        0x90befffa23631e28,0xa4506cebde82bde9,0xbef9a3f7b2c67915,0xc67178f2e372532b,
        0xca273eceea26619c,0xd186b8c721c0c207,0xeada7dd6cde0eb1e,0xf57d4f7fee6ed178,
        0x06f067aa72176fba,0x0a637dc5a2c898a6,0x113f9804bef90dae,0x1b710b35131c471b,
        0x28db77f523047d84,0x32caab7b40c72493,0x3c9ebe0a15c9bebc,0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6,0x597f299cfc657e2a,0x5fcb6fab3ad6faec,0x6c44198c4a475817
    ];

    internal static void Hash224(ReadOnlySpan<byte> message, Span<byte> destination)
    {
        if (destination.Length < 28) throw new ArgumentException("Destination must hold 28 bytes.", nameof(destination));
        Span<uint> state = stackalloc uint[8];
        state[0] = 0xc1059ed8; state[1] = 0x367cd507; state[2] = 0x3070dd17; state[3] = 0xf70e5939;
        state[4] = 0xffc00b31; state[5] = 0x68581511; state[6] = 0x64f98fa7; state[7] = 0xbefa4fa4;
        try { Hash256(message, state, destination[..28]); }
        finally { CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(state)); }
    }

    internal static void Hash512_224(ReadOnlySpan<byte> message, Span<byte> destination)
    {
        if (destination.Length < 28) throw new ArgumentException("Destination must hold 28 bytes.", nameof(destination));
        Span<ulong> state = stackalloc ulong[8];
        state[0] = 0x8c3d37c819544da2; state[1] = 0x73e1996689dcd4d6;
        state[2] = 0x1dfab7ae32ff9c82; state[3] = 0x679dd514582f9fcf;
        state[4] = 0x0f6d2b697bd44da8; state[5] = 0x77e36f7304c48942;
        state[6] = 0x3f9d85a86a1d36c8; state[7] = 0x1112e6ad91d692a1;
        try { Hash512(message, state, destination[..28]); }
        finally { CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(state)); }
    }

    internal static void Hash512_256(ReadOnlySpan<byte> message, Span<byte> destination)
    {
        if (destination.Length < 32) throw new ArgumentException("Destination must hold 32 bytes.", nameof(destination));
        Span<ulong> state = stackalloc ulong[8];
        state[0] = 0x22312194fc2bf72c; state[1] = 0x9f555fa3c84c64c2;
        state[2] = 0x2393b86b6f53b151; state[3] = 0x963877195940eabd;
        state[4] = 0x96283ee2a88effe3; state[5] = 0xbe5e1e2553863992;
        state[6] = 0x2b0199fc2c85b8aa; state[7] = 0x0eb72ddc81c52ca2;
        try { Hash512(message, state, destination[..32]); }
        finally { CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(state)); }
    }

    private static void Hash256(ReadOnlySpan<byte> message, Span<uint> state, Span<byte> destination)
    {
        Span<uint> w = stackalloc uint[64];
        Span<byte> tail = stackalloc byte[128];
        try
        {
            int fullLength = message.Length & ~63;
            for (int offset = 0; offset < fullLength; offset += 64)
                Compress256(message.Slice(offset, 64), state, w);

            ReadOnlySpan<byte> remainder = message[fullLength..];
            tail.Clear();
            remainder.CopyTo(tail);
            tail[remainder.Length] = 0x80;
            int tailLength = remainder.Length < 56 ? 64 : 128;
            BinaryPrimitives.WriteUInt64BigEndian(tail.Slice(tailLength - 8, 8), (ulong)message.Length * 8);
            for (int offset = 0; offset < tailLength; offset += 64)
                Compress256(tail.Slice(offset, 64), state, w);

            for (int i = 0; i < destination.Length / 4; i++)
                BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(i * 4, 4), state[i]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(tail);
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(w));
        }
    }

    private static void Compress256(ReadOnlySpan<byte> block, Span<uint> state, Span<uint> w)
    {
        for (int i = 0; i < 16; i++) w[i] = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(i * 4, 4));
        for (int i = 16; i < 64; i++)
        {
            uint a = w[i - 15], b = w[i - 2];
            w[i] = unchecked(w[i - 16] + (BitOperations.RotateRight(a, 7) ^ BitOperations.RotateRight(a, 18) ^ (a >> 3))
                + w[i - 7] + (BitOperations.RotateRight(b, 17) ^ BitOperations.RotateRight(b, 19) ^ (b >> 10)));
        }
        uint a0=state[0], b0=state[1], c0=state[2], d0=state[3], e0=state[4], f0=state[5], g0=state[6], h0=state[7];
        for (int i = 0; i < 64; i++)
        {
            uint t1 = unchecked(h0 + (BitOperations.RotateRight(e0, 6) ^ BitOperations.RotateRight(e0, 11) ^ BitOperations.RotateRight(e0, 25))
                + ((e0 & f0) ^ (~e0 & g0)) + K256[i] + w[i]);
            uint t2 = unchecked((BitOperations.RotateRight(a0, 2) ^ BitOperations.RotateRight(a0, 13) ^ BitOperations.RotateRight(a0, 22))
                + ((a0 & b0) ^ (a0 & c0) ^ (b0 & c0)));
            h0=g0; g0=f0; f0=e0; e0=unchecked(d0+t1); d0=c0; c0=b0; b0=a0; a0=unchecked(t1+t2);
        }
        state[0]=unchecked(state[0]+a0); state[1]=unchecked(state[1]+b0); state[2]=unchecked(state[2]+c0); state[3]=unchecked(state[3]+d0);
        state[4]=unchecked(state[4]+e0); state[5]=unchecked(state[5]+f0); state[6]=unchecked(state[6]+g0); state[7]=unchecked(state[7]+h0);
    }

    private static void Hash512(ReadOnlySpan<byte> message, Span<ulong> state, Span<byte> destination)
    {
        Span<ulong> w = stackalloc ulong[80];
        Span<byte> tail = stackalloc byte[256];
        Span<byte> word = stackalloc byte[8];
        try
        {
            int fullLength = message.Length & ~127;
            for (int offset = 0; offset < fullLength; offset += 128)
                Compress512(message.Slice(offset, 128), state, w);

            ReadOnlySpan<byte> remainder = message[fullLength..];
            tail.Clear();
            remainder.CopyTo(tail);
            tail[remainder.Length] = 0x80;
            int tailLength = remainder.Length < 112 ? 128 : 256;
            BinaryPrimitives.WriteUInt64BigEndian(tail.Slice(tailLength - 8, 8), (ulong)message.Length * 8);
            for (int offset = 0; offset < tailLength; offset += 128)
                Compress512(tail.Slice(offset, 128), state, w);

            for (int i = 0; i < destination.Length; i += 8)
            {
                BinaryPrimitives.WriteUInt64BigEndian(word, state[i / 8]);
                int count = Math.Min(8, destination.Length - i);
                word[..count].CopyTo(destination.Slice(i, count));
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(tail);
            CryptographicOperations.ZeroMemory(word);
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(w));
        }
    }

    private static void Compress512(ReadOnlySpan<byte> block, Span<ulong> state, Span<ulong> w)
    {
        for (int i = 0; i < 16; i++) w[i] = BinaryPrimitives.ReadUInt64BigEndian(block.Slice(i * 8, 8));
        for (int i = 16; i < 80; i++)
        {
            ulong a = w[i - 15], b = w[i - 2];
            w[i] = unchecked(w[i - 16] + (BitOperations.RotateRight(a, 1) ^ BitOperations.RotateRight(a, 8) ^ (a >> 7))
                + w[i - 7] + (BitOperations.RotateRight(b, 19) ^ BitOperations.RotateRight(b, 61) ^ (b >> 6)));
        }
        ulong a0=state[0], b0=state[1], c0=state[2], d0=state[3], e0=state[4], f0=state[5], g0=state[6], h0=state[7];
        for (int i = 0; i < 80; i++)
        {
            ulong t1 = unchecked(h0 + (BitOperations.RotateRight(e0, 14) ^ BitOperations.RotateRight(e0, 18) ^ BitOperations.RotateRight(e0, 41))
                + ((e0 & f0) ^ (~e0 & g0)) + K512[i] + w[i]);
            ulong t2 = unchecked((BitOperations.RotateRight(a0, 28) ^ BitOperations.RotateRight(a0, 34) ^ BitOperations.RotateRight(a0, 39))
                + ((a0 & b0) ^ (a0 & c0) ^ (b0 & c0)));
            h0=g0; g0=f0; f0=e0; e0=unchecked(d0+t1); d0=c0; c0=b0; b0=a0; a0=unchecked(t1+t2);
        }
        state[0]=unchecked(state[0]+a0); state[1]=unchecked(state[1]+b0); state[2]=unchecked(state[2]+c0); state[3]=unchecked(state[3]+d0);
        state[4]=unchecked(state[4]+e0); state[5]=unchecked(state[5]+f0); state[6]=unchecked(state[6]+g0); state[7]=unchecked(state[7]+h0);
    }
}
