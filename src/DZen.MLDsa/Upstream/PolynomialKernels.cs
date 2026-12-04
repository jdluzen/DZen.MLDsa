using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using System.Collections.Generic;
using DZen.MLDsa;

namespace PQnet;

internal static class PolynomialKernels
{
    private const int Q = 8_380_417;

    internal static MlDsaImplementation Resolve(MlDsaImplementation implementation)
    {
        if (implementation == MlDsaImplementation.Auto)
        {
            if (Avx2.IsSupported) return MlDsaImplementation.Vector256;
            if (Sse2.IsSupported) return MlDsaImplementation.Vector128;
            return MlDsaImplementation.ScalarUnrolled;
        }

        if (implementation == MlDsaImplementation.Vector256 && !Avx2.IsSupported)
            throw new PlatformNotSupportedException("The Vector256 implementation requires AVX2.");
        if (implementation == MlDsaImplementation.Vector128 && !Sse2.IsSupported)
            throw new PlatformNotSupportedException("The Vector128 implementation requires SSE2.");
        if (implementation is not (MlDsaImplementation.Scalar or MlDsaImplementation.ScalarUnrolled
            or MlDsaImplementation.Vector128 or MlDsaImplementation.Vector256))
            throw new ArgumentOutOfRangeException(nameof(implementation));
        return implementation;
    }

    internal static IEnumerable<MlDsaImplementation> GetSupportedImplementations()
    {
        yield return MlDsaImplementation.Scalar;
        yield return MlDsaImplementation.ScalarUnrolled;
        if (Sse2.IsSupported) yield return MlDsaImplementation.Vector128;
        if (Avx2.IsSupported) yield return MlDsaImplementation.Vector256;
    }

    internal static void Add(ReadOnlySpan<int> left, ReadOnlySpan<int> right, Span<int> destination,
        MlDsaImplementation implementation)
    {
        ValidateLengths(left.Length, right.Length, destination.Length);
        int i = 0;
        switch (implementation)
        {
            case MlDsaImplementation.Vector256:
                for (; i <= left.Length - 8; i += 8)
                {
                    var a = Vector256.LoadUnsafe(ref MemoryMarshal.GetReference(left), (nuint)i);
                    var b = Vector256.LoadUnsafe(ref MemoryMarshal.GetReference(right), (nuint)i);
                    Vector256.Add(a, b).StoreUnsafe(ref MemoryMarshal.GetReference(destination), (nuint)i);
                }
                break;
            case MlDsaImplementation.Vector128:
                for (; i <= left.Length - 4; i += 4)
                {
                    var a = Vector128.LoadUnsafe(ref MemoryMarshal.GetReference(left), (nuint)i);
                    var b = Vector128.LoadUnsafe(ref MemoryMarshal.GetReference(right), (nuint)i);
                    Vector128.Add(a, b).StoreUnsafe(ref MemoryMarshal.GetReference(destination), (nuint)i);
                }
                break;
            case MlDsaImplementation.ScalarUnrolled:
                for (; i <= left.Length - 4; i += 4)
                {
                    destination[i] = left[i] + right[i];
                    destination[i + 1] = left[i + 1] + right[i + 1];
                    destination[i + 2] = left[i + 2] + right[i + 2];
                    destination[i + 3] = left[i + 3] + right[i + 3];
                }
                break;
            default:
                break;
        }

        for (; i < left.Length; i++)
            destination[i] = left[i] + right[i];
    }

    internal static void Subtract(ReadOnlySpan<int> left, ReadOnlySpan<int> right, Span<int> destination,
        MlDsaImplementation implementation)
    {
        ValidateLengths(left.Length, right.Length, destination.Length);
        int i = 0;
        switch (implementation)
        {
            case MlDsaImplementation.Vector256:
                for (; i <= left.Length - 8; i += 8)
                {
                    var a = Vector256.LoadUnsafe(ref MemoryMarshal.GetReference(left), (nuint)i);
                    var b = Vector256.LoadUnsafe(ref MemoryMarshal.GetReference(right), (nuint)i);
                    Vector256.Subtract(a, b).StoreUnsafe(ref MemoryMarshal.GetReference(destination), (nuint)i);
                }
                break;
            case MlDsaImplementation.Vector128:
                for (; i <= left.Length - 4; i += 4)
                {
                    var a = Vector128.LoadUnsafe(ref MemoryMarshal.GetReference(left), (nuint)i);
                    var b = Vector128.LoadUnsafe(ref MemoryMarshal.GetReference(right), (nuint)i);
                    Vector128.Subtract(a, b).StoreUnsafe(ref MemoryMarshal.GetReference(destination), (nuint)i);
                }
                break;
            case MlDsaImplementation.ScalarUnrolled:
                for (; i <= left.Length - 4; i += 4)
                {
                    destination[i] = left[i] - right[i];
                    destination[i + 1] = left[i + 1] - right[i + 1];
                    destination[i + 2] = left[i + 2] - right[i + 2];
                    destination[i + 3] = left[i + 3] - right[i + 3];
                }
                break;
            default:
                break;
        }

        for (; i < left.Length; i++)
            destination[i] = left[i] - right[i];
    }

    internal static void ShiftLeft13(Span<int> values, MlDsaImplementation implementation)
    {
        int i = 0;
        if (implementation == MlDsaImplementation.Vector256)
        {
            for (; i <= values.Length - 8; i += 8)
            {
                var value = Vector256.LoadUnsafe(ref MemoryMarshal.GetReference(values), (nuint)i);
                Avx2.ShiftLeftLogical(value, 13).StoreUnsafe(ref MemoryMarshal.GetReference(values), (nuint)i);
            }
        }
        else if (implementation == MlDsaImplementation.Vector128)
        {
            for (; i <= values.Length - 4; i += 4)
            {
                var value = Vector128.LoadUnsafe(ref MemoryMarshal.GetReference(values), (nuint)i);
                Sse2.ShiftLeftLogical(value, 13).StoreUnsafe(ref MemoryMarshal.GetReference(values), (nuint)i);
            }
        }
        else if (implementation == MlDsaImplementation.ScalarUnrolled)
        {
            for (; i <= values.Length - 4; i += 4)
            {
                values[i] <<= 13;
                values[i + 1] <<= 13;
                values[i + 2] <<= 13;
                values[i + 3] <<= 13;
            }
        }

        for (; i < values.Length; i++)
            values[i] <<= 13;
    }

    internal static void Reduce32(Span<int> values, MlDsaImplementation implementation)
    {
        int i = 0;
        if (implementation == MlDsaImplementation.Vector256)
        {
            var rounding = Vector256.Create(1 << 22);
            for (; i <= values.Length - 8; i += 8)
            {
                var value = Vector256.LoadUnsafe(ref MemoryMarshal.GetReference(values), (nuint)i);
                var quotient = Vector256.ShiftRightArithmetic(Vector256.Add(value, rounding), 23);
                // Q = 2^23 - 2^13 + 1; shifts avoid requiring SSE4.1 for low-word multiplication.
                var quotientTimesQ = Vector256.Add(
                    Vector256.Subtract(Avx2.ShiftLeftLogical(quotient, 23), Avx2.ShiftLeftLogical(quotient, 13)),
                    quotient);
                Vector256.Subtract(value, quotientTimesQ)
                    .StoreUnsafe(ref MemoryMarshal.GetReference(values), (nuint)i);
            }
        }
        else if (implementation == MlDsaImplementation.Vector128)
        {
            var rounding = Vector128.Create(1 << 22);
            for (; i <= values.Length - 4; i += 4)
            {
                var value = Vector128.LoadUnsafe(ref MemoryMarshal.GetReference(values), (nuint)i);
                var quotient = Vector128.ShiftRightArithmetic(Vector128.Add(value, rounding), 23);
                var quotientTimesQ = Vector128.Add(
                    Vector128.Subtract(Sse2.ShiftLeftLogical(quotient, 23), Sse2.ShiftLeftLogical(quotient, 13)),
                    quotient);
                Vector128.Subtract(value, quotientTimesQ)
                    .StoreUnsafe(ref MemoryMarshal.GetReference(values), (nuint)i);
            }
        }
        else if (implementation == MlDsaImplementation.ScalarUnrolled)
        {
            for (; i <= values.Length - 4; i += 4)
            {
                values[i] = Reduce32Scalar(values[i]);
                values[i + 1] = Reduce32Scalar(values[i + 1]);
                values[i + 2] = Reduce32Scalar(values[i + 2]);
                values[i + 3] = Reduce32Scalar(values[i + 3]);
            }
        }

        for (; i < values.Length; i++)
            values[i] = Reduce32Scalar(values[i]);
    }

    internal static void Caddq(Span<int> values, MlDsaImplementation implementation)
    {
        int i = 0;
        if (implementation == MlDsaImplementation.Vector256)
        {
            var modulus = Vector256.Create(Q);
            for (; i <= values.Length - 8; i += 8)
            {
                var value = Vector256.LoadUnsafe(ref MemoryMarshal.GetReference(values), (nuint)i);
                var sign = Vector256.ShiftRightArithmetic(value, 31);
                Vector256.Add(value, Vector256.BitwiseAnd(sign, modulus))
                    .StoreUnsafe(ref MemoryMarshal.GetReference(values), (nuint)i);
            }
        }
        else if (implementation == MlDsaImplementation.Vector128)
        {
            var modulus = Vector128.Create(Q);
            for (; i <= values.Length - 4; i += 4)
            {
                var value = Vector128.LoadUnsafe(ref MemoryMarshal.GetReference(values), (nuint)i);
                var sign = Vector128.ShiftRightArithmetic(value, 31);
                Vector128.Add(value, Vector128.BitwiseAnd(sign, modulus))
                    .StoreUnsafe(ref MemoryMarshal.GetReference(values), (nuint)i);
            }
        }
        else if (implementation == MlDsaImplementation.ScalarUnrolled)
        {
            for (; i <= values.Length - 4; i += 4)
            {
                values[i] = CaddqScalar(values[i]);
                values[i + 1] = CaddqScalar(values[i + 1]);
                values[i + 2] = CaddqScalar(values[i + 2]);
                values[i + 3] = CaddqScalar(values[i + 3]);
            }
        }

        for (; i < values.Length; i++)
            values[i] = CaddqScalar(values[i]);
    }

    private static int Reduce32Scalar(int value)
    {
        int quotient = (value + (1 << 22)) >> 23;
        return value - quotient * Q;
    }

    private static int CaddqScalar(int value) => value + ((value >> 31) & Q);

    private static void ValidateLengths(int left, int right, int destination)
    {
        if (left != right || left != destination)
            throw new ArgumentException("Polynomial spans must have equal lengths.");
    }
}
