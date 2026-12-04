using System.Security.Cryptography;
using PQnet;

namespace DZen.MLDsa;

/// <summary>FIPS 204 parameter sets.</summary>
public enum MlDsaParameterSet { MlDsa44, MlDsa65, MlDsa87 }

/// <summary>Polynomial arithmetic implementation used by ML-DSA.</summary>
public enum MlDsaImplementation
{
    /// <summary>Choose the fastest supported implementation (AVX2, then SSE2, then ScalarUnrolled).</summary>
    Auto,
    /// <summary>Force the baseline scalar implementation.</summary>
    Scalar,
    /// <summary>Force scalar arithmetic with four-way loop unrolling.</summary>
    ScalarUnrolled,
    /// <summary>Force the 128-bit SSE2 implementation.</summary>
    Vector128,
    /// <summary>Force the 256-bit AVX2 implementation.</summary>
    Vector256
}

/// <summary>Prehashes supported by the HashML-DSA API.</summary>
public enum MlDsaPreHash
{
    Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256,
    Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256
}

/// <summary>ML-DSA operations using FIPS 204 raw key and signature encodings.</summary>
public sealed class MlDsa
{
    private readonly MlDsaBase randomized;
    private readonly MlDsaBase deterministic;
    private readonly MlDsaParameterSet parameterSet;

    /// <summary>Creates an ML-DSA implementation using the requested polynomial arithmetic path.</summary>
    public MlDsa(MlDsaParameterSet parameterSet, MlDsaImplementation implementation = MlDsaImplementation.Auto)
    {
        this.parameterSet = parameterSet;
        randomized = Create(parameterSet, false, implementation);
        deterministic = Create(parameterSet, true, implementation);
    }

    private static MlDsaBase Create(MlDsaParameterSet set, bool deterministic, MlDsaImplementation implementation) => set switch
    {
        MlDsaParameterSet.MlDsa44 => new MlDsa44(deterministic, implementation),
        MlDsaParameterSet.MlDsa65 => new MlDsa65(deterministic, implementation),
        MlDsaParameterSet.MlDsa87 => new MlDsa87(deterministic, implementation),
        _ => throw new ArgumentOutOfRangeException(nameof(set))
    };

    /// <summary>Gets the selected implementation after resolving <see cref="MlDsaImplementation.Auto"/>.</summary>
    public MlDsaImplementation Implementation => randomized.Implementation;

    public int PublicKeySize => randomized.PublicKeyBytes;
    public int PrivateKeySize => randomized.PrivateKeyBytes;
    public int SignatureSize => randomized.SignatureBytes;
    public const int SeedSize = 32;

    public (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair()
    {
        Span<byte> seed = stackalloc byte[SeedSize];
        try
        {
            RandomNumberGenerator.Fill(seed);
            return GenerateKeyPairFromSeed(seed);
        }
        finally { CryptographicOperations.ZeroMemory(seed); }
    }

    public (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPairFromSeed(ReadOnlySpan<byte> seed)
    {
        if (seed.Length != SeedSize) throw new ArgumentException("Seed must be 32 bytes.", nameof(seed));
        if (!randomized.ml_keygen(out byte[] pk, out byte[] sk, seed))
            throw new CryptographicException("Key generation failed.");
        return (pk, sk);
    }

    public byte[] Sign(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> context = default, bool deterministic = false)
    {
        CheckPrivateKey(privateKey, nameof(privateKey));
        CheckContext(context);
        if ((deterministic ? this.deterministic : randomized).ml_sign(out byte[] signature, message, context, privateKey) != 0)
            throw new CryptographicException("Signature generation failed.");
        return signature;
    }

    /// <summary>Validates the canonical secret coefficients and public-key consistency of an expanded private key.</summary>
    /// <remarks>The opaque K field of an expanded private key cannot be verified from the expanded key alone.</remarks>
    /// <returns><see langword="true"/> when the secret coefficients and encoded t0/tr components are consistent.</returns>
    /// <exception cref="ArgumentException"><paramref name="privateKey"/> has an invalid length.</exception>
    public bool ValidatePrivateKey(ReadOnlySpan<byte> privateKey)
    {
        CheckPrivateKey(privateKey, nameof(privateKey));
        return randomized.ml_validate_private_key(privateKey);
    }

    public bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default)
    {
        CheckContext(context);
        if (publicKey.Length != PublicKeySize || signature.Length != SignatureSize) return false;
        return randomized.ml_verify(signature, message, context, publicKey) == 0;
    }

    /// <summary>Returns whether a prehash meets this instance's default HashML-DSA strength policy.</summary>
    /// <param name="preHash">The prehash algorithm to check.</param>
    /// <returns><see langword="false"/> for a weak or undefined prehash value.</returns>
    public bool IsPreHashAllowed(MlDsaPreHash preHash) =>
        TryGetPreHashOutputBits(preHash, out int digestBits) && digestBits >= RequiredPreHashBits();

    /// <summary>Signs the original message with HashML-DSA; hashing is performed internally.</summary>
    /// <param name="allowWeakPreHash">Allow a prehash output shorter than the parameter set's FIPS 204 collision-strength target.</param>
    public byte[] SignPreHash(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> message,
        MlDsaPreHash preHash, ReadOnlySpan<byte> context = default, bool deterministic = false,
        bool allowWeakPreHash = false)
    {
        CheckPrivateKey(privateKey, nameof(privateKey));
        CheckContext(context);
        var hash = GetHash(preHash);
        CheckPreHashStrength(preHash, allowWeakPreHash, nameof(preHash));
        return (deterministic ? this.deterministic : randomized).hash_ml_sign(privateKey, message, context, hash);
    }

    /// <summary>Verifies a HashML-DSA signature, enforcing the parameter set's FIPS 204 collision-strength target by default.</summary>
    /// <param name="allowWeakPreHash">Allow a prehash output shorter than the parameter set's target.</param>
    /// <exception cref="ArgumentException">The context exceeds 255 bytes, or the prehash is below the minimum while <paramref name="allowWeakPreHash"/> is <see langword="false"/>.</exception>
    public bool VerifyPreHash(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> signature, MlDsaPreHash preHash, ReadOnlySpan<byte> context = default,
        bool allowWeakPreHash = false)
    {
        CheckContext(context);
        var hash = GetHash(preHash);
        CheckPreHashStrength(preHash, allowWeakPreHash, nameof(preHash));
        if (publicKey.Length != PublicKeySize || signature.Length != SignatureSize) return false;
        return randomized.hash_ml_verify(message, signature, context, hash, publicKey);
    }

    private static PreHashFunction GetHash(MlDsaPreHash hash) => hash switch
    {
        MlDsaPreHash.Sha224 => PreHashFunction.SHA224,
        MlDsaPreHash.Sha256 => PreHashFunction.SHA256,
        MlDsaPreHash.Sha384 => PreHashFunction.SHA384,
        MlDsaPreHash.Sha512 => PreHashFunction.SHA512,
        MlDsaPreHash.Sha512_224 => PreHashFunction.SHA512_224,
        MlDsaPreHash.Sha512_256 => PreHashFunction.SHA512_256,
        MlDsaPreHash.Sha3_224 => PreHashFunction.SHA3_224,
        MlDsaPreHash.Sha3_256 => PreHashFunction.SHA3_256,
        MlDsaPreHash.Sha3_384 => PreHashFunction.SHA3_384,
        MlDsaPreHash.Sha3_512 => PreHashFunction.SHA3_512,
        MlDsaPreHash.Shake128 => PreHashFunction.SHAKE128,
        MlDsaPreHash.Shake256 => PreHashFunction.SHAKE256,
        _ => throw new ArgumentOutOfRangeException(nameof(hash))
    };

    private void CheckPrivateKey(ReadOnlySpan<byte> key, string paramName)
    {
        if (key.Length != PrivateKeySize) throw new ArgumentException("Invalid private key length.", paramName);
    }

    private void CheckPreHashStrength(MlDsaPreHash hash, bool allowWeakPreHash, string paramName)
    {
        if (allowWeakPreHash) return;

        if (IsPreHashAllowed(hash)) return;
        if (!TryGetPreHashOutputBits(hash, out _))
            throw new ArgumentOutOfRangeException(paramName);

        int requiredBits = RequiredPreHashBits();
        throw new ArgumentException(
            $"The prehash output must be at least {requiredBits} bits for this ML-DSA parameter set. Set allowWeakPreHash to true to override this policy.",
            paramName);
    }

    private int RequiredPreHashBits() => parameterSet switch
    {
        MlDsaParameterSet.MlDsa44 => 256,
        MlDsaParameterSet.MlDsa65 => 384,
        MlDsaParameterSet.MlDsa87 => 512,
        _ => throw new ArgumentOutOfRangeException(nameof(parameterSet))
    };

    private static bool TryGetPreHashOutputBits(MlDsaPreHash hash, out int digestBits)
    {
        digestBits = hash switch
        {
            MlDsaPreHash.Sha224 or MlDsaPreHash.Sha512_224 or MlDsaPreHash.Sha3_224 => 224,
            MlDsaPreHash.Sha256 or MlDsaPreHash.Sha512_256 or MlDsaPreHash.Sha3_256 or MlDsaPreHash.Shake128 => 256,
            MlDsaPreHash.Sha384 or MlDsaPreHash.Sha3_384 => 384,
            MlDsaPreHash.Sha512 or MlDsaPreHash.Sha3_512 or MlDsaPreHash.Shake256 => 512,
            _ => 0
        };
        return digestBits != 0;
    }

    private static void CheckContext(ReadOnlySpan<byte> context)
    {
        if (context.Length > 255) throw new ArgumentException("Context must be at most 255 bytes.", nameof(context));
    }
}
