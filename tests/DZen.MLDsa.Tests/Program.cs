using System.Text.Json;
using System.Buffers.Text;
using System.Diagnostics;
using System.Formats.Asn1;
using System.Reflection;
using System.Runtime.Intrinsics.X86;
using System.Security.Cryptography;
using DZen.MLDsa;
using PQnet;
using Shake128 = DZen.Security.Cryptography.Shake128;

static byte[] Bytes(JsonElement element, string name) =>
    element.TryGetProperty(name, out var value) ? Convert.FromHexString(value.GetString()!) : Array.Empty<byte>();

static string Text(JsonElement element, string name) =>
    element.TryGetProperty(name, out var value) ? value.GetString()! : "";

static bool Flag(JsonElement element, string name) =>
    element.TryGetProperty(name, out var value) && value.GetBoolean();

static MlDsaBase Engine(string name, bool deterministic) => name switch
{
    "ML-DSA-44" => new MlDsa44(deterministic),
    "ML-DSA-65" => new MlDsa65(deterministic),
    "ML-DSA-87" => new MlDsa87(deterministic),
    _ => throw new Exception($"Unknown parameter set {name}")
};

static PreHashFunction Hash(string name) => name switch
{
    "SHA2-224" => PreHashFunction.SHA224,
    "SHA2-256" => PreHashFunction.SHA256,
    "SHA2-384" => PreHashFunction.SHA384,
    "SHA2-512" => PreHashFunction.SHA512,
    "SHA2-512/224" => PreHashFunction.SHA512_224,
    "SHA2-512/256" => PreHashFunction.SHA512_256,
    "SHA3-224" => PreHashFunction.SHA3_224,
    "SHA3-256" => PreHashFunction.SHA3_256,
    "SHA3-384" => PreHashFunction.SHA3_384,
    "SHA3-512" => PreHashFunction.SHA3_512,
    "SHAKE-128" => PreHashFunction.SHAKE128,
    "SHAKE-256" => PreHashFunction.SHAKE256,
    _ => throw new Exception($"Unknown hash {name}")
};

static bool NeedsWeakPreHashOptIn(MlDsaParameterSet parameterSet, MlDsaPreHash preHash)
{
    int requiredBits = parameterSet switch
    {
        MlDsaParameterSet.MlDsa44 => 256,
        MlDsaParameterSet.MlDsa65 => 384,
        MlDsaParameterSet.MlDsa87 => 512,
        _ => throw new ArgumentOutOfRangeException(nameof(parameterSet))
    };
    int outputBits = preHash switch
    {
        MlDsaPreHash.Sha224 or MlDsaPreHash.Sha512_224 or MlDsaPreHash.Sha3_224 => 224,
        MlDsaPreHash.Sha256 or MlDsaPreHash.Sha512_256 or MlDsaPreHash.Sha3_256 or MlDsaPreHash.Shake128 => 256,
        MlDsaPreHash.Sha384 or MlDsaPreHash.Sha3_384 => 384,
        MlDsaPreHash.Sha512 or MlDsaPreHash.Sha3_512 or MlDsaPreHash.Shake256 => 512,
        _ => throw new ArgumentOutOfRangeException(nameof(preHash))
    };
    return outputBits < requiredBits;
}

static void Require(bool condition, string description)
{
    if (!condition) throw new Exception(description);
}

static void TestLibraryOptimization()
{
#if !DEBUG
    var debugging = typeof(MlDsa).Assembly.GetCustomAttribute<DebuggableAttribute>();
    Require(debugging?.IsJITOptimizerDisabled != true,
        "Release tests must use an optimized ML-DSA library.");
#endif
}

static void AllocationProfile()
{
    Console.WriteLine($"{System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}; {System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture}; 100 operations after 32 warmups; bytes/op");
    foreach (var set in Enum.GetValues<MlDsaParameterSet>())
    {
        var algorithm = new MlDsa(set, MlDsaImplementation.Scalar);
        byte[] seed = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        byte[] message = Enumerable.Range(0, 1024).Select(i => (byte)i).ToArray();
        byte[] context = "benchmark"u8.ToArray();
        var keys = algorithm.GenerateKeyPairFromSeed(seed);
        byte[] signature = algorithm.Sign(keys.PrivateKey, message, context, deterministic: true);
        Action[] operations = [
            () => algorithm.GenerateKeyPairFromSeed(seed),
            () => algorithm.Sign(keys.PrivateKey, message, context, deterministic: true),
            () => Require(algorithm.Verify(keys.PublicKey, message, signature, context), "Allocation profile verification")
        ];
        string[] names = ["keygen", "sign", "verify"];
        for (int op = 0; op < operations.Length; op++)
        {
            for (int i = 0; i < 32; i++) operations[op]();
            long before = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < 100; i++) operations[op]();
            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            Console.WriteLine($"{set} {names[op]}: {allocated / 100.0:F0}");
        }
    }
}

static void PreHashAllocationProfile()
{
    Console.WriteLine($"{System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}; prehash bytes/op; short: 100 operations/32 warmups, long: 8/4");
    Span<byte> digest = stackalloc byte[64];
    foreach (int length in new[] { 1024, 1_048_576 })
    {
        byte[] message = Enumerable.Range(0, length).Select(i => (byte)i).ToArray();
        foreach (var hash in Enum.GetValues<PreHashFunction>())
        {
            int count = length == 1024 ? 100 : 8;
            for (int i = 0; i < (length == 1024 ? 32 : 4); i++)
                PreHashUtility.GetPHm(hash, message, digest, out _);
            long before = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < count; i++) PreHashUtility.GetPHm(hash, message, digest, out _);
            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            Console.WriteLine($"{hash} length {length}: {allocated / (double)count:F0}");
        }
    }
}

static void PolynomialKernelTests()
{
    var implementations = PolynomialKernels.GetSupportedImplementations().ToArray();
    var random = new Random(0x53494D44);
    int[] lengths = [0, 1, 3, 4, 7, 8, 9, 15, 16, 17, 255, 256, 257];

    foreach (int length in lengths.Concat(Enumerable.Range(0, 24).Select(_ => random.Next(0, 270))))
    {
        int[] left = new int[length], right = new int[length];
        for (int i = 0; i < length; i++)
        {
            left[i] = (int)random.NextInt64(int.MinValue, (long)int.MaxValue + 1);
            right[i] = (int)random.NextInt64(int.MinValue, (long)int.MaxValue + 1);
        }

        int[] expected = new int[length];
        PolynomialKernels.Add(left, right, expected, MlDsaImplementation.Scalar);
        foreach (var implementation in implementations)
        {
            int[] actual = new int[length];
            PolynomialKernels.Add(left, right, actual, implementation);
            Require(actual.AsSpan().SequenceEqual(expected), $"{implementation}: add length {length}");
            int[] inPlace = (int[])left.Clone();
            PolynomialKernels.Add(inPlace, right, inPlace, implementation);
            Require(inPlace.AsSpan().SequenceEqual(expected), $"{implementation}: in-place add length {length}");
        }

        PolynomialKernels.Subtract(left, right, expected, MlDsaImplementation.Scalar);
        foreach (var implementation in implementations)
        {
            int[] actual = new int[length];
            PolynomialKernels.Subtract(left, right, actual, implementation);
            Require(actual.AsSpan().SequenceEqual(expected), $"{implementation}: subtract length {length}");
            int[] inPlace = (int[])left.Clone();
            PolynomialKernels.Subtract(inPlace, right, inPlace, implementation);
            Require(inPlace.AsSpan().SequenceEqual(expected), $"{implementation}: in-place subtract length {length}");
        }
    }

    int[] reduceInputs = [int.MinValue, -8_380_417, -4_194_304, -1, 0, 1, 8_380_417, 2_143_289_343];
    int[] reduceValues = Enumerable.Range(0, 256)
        .Select(_ => (int)random.NextInt64(int.MinValue, 2_143_289_344L)).ToArray();
    foreach (int input in reduceInputs)
        reduceValues[random.Next(reduceValues.Length)] = input;

    int[] caddqValues = Enumerable.Range(0, 256)
        .Select(_ => (int)random.NextInt64(int.MinValue, (long)int.MaxValue + 1)).ToArray();
    int[] shiftValues = Enumerable.Range(0, 256).Select(_ => random.Next(-262_144, 262_145)).ToArray();
    var expectedReduce = (int[])reduceValues.Clone();
    var expectedCaddq = (int[])caddqValues.Clone();
    var expectedShift = (int[])shiftValues.Clone();
    PolynomialKernels.Reduce32(expectedReduce, MlDsaImplementation.Scalar);
    PolynomialKernels.Caddq(expectedCaddq, MlDsaImplementation.Scalar);
    PolynomialKernels.ShiftLeft13(expectedShift, MlDsaImplementation.Scalar);

    foreach (var implementation in implementations)
    {
        var actualReduce = (int[])reduceValues.Clone();
        var actualCaddq = (int[])caddqValues.Clone();
        var actualShift = (int[])shiftValues.Clone();
        PolynomialKernels.Reduce32(actualReduce, implementation);
        PolynomialKernels.Caddq(actualCaddq, implementation);
        PolynomialKernels.ShiftLeft13(actualShift, implementation);
        Require(actualReduce.AsSpan().SequenceEqual(expectedReduce), $"{implementation}: reduce32");
        Require(actualCaddq.AsSpan().SequenceEqual(expectedCaddq), $"{implementation}: caddq");
        Require(actualShift.AsSpan().SequenceEqual(expectedShift), $"{implementation}: shift left");
    }

    Console.WriteLine($"Polynomial kernels match scalar: {string.Join(", ", implementations)}");
}

static void ImplementationEquivalenceTests()
{
    foreach (var set in Enum.GetValues<MlDsaParameterSet>())
    {
        var scalar = new MlDsa(set, MlDsaImplementation.Scalar);
        byte[] seed = Enumerable.Range(0, 32).Select(i => (byte)(i + (int)set)).ToArray();
        byte[] message = "SIMD implementation equivalence"u8.ToArray();
        byte[] context = [0, 1, 255];
        var expectedKeys = scalar.GenerateKeyPairFromSeed(seed);
        byte[] expectedSignature = scalar.Sign(expectedKeys.PrivateKey, message, context, deterministic: true);

        foreach (var implementation in PolynomialKernels.GetSupportedImplementations()
            .Concat([MlDsaImplementation.Auto]))
        {
            var candidate = new MlDsa(set, implementation);
            var actualKeys = candidate.GenerateKeyPairFromSeed(seed);
            Require(actualKeys.PublicKey.AsSpan().SequenceEqual(expectedKeys.PublicKey), $"{set}/{implementation}: public key");
            Require(actualKeys.PrivateKey.AsSpan().SequenceEqual(expectedKeys.PrivateKey), $"{set}/{implementation}: private key");
            byte[] actualSignature = candidate.Sign(actualKeys.PrivateKey, message, context, deterministic: true);
            Require(actualSignature.AsSpan().SequenceEqual(expectedSignature), $"{set}/{implementation}: signature");
            Require(candidate.Verify(actualKeys.PublicKey, message, actualSignature, context), $"{set}/{implementation}: verify");
        }
    }

    Console.WriteLine("Scalar/SIMD end-to-end equivalence passed.");
}

static void AutoFallbackTests()
{
    string processPath = Environment.ProcessPath
        ?? throw new InvalidOperationException("The current process path is unavailable.");
    var startInfo = new ProcessStartInfo(processPath)
    {
        RedirectStandardOutput = true,
        RedirectStandardError = true,
        UseShellExecute = false
    };

    if (string.Equals(Path.GetFileNameWithoutExtension(processPath), "dotnet", StringComparison.OrdinalIgnoreCase))
        startInfo.ArgumentList.Add(Assembly.GetEntryAssembly()?.Location
            ?? throw new InvalidOperationException("The test assembly location is unavailable."));

    startInfo.ArgumentList.Add("--auto-fallback-child");
    startInfo.Environment["COMPlus_EnableHWIntrinsic"] = "0";
    startInfo.Environment["DOTNET_EnableHWIntrinsic"] = "0";

    using var process = Process.Start(startInfo)
        ?? throw new InvalidOperationException("Could not start the no-intrinsics test process.");
    string output = process.StandardOutput.ReadToEnd();
    string error = process.StandardError.ReadToEnd();
    process.WaitForExit();
    Require(process.ExitCode == 0, $"No-intrinsics fallback test failed: {error}");
    Require(output.Contains("Auto fallback with hardware intrinsics disabled passed.", StringComparison.Ordinal),
        "No-intrinsics child did not report successful fallback checks.");
    Console.WriteLine("Auto fallback with hardware intrinsics disabled passed.");
}

static void AutoFallbackChildTests()
{
    Require(!Avx2.IsSupported && !Sse2.IsSupported,
        "The child process must run with AVX2 and SSE2 hardware intrinsics disabled.");

    var supported = PolynomialKernels.GetSupportedImplementations().ToArray();
    Require(supported.SequenceEqual([MlDsaImplementation.Scalar, MlDsaImplementation.ScalarUnrolled]),
        "No-intrinsics implementation list");

    foreach (var set in Enum.GetValues<MlDsaParameterSet>())
    {
        var automatic = new MlDsa(set, MlDsaImplementation.Auto);
        var unrolled = new MlDsa(set, MlDsaImplementation.ScalarUnrolled);
        var scalar = new MlDsa(set, MlDsaImplementation.Scalar);
        Require(automatic.Implementation == MlDsaImplementation.ScalarUnrolled,
            $"{set}: Auto should select ScalarUnrolled without hardware intrinsics");
        Require(unrolled.Implementation == MlDsaImplementation.ScalarUnrolled,
            $"{set}: explicit ScalarUnrolled selection");
        Require(scalar.Implementation == MlDsaImplementation.Scalar,
            $"{set}: explicit Scalar selection");

        byte[] seed = Enumerable.Range(0, MlDsa.SeedSize).Select(i => (byte)(i + (int)set)).ToArray();
        byte[] message = "Auto fallback equivalence"u8.ToArray();
        byte[] context = [0, 1, 255];
        var expectedKeys = scalar.GenerateKeyPairFromSeed(seed);
        byte[] expectedSignature = scalar.Sign(expectedKeys.PrivateKey, message, context, deterministic: true);

        foreach (var candidate in new[] { automatic, unrolled })
        {
            var actualKeys = candidate.GenerateKeyPairFromSeed(seed);
            Require(actualKeys.PublicKey.AsSpan().SequenceEqual(expectedKeys.PublicKey),
                $"{set}/{candidate.Implementation}: public key");
            Require(actualKeys.PrivateKey.AsSpan().SequenceEqual(expectedKeys.PrivateKey),
                $"{set}/{candidate.Implementation}: private key");
            byte[] signature = candidate.Sign(actualKeys.PrivateKey, message, context, deterministic: true);
            Require(signature.AsSpan().SequenceEqual(expectedSignature),
                $"{set}/{candidate.Implementation}: signature");
            Require(candidate.Verify(actualKeys.PublicKey, message, signature, context),
                $"{set}/{candidate.Implementation}: verification");
        }
    }

    foreach (var implementation in new[] { MlDsaImplementation.Vector128, MlDsaImplementation.Vector256 })
    {
        bool threw = false;
        try { _ = new MlDsa(MlDsaParameterSet.MlDsa44, implementation); }
        catch (PlatformNotSupportedException) { threw = true; }
        Require(threw, $"{implementation}: unsupported explicit mode should throw");
    }

    Console.WriteLine("Auto fallback with hardware intrinsics disabled passed.");
}

static void SecretScratchCleanupTests()
{
    var poly = new MlDsaBase.Poly(256);
    Array.Fill(poly.coeffs, 12345);
    poly.Clear();
    Require(poly.coeffs.All(value => value == 0), "Polynomial scratch clear");

    var vectorL = new MlDsaBase.PolyVecL(2, 256);
    foreach (var item in vectorL.vec) Array.Fill(item.coeffs, -12345);
    vectorL.Clear();
    Require(vectorL.vec.All(item => item.coeffs.All(value => value == 0)), "PolyVecL scratch clear");

    var vectorK = new MlDsaBase.PolyVecK(3, 256);
    foreach (var item in vectorK.vec) Array.Fill(item.coeffs, 9876);
    vectorK.Clear();
    Require(vectorK.vec.All(item => item.coeffs.All(value => value == 0)), "PolyVecK scratch clear");

    var challenge = new MlDsaBase.Poly(256);
    var y = new MlDsaBase.PolyVecL(2, 256);
    var z = new MlDsaBase.PolyVecL(2, 256);
    var w1 = new MlDsaBase.PolyVecK(2, 256);
    var w0 = new MlDsaBase.PolyVecK(2, 256);
    var h = new MlDsaBase.PolyVecK(2, 256);
    Array.Fill(challenge.coeffs, 17);
    foreach (var vector in new[] { y, z })
        foreach (var item in vector.vec) Array.Fill(item.coeffs, 17);
    foreach (var vector in new[] { w1, w0, h })
        foreach (var item in vector.vec) Array.Fill(item.coeffs, 17);
    MlDsaBase.ClearSigningAttempt(challenge, y, z, w1, w0, h);
    Require(challenge.coeffs.All(value => value == 0), "Rejected attempt challenge clear");
    Require(y.vec.Concat(z.vec).All(item => item.coeffs.All(value => value == 0)),
        "Rejected attempt PolyVecL clear");
    Require(w1.vec.Concat(w0.vec).Concat(h.vec).All(item => item.coeffs.All(value => value == 0)),
        "Rejected attempt PolyVecK clear");

    int nextNonce = ushort.MaxValue;
    Require(MlDsaBase.TryNextSigningNonce(ref nextNonce, out ushort lastNonce) &&
        lastNonce == ushort.MaxValue, "Last unique signing nonce");
    Require(!MlDsaBase.TryNextSigningNonce(ref nextNonce, out _), "Signing nonce exhaustion");
    Console.WriteLine("Secret polynomial cleanup and nonce exhaustion checks passed.");
}

static void SetEtaCoefficient(byte[] privateKey, int vectorOffset, int coefficientIndex, int eta)
{
    int bits = eta == 2 ? 3 : 4;
    int invalidEncoding = eta == 2 ? 7 : 15;
    int firstBit = coefficientIndex * bits;
    for (int bit = 0; bit < bits; bit++)
    {
        int targetBit = firstBit + bit;
        int byteIndex = vectorOffset + targetBit / 8;
        byte mask = (byte)(1 << (targetBit % 8));
        if (((invalidEncoding >> bit) & 1) != 0)
            privateKey[byteIndex] |= mask;
        else
            privateKey[byteIndex] &= (byte)~mask;
    }
}

static void PrivateKeyValidationTests()
{
    const int secretKeyPrefixBytes = (2 * MlDsa.SeedSize) + 64;
    const int polySize = 256;
    const int polyT0PackedBytes = 416;

    foreach (var parameterSet in Enum.GetValues<MlDsaParameterSet>())
    {
        var (l, k, eta) = parameterSet switch
        {
            MlDsaParameterSet.MlDsa44 => (4, 4, 2),
            MlDsaParameterSet.MlDsa65 => (5, 6, 4),
            MlDsaParameterSet.MlDsa87 => (7, 8, 2),
            _ => throw new ArgumentOutOfRangeException(nameof(parameterSet))
        };
        int etaPackedBytes = eta == 2 ? 96 : 128;
        int s1Offset = secretKeyPrefixBytes;
        int s2Offset = s1Offset + (l * etaPackedBytes);
        int t0Offset = s2Offset + (k * etaPackedBytes);
        var algorithm = new MlDsa(parameterSet);
        byte[] seed = Enumerable.Range(0, MlDsa.SeedSize).Select(i => (byte)(i + (int)parameterSet)).ToArray();
        var (publicKey, privateKey) = algorithm.GenerateKeyPairFromSeed(seed);
        byte[] originalKey = (byte[])privateKey.Clone();

        Require(algorithm.ValidatePrivateKey(privateKey), $"{parameterSet}: valid private key");
        try
        {
            algorithm.ValidatePrivateKey(new byte[privateKey.Length - 1]);
            throw new Exception($"{parameterSet}: short private key accepted");
        }
        catch (ArgumentException ex) when (ex.ParamName == "privateKey")
        {
        }

        byte[] invalidEta = (byte[])privateKey.Clone();
        SetEtaCoefficient(invalidEta, s1Offset, 0, eta);
        SetEtaCoefficient(invalidEta, s1Offset, (l * polySize) - 1, eta);
        SetEtaCoefficient(invalidEta, s2Offset, (k * polySize) - 1, eta);
        Require(!algorithm.ValidatePrivateKey(invalidEta), $"{parameterSet}: accumulated eta invalidity");
        try
        {
            algorithm.Sign(invalidEta, "invalid eta key"u8);
            throw new Exception($"{parameterSet}: signing accepted non-canonical eta coefficients");
        }
        catch (ArgumentException ex) when (ex.Message.Contains(
            "non-canonical eta coefficients", StringComparison.OrdinalIgnoreCase))
        {
        }

        var engine = Engine($"ML-DSA-{parameterSet.ToString()[^2..]}", true);
        try
        {
            engine.DerivePublicFromPrivateKey(invalidEta, out _, out _);
            throw new Exception($"{parameterSet}: public-key derivation accepted non-canonical eta coefficients");
        }
        catch (ArgumentException ex) when (ex.Message.Contains(
            "non-canonical eta coefficients", StringComparison.OrdinalIgnoreCase))
        {
        }

        byte[] invalidT0 = (byte[])privateKey.Clone();
        invalidT0[t0Offset] ^= 1;
        Require(!algorithm.ValidatePrivateKey(invalidT0), $"{parameterSet}: inconsistent encoded t0");

        byte[] invalidTr = (byte[])privateKey.Clone();
        invalidTr[2 * MlDsa.SeedSize] ^= 1;
        Require(!algorithm.ValidatePrivateKey(invalidTr), $"{parameterSet}: inconsistent tr");

        byte[] opaqueK = (byte[])privateKey.Clone();
        opaqueK[MlDsa.SeedSize] ^= 1;
        Require(algorithm.ValidatePrivateKey(opaqueK), $"{parameterSet}: opaque K is not verifiable");
        Require(privateKey.AsSpan().SequenceEqual(originalKey), $"{parameterSet}: private key remains unchanged");
        Require(publicKey.Length == algorithm.PublicKeySize, $"{parameterSet}: public key size");
        Require(t0Offset + polyT0PackedBytes * k == privateKey.Length, $"{parameterSet}: t0 field offset");
    }

    Console.WriteLine("Canonical eta and private-key consistency checks passed.");
}

static void PreHashPolicyTests()
{
    var cases = new[]
    {
        (MlDsaParameterSet.MlDsa44,
            new[] { MlDsaPreHash.Sha256, MlDsaPreHash.Sha512_256, MlDsaPreHash.Shake128 },
            new[] { MlDsaPreHash.Sha224, MlDsaPreHash.Sha512_224, MlDsaPreHash.Sha3_224 }),
        (MlDsaParameterSet.MlDsa65,
            new[] { MlDsaPreHash.Sha384, MlDsaPreHash.Sha3_384, MlDsaPreHash.Shake256 },
            new[] { MlDsaPreHash.Sha224, MlDsaPreHash.Sha512_224, MlDsaPreHash.Sha3_224,
                MlDsaPreHash.Sha256, MlDsaPreHash.Sha512_256, MlDsaPreHash.Sha3_256, MlDsaPreHash.Shake128 }),
        (MlDsaParameterSet.MlDsa87,
            new[] { MlDsaPreHash.Sha512, MlDsaPreHash.Sha3_512, MlDsaPreHash.Shake256 },
            new[] { MlDsaPreHash.Sha224, MlDsaPreHash.Sha512_224, MlDsaPreHash.Sha3_224,
                MlDsaPreHash.Sha256, MlDsaPreHash.Sha512_256, MlDsaPreHash.Sha3_256, MlDsaPreHash.Shake128,
                MlDsaPreHash.Sha384, MlDsaPreHash.Sha3_384 })
    };

    foreach (var (parameterSet, strongPreHashes, weakPreHashes) in cases)
    {
        var algorithm = new MlDsa(parameterSet);
        byte[] seed = Enumerable.Range(0, MlDsa.SeedSize).Select(i => (byte)(i + (int)parameterSet)).ToArray();
        byte[] message = "prehash strength policy"u8.ToArray();
        byte[] context = [1, 2, 3];
        var (publicKey, privateKey) = algorithm.GenerateKeyPairFromSeed(seed);

        foreach (var preHash in strongPreHashes)
        {
            Require(algorithm.IsPreHashAllowed(preHash), $"{parameterSet}/{preHash}: public policy check accepted strong prehash");
            byte[] signature = algorithm.SignPreHash(privateKey, message, preHash, context, deterministic: true);
            Require(algorithm.VerifyPreHash(publicKey, message, signature, preHash, context),
                $"{parameterSet}/{preHash}: default strong pairing");
        }

        Require(!algorithm.IsPreHashAllowed((MlDsaPreHash)int.MaxValue),
            $"{parameterSet}: undefined prehash reports disallowed");

        foreach (MlDsaPreHash weakPreHash in weakPreHashes)
        {
            Require(!algorithm.IsPreHashAllowed(weakPreHash),
                $"{parameterSet}/{weakPreHash}: public policy check rejected weak prehash");
            byte[] weakSignature = algorithm.SignPreHash(privateKey, message, weakPreHash,
                context, deterministic: true, allowWeakPreHash: true);
            try
            {
                algorithm.SignPreHash(privateKey, message, weakPreHash, context, deterministic: true);
                throw new Exception($"{parameterSet}/{weakPreHash}: weak prehash signing accepted by default");
            }
            catch (ArgumentException ex) when (ex.ParamName == "preHash")
            {
            }

            try
            {
                algorithm.VerifyPreHash(publicKey, message, weakSignature, weakPreHash, context);
                throw new Exception($"{parameterSet}/{weakPreHash}: weak prehash verification accepted by default");
            }
            catch (ArgumentException ex) when (ex.ParamName == "preHash")
            {
            }

            Require(algorithm.VerifyPreHash(publicKey, message, weakSignature, weakPreHash,
                context, allowWeakPreHash: true), $"{parameterSet}/{weakPreHash}: weak prehash opt-in");
        }

        try
        {
            algorithm.SignPreHash(privateKey, message, MlDsaPreHash.Sha224, new byte[256]);
            throw new Exception($"{parameterSet}: oversized context did not retain precedence");
        }
        catch (ArgumentException ex) when (ex.ParamName == "context")
        {
        }

        try
        {
            algorithm.VerifyPreHash(publicKey, message, new byte[algorithm.SignatureSize],
                MlDsaPreHash.Sha224, new byte[256]);
            throw new Exception($"{parameterSet}: oversized verification context did not retain precedence");
        }
        catch (ArgumentException ex) when (ex.ParamName == "context")
        {
        }
    }

    Console.WriteLine("Default HashML-DSA strength pairing and weak-prehash opt-in checks passed.");
}

static void VerifyHashContextErrorTests()
{
    var engine = new MlDsa44(deterministic: true);
    byte[] seed = Enumerable.Range(0, MlDsaBase.SeedBytes).Select(i => (byte)i).ToArray();
    Require(engine.GenerateKeyPair(out byte[] publicKey, out byte[] privateKey, seed, out string keyError),
        $"Context error test keygen: {keyError}");
    byte[] digest = SHA256.HashData("VerifyHash oversized-context test"u8);
    engine.SignHash(digest, privateKey, PreHashFunction.SHA256, out byte[] signature);
    bool valid = engine.VerifyHash(digest, publicKey, new byte[256], PreHashFunction.SHA256,
        signature, out string error);
    Require(!valid && error == "ctx must be not be longer than 255 bytes",
        "VerifyHash must report an oversized context as a failed verification");
    Console.WriteLine("VerifyHash oversized-context error path passed.");
}

static void PublicApiTests()
{
    foreach (var set in Enum.GetValues<MlDsaParameterSet>())
    {
        var m = new MlDsa(set);
        var (pk, sk) = m.GenerateKeyPairFromSeed(new byte[32]);
        byte[] msg = "test message"u8.ToArray();
        byte[] context = [1, 2, 3];
        foreach (bool det in new[] { false, true })
        {
            byte[] sig = m.Sign(sk, msg, context, det);
            Require(m.Verify(pk, msg, sig, context), $"{set}: pure verification");
            Require(!m.Verify(pk, msg, sig, [1, 2]), $"{set}: wrong context");
            Require(!m.Verify(pk, "modified"u8, sig, context), $"{set}: wrong message");
            sig[0] ^= 1;
            Require(!m.Verify(pk, msg, sig, context), $"{set}: changed signature");
            foreach (var hash in Enum.GetValues<MlDsaPreHash>())
            {
                bool allowWeakPreHash = NeedsWeakPreHashOptIn(set, hash);
                sig = m.SignPreHash(sk, msg, hash, context, det, allowWeakPreHash);
                Require(m.VerifyPreHash(pk, msg, sig, hash, context, allowWeakPreHash), $"{set}: prehash verification");
                Require(!m.Verify(pk, msg, sig, context), $"{set}: mode separation");
            }
        }
        Require(m.Sign(sk, msg, context, true).AsSpan().SequenceEqual(m.Sign(sk, msg, context, true)), $"{set}: deterministic");
        Require(!m.Verify(pk, msg, new byte[1]), $"{set}: truncated signature");
        Require(!m.Verify(new byte[1], msg, new byte[m.SignatureSize]), $"{set}: truncated key");
        try { m.Sign(sk, msg, new byte[256]); throw new Exception("Long context accepted"); }
        catch (ArgumentException) { }
        try { m.Sign(new byte[1], msg); throw new Exception("Short private key accepted"); }
        catch (ArgumentException) { }
    }
}

static void SpanInputTests()
{
    Span<byte> seed = stackalloc byte[32];
    Span<byte> message = stackalloc byte[1025];
    Span<byte> context = stackalloc byte[255];
    for (int i = 0; i < seed.Length; i++) seed[i] = (byte)i;
    for (int i = 0; i < message.Length; i++) message[i] = (byte)(i * 13);
    for (int i = 0; i < context.Length; i++) context[i] = (byte)(255 - i);

    static byte[] Padded(ReadOnlySpan<byte> input)
    {
        byte[] buffer = new byte[input.Length + 19];
        buffer.AsSpan().Fill(0xA5);
        input.CopyTo(buffer.AsSpan(7));
        return buffer;
    }

    foreach (var set in Enum.GetValues<MlDsaParameterSet>())
    {
        var algorithm = new MlDsa(set);
        var keys = algorithm.GenerateKeyPairFromSeed(seed);
        byte[] paddedSeed = Padded(seed);
        var slicedKeys = algorithm.GenerateKeyPairFromSeed(paddedSeed.AsSpan(7, seed.Length));
        Require(keys.PublicKey.AsSpan().SequenceEqual(slicedKeys.PublicKey)
            && keys.PrivateKey.AsSpan().SequenceEqual(slicedKeys.PrivateKey), $"{set}: sliced seed");
        byte[] sk = Padded(keys.PrivateKey), pk = Padded(keys.PublicKey);
        byte[] originalSk = (byte[])sk.Clone(), originalPk = (byte[])pk.Clone();
        foreach (int length in new[] { 0, 1, 135, 136, 137, 167, 168, 169, 1025 })
        foreach (int ctxLength in new[] { 0, 255 })
        {
            byte[] expected = algorithm.Sign(keys.PrivateKey, message[..length].ToArray(),
                context[..ctxLength].ToArray(), deterministic: true);
            byte[] signature = algorithm.Sign(sk.AsSpan(7, keys.PrivateKey.Length),
                message[..length], context[..ctxLength], deterministic: true);
            Require(signature.AsSpan().SequenceEqual(expected), $"{set}: stack input {length}/{ctxLength}");
            byte[] paddedSignature = Padded(signature);
            Require(algorithm.Verify(pk.AsSpan(7, keys.PublicKey.Length), message[..length],
                paddedSignature.AsSpan(7, signature.Length), context[..ctxLength]), $"{set}: sliced verification");
            algorithm.Sign(keys.PrivateKey, message[..length], context[..ctxLength]);
            Require(algorithm.Sign(keys.PrivateKey, message[..length], context[..ctxLength], deterministic: true)
                .AsSpan().SequenceEqual(expected), $"{set}: deterministic randomness after randomized signing");
        }
        foreach (var hash in Enum.GetValues<MlDsaPreHash>())
        {
            bool allowWeakPreHash = NeedsWeakPreHashOptIn(set, hash);
            byte[] expected = algorithm.SignPreHash(keys.PrivateKey, message.ToArray(), hash,
                context.ToArray(), true, allowWeakPreHash);
            byte[] actual = algorithm.SignPreHash(sk.AsSpan(7, keys.PrivateKey.Length), message,
                hash, context, true, allowWeakPreHash);
            Require(actual.AsSpan().SequenceEqual(expected), $"{set}/{hash}: sliced prehash signing");
            Require(algorithm.VerifyPreHash(pk.AsSpan(7, keys.PublicKey.Length), message,
                Padded(actual).AsSpan(7, actual.Length), hash, context, allowWeakPreHash),
                $"{set}/{hash}: sliced prehash verification");
        }
        Require(sk.AsSpan().SequenceEqual(originalSk) && pk.AsSpan().SequenceEqual(originalPk), $"{set}: key inputs unchanged");
        var engine = Engine($"ML-DSA-{set.ToString()[^2..]}", true);
        Require(engine.DerivePublicFromPrivateKey(keys.PrivateKey, out var derived, out var error)
            && derived.AsSpan().SequenceEqual(keys.PublicKey), $"{set}: derived key ({error})");
        Require(engine.ml_sign_message(out var signedMessage, message, context, keys.PrivateKey) == 0,
            $"{set}: signed message");
        engine.ml_sign(out var detached, message, context, keys.PrivateKey);
        Require(signedMessage.AsSpan(0, detached.Length).SequenceEqual(detached), $"{set}: signed-message signature bytes");
        Require(engine.ml_verify_message(out var recovered, Padded(signedMessage).AsSpan(7, signedMessage.Length),
            context, keys.PublicKey) == 0 && recovered.AsSpan().SequenceEqual(message), $"{set}: sliced signed message");
        signedMessage[0] ^= 1;
        Require(engine.ml_verify_message(out recovered, signedMessage, context, keys.PublicKey) == -1
            && recovered is null, $"{set}: invalid signed message");
        Require(engine.ml_verify_message(out recovered, signedMessage.AsSpan(0, 1), context, keys.PublicKey) == -1
            && recovered is null, $"{set}: truncated signed message");
        for (int i = 0; i < 8; i++)
        {
            engine.ml_sign(out _, message, context, keys.PrivateKey);
            engine.ml_sign_message(out _, message, context, keys.PrivateKey);
        }
        long start = GC.GetAllocatedBytesForCurrentThread();
        engine.ml_sign(out _, message, context, keys.PrivateKey);
        long detachedAllocation = GC.GetAllocatedBytesForCurrentThread() - start;
        start = GC.GetAllocatedBytesForCurrentThread();
        engine.ml_sign_message(out _, message, context, keys.PrivateKey);
        long combinedAllocation = GC.GetAllocatedBytesForCurrentThread() - start;
        Require(combinedAllocation <= detachedAllocation + message.Length + 128,
            $"{set}: signed-message path allocated a temporary signature");

        // Verification allocation must not scale with the caller's message length.
        byte[] large = new byte[1_048_576];
        byte[] emptySignature = algorithm.Sign(keys.PrivateKey, [], deterministic: true);
        byte[] largeSignature = algorithm.Sign(keys.PrivateKey, large, deterministic: true);
        for (int i = 0; i < 8; i++)
        {
            algorithm.Verify(keys.PublicKey, [], emptySignature);
            algorithm.Verify(keys.PublicKey, large, largeSignature);
        }
        long before = GC.GetAllocatedBytesForCurrentThread();
        Require(algorithm.Verify(keys.PublicKey, [], emptySignature), "Empty message verification");
        long emptyAllocation = GC.GetAllocatedBytesForCurrentThread() - before;
        before = GC.GetAllocatedBytesForCurrentThread();
        Require(algorithm.Verify(keys.PublicKey, large, largeSignature), "Large message verification");
        long largeAllocation = GC.GetAllocatedBytesForCurrentThread() - before;
        Require(largeAllocation <= emptyAllocation + 4096, $"{set}: verification copied the message");
    }

    Span<byte> digest = stackalloc byte[64];
    foreach (int length in new[] { 0, 1, 1023, 1024, 1025, 4097 })
    {
        byte[] input = Enumerable.Range(0, length).Select(i => (byte)i).ToArray();
        foreach (var hash in new[] { PreHashFunction.SHA3_224, PreHashFunction.SHA3_256,
            PreHashFunction.SHA3_384, PreHashFunction.SHA3_512 })
        {
            using DZen.Security.Cryptography.SHA3 reference = hash switch
            {
                PreHashFunction.SHA3_224 => new DZen.Security.Cryptography.SHA3224Managed(),
                PreHashFunction.SHA3_256 => new DZen.Security.Cryptography.SHA3256Managed(),
                PreHashFunction.SHA3_384 => new DZen.Security.Cryptography.SHA3384Managed(),
                _ => new DZen.Security.Cryptography.SHA3512Managed()
            };
            byte[] expected = reference.ComputeHash(input);
            int written = PreHashUtility.GetPHm(hash, Padded(input).AsSpan(7, length), digest, out _);
            Require(digest[..written].SequenceEqual(expected), $"{hash}: chunked span prehash length {length}");
        }
    }
    Console.WriteLine("Stack/sliced inputs, prehash chunk boundaries, and message-copy allocation regression checks passed.");
}

static void PreHashBufferTests()
{
    // OpenSSL 4.1.0 dgst -sha224/-sha512-224/-sha512-256, input byte i = (i * 13) mod 256.
    (int Length, string Sha224, string Sha512_224, string Sha512_256)[] cases = [
        (0, "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f", "6ed0dd02806fa89e25de060c19d3ac86cabb87d6a0ddd05c333b84f4", "c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a"),
        (55, "544570ce9ab70fec872189599fde8fcb8d7044ceeb997e1964f05e31", "70e947289fd4d7a869d63f84c64957cddaf65174bff7f02201814cf8", "15b6d0067590ac3928e15655973a5ea693cb499aff86e48fce75bfa4ab20c797"),
        (56, "440cee867b54428e04b5d442a535f522e9452b82fe95196035a610b7", "8456285477f2e0556855b527e21d6d31fd852d485673e0954f9f779a", "2c50cd3e3658728c91f7e221d1b7a00012cc581b3fb7d75f02ab505cac413e9e"),
        (63, "1ecd521abaeedc785ebed5225a0a7af0cbd200f58243a7812f1df089", "6b98f0314f36e53c5760d119734ec734b8c57d102db02ee859879a20", "4682c53b7ab8c50cb17a4a947077796091c5c8220966e8129de832c07a707764"),
        (64, "93bbeaf7edae0d42116a81f22b877e678f73c2f2d017257c4c17ae60", "f7563f89c66f6ea48b3b314863c0d00720dae785704c482a34828fd2", "766a8a0ca60fd5eb635b52b0a65ae60bc16ae46b6d30762f34c87a0b3c58f092"),
        (65, "2fa98f5fa62bb9ef2207dcdc8e856f56d0b24cc50866cd72df079248", "5ffacef47fcdf204dc63d789ef272279e6d629305472c33e891d742d", "b38a4eb680707468f329de9039b40a7bf362b6a9d3901ac954d1784bc9cf952e"),
        (111, "34dca43f4da27a2313a8dd4878e47292bf976eaab0e6fbf61226eb22", "64c334db73fc43ebfdbc45992afc77fc5225de94f0b4c9ccdc5b7ddc", "a2c387695821e845f99733152bb930a5af4ca723f29d5bb9cc9f3897a0fb4a9a"),
        (112, "250350184600c884c871d4ab6b0c576948d1e534f045ef71cda77ab8", "1bc88c8ab3de8c8d5a8916ff538b2a70cd16c09bbd4b94ed91276418", "5322a63f998e7552e338fb4fc51f6641a4127029e02dbd922192e6916c1657d6"),
        (127, "14684d7bc4b3faba86873bb147943a15fdad00740b4c58584d1b1f4c", "2ac9bb95abb0c6d5733ae976d654f07b6ef8bd66d65e7e85cccf490a", "9b176b3c712f001d3441ad5aed988e406ce5df49899d32280d0251f419fe464b"),
        (128, "077efc64e75c72b48be7a51524b0afcdfdc9afd38babc5092d78eb0d", "cc20cd56fd5e9f125c0ee07ff976bedfe2a2bf25a7f42cb39ee53a83", "528ed5ca2c34a38412cb3feccd4a637029a6ab20e5c98685374756573f8f3494"),
        (129, "b0fd5a39ddbae2406798732d3ff94767beb583853f6eb717f700797d", "8135232f6d2cb8786f0d26d6d464fb60cf8e2086c0bf401a1ea39bae", "64cb07d1586cb2fe71c117f72c3dee730726ae97a1f28499a12a245f3bfbb7c5"),
        (1_048_576, "4c56f5bcdd8efde5b21915e63a65f4d45130451ef02b3c0922feb651", "6f58426f5d6158d91de1232b8cbcad3197578be90bfdb8101bd2ecfd", "d3dad27dfcd1ee0e647b1dcbb385873534ed1960dab319afac1d1ded3bb76d88")
    ];
    PreHashFunction[] truncated = [PreHashFunction.SHA224, PreHashFunction.SHA512_224, PreHashFunction.SHA512_256];
    Span<byte> destination = stackalloc byte[80];
    foreach (var test in cases)
    {
        byte[] input = new byte[test.Length + 13];
        for (int i = 0; i < test.Length; i++) input[5 + i] = (byte)(i * 13);
        string[] hashes = [test.Sha224, test.Sha512_224, test.Sha512_256];
        for (int i = 0; i < truncated.Length; i++)
        {
            destination.Fill(0xA5);
            int written = PreHashUtility.GetPHm(truncated[i], input.AsSpan(5, test.Length), destination.Slice(7, 64), out _);
            Require(destination.Slice(7, written).SequenceEqual(Convert.FromHexString(hashes[i])),
                $"{truncated[i]}: independent digest at length {test.Length}");
            Require(destination[..7].IndexOfAnyExcept((byte)0xA5) < 0
                && destination[(7 + written)..].IndexOfAnyExcept((byte)0xA5) < 0, "Prehash destination bounds");
        }
    }

    foreach (var hash in Enum.GetValues<PreHashFunction>())
    {
        int written = PreHashUtility.GetPHm(hash, "destination validation"u8, destination, out _);
        destination.Fill(0xA5);
        bool rejected = false;
        try { PreHashUtility.GetPHm(hash, [], destination[..(written - 1)], out _); }
        catch (ArgumentException) { rejected = true; }
        Require(rejected && destination.IndexOfAnyExcept((byte)0xA5) < 0, $"{hash}: short destination");
    }

    byte[] large = new byte[1_048_576];
    foreach (var hash in truncated)
    {
        for (int i = 0; i < 8; i++) PreHashUtility.GetPHm(hash, large, destination, out _);
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 8; i++) PreHashUtility.GetPHm(hash, large, destination, out _);
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Require(allocated == 0, $"{hash}: unexpected hashing allocation ({allocated} bytes)");
    }
    Console.WriteLine("Truncated SHA2 padding vectors, destination bounds, and zero-allocation checks passed.");
}

static void RunVectors(string mode, string? directory = null)
{
    string root = Path.Combine(AppContext.BaseDirectory, "Vectors", directory ?? mode);
    using var prompt = JsonDocument.Parse(File.ReadAllText(Path.Combine(root, "prompt.json")));
    using var expected = JsonDocument.Parse(File.ReadAllText(Path.Combine(root, "expectedResults.json")));
    var results = expected.RootElement.GetProperty("testGroups").EnumerateArray()
        .SelectMany(g => g.GetProperty("tests").EnumerateArray())
        .ToDictionary(t => t.GetProperty("tcId").GetInt32());
    int passed = 0, unsupported = 0;
    foreach (var group in prompt.RootElement.GetProperty("testGroups").EnumerateArray())
    {
        var engine = Engine(Text(group, "parameterSet"), Flag(group, "deterministic"));
        foreach (var test in group.GetProperty("tests").EnumerateArray())
        {
            int id = test.GetProperty("tcId").GetInt32();
            var result = results[id];
            string desc = $"{mode} group {group.GetProperty("tgId").GetInt32()} case {id}";
            byte[] message = Bytes(test, "message"), ctx = Bytes(test, "context");
            bool external = Text(group, "signatureInterface") == "external";
            bool prehash = Text(group, "preHash") == "preHash";
            bool externalMu = Flag(group, "externalMu");
            string hashName = Text(test, "hashAlg");
            if (mode == "keyGen")
            {
                Require(engine.ml_keygen(out var pk, out var sk, Bytes(test, "seed")), desc);
                Require(pk.AsSpan().SequenceEqual(Bytes(result, "pk")) && sk.AsSpan().SequenceEqual(Bytes(result, "sk")), desc);
            }
            else if (mode == "sigGen")
            {
                byte[] rnd = Flag(group, "deterministic") ? new byte[32] : Bytes(test, "rnd");
                byte[] sk = Bytes(test, "sk"), signature;
                if (Text(group, "keyFormat") == "seed")
                    Require(engine.ml_keygen(out _, out sk, Bytes(test, "seed")), desc);
                if (prehash) signature = engine.hash_ml_sign(sk, message, ctx, Hash(hashName), rnd);
                else if (external) engine.ml_sign(out signature, message, ctx, sk, rnd);
                else if (externalMu) engine.ml_sign_internal(out signature, Bytes(test, "mu"), rnd, sk);
                else engine.ml_sign_internal(out signature, message, Array.Empty<byte>(), rnd, sk);
                Require(signature.AsSpan().SequenceEqual(Bytes(result, "signature")), desc);
            }
            else
            {
                byte[] pk = Bytes(test, "pk");
                if (pk.Length == 0) pk = Bytes(group, "pk");
                byte[] sig = Bytes(test, "signature");
                bool valid = prehash ? engine.hash_ml_verify(message, sig, ctx, Hash(hashName), pk)
                    : external ? engine.ml_verify(sig, message, ctx, pk) == 0
                    : externalMu ? engine.ml_verify_internal(sig, Bytes(test, "mu"), pk) == 0
                    : engine.ml_verify_internal(sig, message, Array.Empty<byte>(), pk) == 0;
                Require(valid == result.GetProperty("testPassed").GetBoolean(), desc);
            }
            passed++;
        }
    }
    Console.WriteLine($"{directory ?? mode}: {passed} passed; {unsupported} unsupported prehash cases");
}

static bool HasFlag(JsonElement test, string flag) =>
    test.TryGetProperty("flags", out var flags) &&
    flags.EnumerateArray().Any(value => value.GetString() == flag);

static string NormalizePem(string path, string directory)
{
    string normalized = string.Join(Environment.NewLine,
        File.ReadAllLines(path).Select(line => line.Trim())) + Environment.NewLine;
    string output = Path.Combine(directory, Path.GetFileName(path));
    File.WriteAllText(output, normalized, System.Text.Encoding.ASCII);
    return output;
}

static string RunOpenSsl(string executable, string[] arguments)
{
    var startInfo = new ProcessStartInfo(executable) {
        RedirectStandardOutput = true,
        RedirectStandardError = true,
        UseShellExecute = false
    };
    foreach (string argument in arguments)
        startInfo.ArgumentList.Add(argument);
    using var process = Process.Start(startInfo) ?? throw new Exception("Could not start OpenSSL.");
    string output = process.StandardOutput.ReadToEnd();
    string error = process.StandardError.ReadToEnd();
    process.WaitForExit();
    Require(process.ExitCode == 0,
        $"OpenSSL failed ({string.Join(" ", arguments)}): {error}");
    return output;
}

static void RunWycheproof(string kind, MlDsaParameterSet set)
{
    string setName = set switch
    {
        MlDsaParameterSet.MlDsa44 => "44",
        MlDsaParameterSet.MlDsa65 => "65",
        _ => "87"
    };
    string path = Path.Combine(AppContext.BaseDirectory, "Vectors", "wycheproof",
        $"mldsa_{setName}_{kind}_test.json");
    using var corpus = JsonDocument.Parse(File.ReadAllText(path));
    var m = new MlDsa(set);
    var engine = Engine($"ML-DSA-{setName}", false);
    int passed = 0;

    foreach (var group in corpus.RootElement.GetProperty("testGroups").EnumerateArray())
    foreach (var test in group.GetProperty("tests").EnumerateArray())
    {
        string description = $"Wycheproof ML-DSA-{setName} {kind} case {test.GetProperty("tcId").GetInt32()}";
        bool expected = Text(test, "result") == "valid";
        byte[] context = Bytes(test, "ctx");

        if (kind == "verify")
        {
            bool actual;
            try
            {
                actual = m.Verify(Bytes(group, "publicKey"), Bytes(test, "msg"),
                    Bytes(test, "sig"), context);
            }
            catch (ArgumentException) when (context.Length > 255)
            {
                actual = false;
            }
            Require(actual == expected, description);
            passed++;
            continue;
        }

        byte[] privateKey;
        if (kind == "sign_seed")
        {
            byte[] seed = Bytes(group, "privateSeed");
            if (seed.Length != MlDsa.SeedSize)
            {
                Require(!expected, description);
                try { m.GenerateKeyPairFromSeed(seed); throw new Exception($"{description}: invalid seed accepted"); }
                catch (ArgumentException) { }
                passed++;
                continue;
            }
            var pair = m.GenerateKeyPairFromSeed(seed);
            Require(pair.PublicKey.AsSpan().SequenceEqual(Bytes(group, "publicKey")), description + ": derived public key");
            privateKey = pair.PrivateKey;
        }
        else
        {
            privateKey = Bytes(group, "privateKey");
        }

        if (context.Length > 255)
        {
            Require(!expected, description);
            try { m.Sign(privateKey, Bytes(test, "msg"), context); throw new Exception($"{description}: invalid context accepted"); }
            catch (ArgumentException) { }
            passed++;
            continue;
        }

        if (privateKey.Length != m.PrivateKeySize)
        {
            Require(!expected, description);
            try { m.Sign(privateKey, Bytes(test, "msg"), context); throw new Exception($"{description}: invalid key accepted"); }
            catch (ArgumentException) { }
            passed++;
            continue;
        }

        if (!expected && HasFlag(test, "InvalidPrivateKey"))
        {
            try
            {
                m.Sign(privateKey, Bytes(test, "msg"), context);
                throw new Exception($"{description}: non-canonical private key accepted");
            }
            catch (ArgumentException ex) when (ex.Message.Contains(
                "non-canonical eta coefficients", StringComparison.OrdinalIgnoreCase))
            {
                passed++;
                continue;
            }
        }

        byte[] randomness = Bytes(test, "rnd");
        if (randomness.Length == 0) randomness = new byte[32];
        byte[] signature;
        if (!test.TryGetProperty("msg", out var messageElement))
            engine.ml_sign_internal(out signature, Bytes(test, "mu"), randomness, privateKey);
        else
            engine.ml_sign(out signature, Bytes(test, "msg"), context, privateKey, randomness);

        Require(expected, description + ": unexpected invalid signing vector");
        Require(signature.AsSpan().SequenceEqual(Bytes(test, "sig")), description + ": generated signature");
        bool verified = !test.TryGetProperty("msg", out _)
            ? engine.ml_verify_internal(signature, Bytes(test, "mu"), Bytes(group, "publicKey")) == 0
            : m.Verify(Bytes(group, "publicKey"), Bytes(test, "msg"), signature, context);
        Require(verified, description + ": generated signature verification");
        passed++;
    }

    Console.WriteLine($"Wycheproof ML-DSA-{setName} {kind}: {passed} passed.");
}

static string CctvAccumulatedExpected(MlDsaParameterSet set, int iterations) => (set, iterations) switch
{
    (MlDsaParameterSet.MlDsa44, 100) => "d51148e1f9f4fa1a723a6cf42e25f2a99eb5c1b378b3d2dbbd561b1203beeae4",
    (MlDsaParameterSet.MlDsa65, 100) => "8358a1843220194417cadbc2651295cd8fc65125b5a5c1a239a16dc8b57ca199",
    (MlDsaParameterSet.MlDsa87, 100) => "8c3ad714777622b8f21ce31bb35f71394f23bc0fcf3c78ace5d608990f3b061b",
    (MlDsaParameterSet.MlDsa44, 10_000) => "e7fd21f6a59bcba60d65adc44404bb29a7c00e5d8d3ec06a732c00a306a7d143",
    (MlDsaParameterSet.MlDsa65, 10_000) => "5ff5e196f0b830c3b10a9eb5358e7c98a3a20136cb677f3ae3b90175c3ace329",
    (MlDsaParameterSet.MlDsa87, 10_000) => "80a8cf39317f7d0be0e24972c51ac152bd2a3e09bc0c32ce29dd82c4e7385e60",
    (MlDsaParameterSet.MlDsa44, 60_000_000) => "080b48049257f5cd30dee17d6aa393d6c42fe52a29099df84a460ebaf4b02330",
    (MlDsaParameterSet.MlDsa65, 60_000_000) => "0af0165db2b180f7a83dbecad1ccb758b9c2d834b7f801fc49dd572a9d4b1e83",
    (MlDsaParameterSet.MlDsa87, 60_000_000) => "011166e9d5032c9bdc5c9bbb5dbb6c86df1c3d9bf3570b65ebae942dd9830057",
    _ => throw new ArgumentOutOfRangeException(nameof(iterations), "No published CCTV digest for this iteration count.")
};

static void CctvAccumulatedTests(int iterations, MlDsaImplementation implementation = MlDsaImplementation.Auto)
{
    string? openSsl = Environment.GetEnvironmentVariable("MLDSA_OPENSSL_REFERENCE");
    string? tempDirectory = null;
    if (openSsl is not null && iterations == 100)
        tempDirectory = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"mldsa-cctv-{Guid.NewGuid():N}")).FullName;

    foreach (var set in Enum.GetValues<MlDsaParameterSet>())
    {
        using var source = new Shake128();
        using var accumulator = new Shake128();
        using var cctvBytes = tempDirectory is null ? null : new MemoryStream();
        var m = implementation == MlDsaImplementation.Auto
            ? new MlDsa(set)
            : new MlDsa(set, implementation);
        var timer = Stopwatch.StartNew();
        for (int i = 0; i < iterations; i++)
        {
            byte[] seed = new byte[MlDsa.SeedSize];
            source.Squeeze(seed);
            var (publicKey, privateKey) = m.GenerateKeyPairFromSeed(seed);
            byte[] signature = m.Sign(privateKey, ReadOnlySpan<byte>.Empty, deterministic: true);
            Require(m.Verify(publicKey, ReadOnlySpan<byte>.Empty, signature),
                $"{set}: CCTV accumulated signature {i}");
            accumulator.AppendData(publicKey);
            accumulator.AppendData(signature);
            cctvBytes?.Write(publicKey);
            cctvBytes?.Write(signature);

            if ((i + 1) % 10_000 == 0)
                Console.WriteLine($"{set}: CCTV {i + 1:N0}/{iterations:N0} iterations ({timer.Elapsed}).");
        }
        byte[] digest = new byte[32];
        accumulator.Squeeze(digest);
        string expected = CctvAccumulatedExpected(set, iterations);
        Require(Convert.ToHexString(digest).Equals(expected, StringComparison.OrdinalIgnoreCase),
            $"{set}: CCTV {iterations:N0}-iteration accumulated vector");

        if (cctvBytes is not null)
        {
            string inputPath = Path.Combine(tempDirectory!, $"{set}.bin");
            File.WriteAllBytes(inputPath, cctvBytes.ToArray());
            string result = RunOpenSsl(openSsl!, new[] {
                "dgst", "-shake128", "-xoflen", "32", "-hex", inputPath
            });
            string actual = result[(result.LastIndexOf('=') + 1)..].Trim();
            Require(actual.Equals(expected, StringComparison.OrdinalIgnoreCase),
                $"{set}: OpenSSL CCTV accumulated digest mismatch");
        }
    }
    if (tempDirectory is not null)
        Directory.Delete(tempDirectory, recursive: true);
    Console.WriteLine(openSsl is not null && iterations == 100
        ? $"C2SP/CCTV accumulated vectors: {iterations:N0} iterations per parameter set passed; OpenSSL SHAKE128 digest cross-check passed."
        : $"C2SP/CCTV accumulated vectors: {iterations:N0} iterations per parameter set passed.");
}

static void AppendCctvInteger(Shake128 hash, byte[] buffer, ref int length, int value)
{
    if (buffer.Length - length < 16)
    {
        hash.AppendData(buffer.AsSpan(0, length));
        length = 0;
    }
    if (!Utf8Formatter.TryFormat(value, buffer.AsSpan(length), out int written))
        throw new InvalidOperationException("CCTV integer formatting buffer is too small.");
    length += written;
    buffer[length++] = (byte)'\n';
}

static void CctvFieldOperationTests()
{
    const int q = 8_380_417;
    const string expected = "f930663417278156ab05d940294a77210a809c924d8ab63ec72f4526247602c7";
    var mlDsa44 = Engine("ML-DSA-44", deterministic: true);
    var mlDsa65 = Engine("ML-DSA-65", deterministic: true);
    var roundingEngines = new[] { mlDsa44, mlDsa65 };
    using var hash = new Shake128();
    byte[] buffer = new byte[4096];
    int buffered = 0;

    for (int value = 0; value < q; value++)
    {
        int centered = value <= q / 2 ? value : value - q;
        AppendCctvInteger(hash, buffer, ref buffered, centered);
        AppendCctvInteger(hash, buffer, ref buffered, Math.Abs(centered));

        int roundedHigh = mlDsa44.power2round(out int roundedLow, value);
        AppendCctvInteger(hash, buffer, ref buffered, roundedHigh);
        AppendCctvInteger(hash, buffer, ref buffered, roundedLow < 0 ? roundedLow + q : roundedLow);

        foreach (var engine in roundingEngines)
        {
            int high = engine.decompose(out int low, value);
            Require(engine.use_hint(value, 0) == high, $"CCTV use_hint(0, {value})");
            AppendCctvInteger(hash, buffer, ref buffered, high);
            AppendCctvInteger(hash, buffer, ref buffered, engine.use_hint(value, 1));
            AppendCctvInteger(hash, buffer, ref buffered, low);
            AppendCctvInteger(hash, buffer, ref buffered, Math.Abs(low));
        }

        if ((value + 1) % 1_000_000 == 0)
            Console.WriteLine($"C2SP/CCTV field operations: {value + 1:N0}/{q:N0} coefficients.");
    }
    if (buffered > 0)
        hash.AppendData(buffer.AsSpan(0, buffered));

    byte[] digest = new byte[32];
    hash.Squeeze(digest);
    Require(Convert.ToHexString(digest).Equals(expected, StringComparison.OrdinalIgnoreCase),
        "C2SP/CCTV exhaustive field-operation vector");
    Console.WriteLine($"C2SP/CCTV exhaustive field-operation vector: {q:N0} coefficients passed.");
}

static byte[] Pem(int number)
{
    string pem = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Vectors", "rfc9881", $"{number:D2}.pem"));
    var fields = PemEncoding.Find(pem);
    return Convert.FromBase64String(pem[fields.Base64Data]);
}

static byte[] PemExpandedPrivateKey(int number)
{
    var key = new AsnReader(Pem(number), AsnEncodingRules.DER).ReadSequence();
    key.ReadInteger();
    key.ReadEncodedValue();
    return new AsnReader(key.ReadOctetString(), AsnEncodingRules.DER).ReadOctetString();
}

static byte[] PemPublicKey(int number)
{
    var key = new AsnReader(Pem(number), AsnEncodingRules.DER).ReadSequence();
    key.ReadEncodedValue();
    return key.ReadBitString(out _);
}

static void RfcTests()
{
    foreach (var (set, index) in new[] {
        (MlDsaParameterSet.MlDsa44, 0), (MlDsaParameterSet.MlDsa65, 1),
        (MlDsaParameterSet.MlDsa87, 2) })
    {
        var m = new MlDsa(set);
        var seedReader = new AsnReader(Pem(1 + index * 3), AsnEncodingRules.DER).ReadSequence();
        seedReader.ReadInteger();
        seedReader.ReadEncodedValue();
        var inner = new AsnReader(seedReader.ReadOctetString(), AsnEncodingRules.DER);
        byte[] seed = inner.ReadOctetString(new Asn1Tag(TagClass.ContextSpecific, 0));
        var (pk, sk) = m.GenerateKeyPairFromSeed(seed);

        var expandedReader = new AsnReader(Pem(2 + index * 3), AsnEncodingRules.DER).ReadSequence();
        expandedReader.ReadInteger();
        expandedReader.ReadEncodedValue();
        byte[] expanded = new AsnReader(expandedReader.ReadOctetString(), AsnEncodingRules.DER).ReadOctetString();
        Require(sk.AsSpan().SequenceEqual(expanded), $"{set}: RFC expanded private key");
        var combinedReader = new AsnReader(Pem(3 + index * 3), AsnEncodingRules.DER).ReadSequence();
        combinedReader.ReadInteger();
        combinedReader.ReadEncodedValue();
        var combined = new AsnReader(combinedReader.ReadOctetString(), AsnEncodingRules.DER).ReadSequence();
        Require(seed.AsSpan().SequenceEqual(combined.ReadOctetString()), $"{set}: RFC combined seed");
        Require(sk.AsSpan().SequenceEqual(combined.ReadOctetString()), $"{set}: RFC combined expanded key");
        var pubReader = new AsnReader(Pem(10 + index), AsnEncodingRules.DER).ReadSequence();
        pubReader.ReadEncodedValue();
        Require(pk.AsSpan().SequenceEqual(pubReader.ReadBitString(out _)), $"{set}: RFC public key");

        var certificate = new AsnReader(Pem(13 + index), AsnEncodingRules.DER).ReadSequence();
        byte[] tbs = certificate.ReadEncodedValue().ToArray();
        certificate.ReadEncodedValue();
        byte[] signature = certificate.ReadBitString(out _);
        Require(m.Verify(pk, tbs, signature), $"{set}: RFC certificate signature");

    }
    var reference = new MlDsa(MlDsaParameterSet.MlDsa44);
    byte[] seed44 = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
    var expected = reference.GenerateKeyPairFromSeed(seed44);
    var bothReader = new AsnReader(Pem(16), AsnEncodingRules.DER).ReadSequence();
    bothReader.ReadInteger();
    bothReader.ReadEncodedValue();
    var both = new AsnReader(bothReader.ReadOctetString(), AsnEncodingRules.DER).ReadSequence();
    Require(seed44.AsSpan().SequenceEqual(both.ReadOctetString()), "RFC inconsistent both-format seed");
    Require(!expected.PrivateKey.AsSpan().SequenceEqual(both.ReadOctetString()), "RFC inconsistent both-format key");
    for (int number = 17; number <= 18; number++)
    {
        var badReader = new AsnReader(Pem(number), AsnEncodingRules.DER).ReadSequence();
        badReader.ReadInteger();
        badReader.ReadEncodedValue();
        byte[] expanded = new AsnReader(badReader.ReadOctetString(), AsnEncodingRules.DER).ReadOctetString();
        Require(expanded.Length == reference.PrivateKeySize, $"RFC inconsistent expanded key {number}: key size");
        Require(!expanded.AsSpan().SequenceEqual(expected.PrivateKey),
            $"RFC inconsistent expanded key {number}: expected non-matching expanded key");
    }
    Console.WriteLine("RFC 9881: 18 key and certificate examples checked.");
}

if (args.Length != 0)
{
    switch (args[0])
    {
        case "--allocation-profile":
            AllocationProfile();
            break;
        case "--prehash-allocation-profile":
            PreHashAllocationProfile();
            break;
        case "--span-self-test":
            SpanInputTests();
            PreHashBufferTests();
            break;
        case "--simd-self-test":
            TestLibraryOptimization();
            PolynomialKernelTests();
            ImplementationEquivalenceTests();
            AutoFallbackTests();
            SecretScratchCleanupTests();
            PrivateKeyValidationTests();
            PreHashPolicyTests();
            VerifyHashContextErrorTests();
            break;
        case "--auto-fallback-child":
            AutoFallbackChildTests();
            break;
        case "--cctv-100":
            CctvAccumulatedTests(100);
            break;
        case "--cctv-10000":
            CctvAccumulatedTests(10_000);
            break;
        case "--cctv-10000-scalar":
            CctvAccumulatedTests(10_000, MlDsaImplementation.Scalar);
            break;
        case "--cctv-60000000":
            CctvAccumulatedTests(60_000_000);
            break;
        case "--cctv-field-ops":
            CctvFieldOperationTests();
            break;
        default:
            throw new ArgumentException($"Unknown test option: {args[0]}");
    }
    return;
}

TestLibraryOptimization();
PolynomialKernelTests();
ImplementationEquivalenceTests();
AutoFallbackTests();
SecretScratchCleanupTests();
PrivateKeyValidationTests();
PreHashPolicyTests();
VerifyHashContextErrorTests();
PublicApiTests();
SpanInputTests();
PreHashBufferTests();
Console.WriteLine("Public API checks passed.");
foreach (string mode in new[] { "keyGen", "sigGen", "sigVer" }) RunVectors(mode);
foreach (string mode in new[] { "keyGen", "sigGen", "sigVer" })
    RunVectors(mode, $"nist-ML-DSA-{mode}-FIPS204");
RunVectors("sigGen", "nist-ML-DSA-sigGen-FIPS204-tr1");
foreach (string mode in new[] { "keyGen", "sigGen", "sigVer" })
    RunVectors(mode, $"circl-ML-DSA-{mode}-FIPS204");
RfcTests();
CctvAccumulatedTests(100);
foreach (var set in Enum.GetValues<MlDsaParameterSet>())
{
    RunWycheproof("sign_seed", set);
    RunWycheproof("sign_noseed", set);
    RunWycheproof("verify", set);
}

string? rust = Environment.GetEnvironmentVariable("MLDSA_RUST_REFERENCE");
if (rust is not null)
{
    foreach (var set in Enum.GetValues<MlDsaParameterSet>())
    foreach (int ctxLength in new[] { 0, 1, 255 })
    {
        var m = new MlDsa(set);
        byte[] seed = Enumerable.Range(0, 32).Select(i => (byte)(i + ctxLength)).ToArray();
        byte[] context = Enumerable.Range(0, ctxLength).Select(i => (byte)i).ToArray();
        byte[] message = "Rust interoperability test"u8.ToArray();
        var (pk, sk) = m.GenerateKeyPairFromSeed(seed);
        byte[] sig = m.Sign(sk, message, context);
        var request = new {
            set = set.ToString()[^2..], seed = Convert.ToHexString(seed),
            message = Convert.ToHexString(message), context = Convert.ToHexString(context),
            signature = Convert.ToHexString(sig)
        };
        using var process = Process.Start(new ProcessStartInfo(rust) {
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            UseShellExecute = false
        })!;
        process.StandardInput.Write(JsonSerializer.Serialize(request));
        process.StandardInput.Close();
        string output = process.StandardOutput.ReadToEnd();
        string error = process.StandardError.ReadToEnd();
        process.WaitForExit();
        Require(process.ExitCode == 0, $"Rust reference failed: {error}");
        using var result = JsonDocument.Parse(output);
        var r = result.RootElement;
        Require(r.GetProperty("verified").GetBoolean(), $"{set}: Rust rejected C# signature");
        Require(pk.AsSpan().SequenceEqual(Bytes(r, "publicKey")), $"{set}: public key mismatch");
        byte[] rustSig = Bytes(r, "signature");
        Require(m.Verify(pk, message, rustSig, context), $"{set}: C# rejected Rust signature");
        Require(m.Sign(sk, message, context, true).AsSpan().SequenceEqual(rustSig), $"{set}: deterministic signature mismatch");
    }
    Console.WriteLine("Rust interoperability: 9 cases passed.");
}
else Console.WriteLine("Rust interoperability not run: MLDSA_RUST_REFERENCE is not set.");

string? javaClasspath = Environment.GetEnvironmentVariable("MLDSA_JAVA_CLASSPATH");
if (javaClasspath is not null)
{
    foreach (var (set, privateNumber, publicNumber) in new[] {
        ("ML-DSA-44", 2, 10), ("ML-DSA-65", 5, 11), ("ML-DSA-87", 8, 12) })
    foreach (int ctxLength in new[] { 0, 1, 255 })
    {
        var m = new MlDsa(set switch {
            "ML-DSA-44" => MlDsaParameterSet.MlDsa44,
            "ML-DSA-65" => MlDsaParameterSet.MlDsa65,
            _ => MlDsaParameterSet.MlDsa87
        });
        byte[] context = Enumerable.Range(0, ctxLength).Select(i => (byte)i).ToArray();
        byte[] message = "Java interoperability test"u8.ToArray();
        byte[] csharpSignature = m.Sign(PemExpandedPrivateKey(privateNumber), message, context);
        var process = Process.Start(new ProcessStartInfo("java") {
            ArgumentList = {
                "-cp", javaClasspath, "Interop", set,
                Path.Combine(AppContext.BaseDirectory, "Vectors", "rfc9881", $"{privateNumber:D2}.pem"),
                Path.Combine(AppContext.BaseDirectory, "Vectors", "rfc9881", $"{publicNumber:D2}.pem"),
                Convert.ToHexString(message), Convert.ToHexString(context), Convert.ToHexString(csharpSignature)
            },
            RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false
        }) ?? throw new Exception("Could not start Java interop process.");
        string output = process.StandardOutput.ReadToEnd().Trim();
        string error = process.StandardError.ReadToEnd();
        process.WaitForExit();
        Require(process.ExitCode == 0, $"Java reference failed: {error}");
        Require(m.Verify(PemPublicKey(publicNumber), message, Convert.FromHexString(output), context),
            $"{set}: C# rejected Java signature");
    }
    Console.WriteLine("Java interoperability: 9 cases passed.");
}
else Console.WriteLine("Java interoperability not run: MLDSA_JAVA_CLASSPATH is not set.");

string? openSslReference = Environment.GetEnvironmentVariable("MLDSA_OPENSSL_REFERENCE");
if (openSslReference is not null)
{
    string tempDirectory = Directory.CreateDirectory(
        Path.Combine(Path.GetTempPath(), $"mldsa-openssl-{Guid.NewGuid():N}")).FullName;
    try
    {
        foreach (var (set, privateNumber, publicNumber) in new[] {
            (MlDsaParameterSet.MlDsa44, 2, 10), (MlDsaParameterSet.MlDsa65, 5, 11),
            (MlDsaParameterSet.MlDsa87, 8, 12) })
        foreach (int ctxLength in new[] { 0, 1, 255 })
        {
            var m = new MlDsa(set);
            byte[] context = Enumerable.Repeat((byte)'A', ctxLength).ToArray();
            byte[] message = "OpenSSL interoperability test"u8.ToArray();
            byte[] csharpSignature = m.Sign(PemExpandedPrivateKey(privateNumber), message, context);
            string privatePath = NormalizePem(
                Path.Combine(AppContext.BaseDirectory, "Vectors", "rfc9881", $"{privateNumber:D2}.pem"),
                tempDirectory);
            string publicPath = NormalizePem(
                Path.Combine(AppContext.BaseDirectory, "Vectors", "rfc9881", $"{publicNumber:D2}.pem"),
                tempDirectory);
            string messagePath = Path.Combine(tempDirectory, "message.bin");
            string csharpSignaturePath = Path.Combine(tempDirectory, "csharp-signature.bin");
            string openSslSignaturePath = Path.Combine(tempDirectory, "openssl-signature.bin");
            File.WriteAllBytes(messagePath, message);
            File.WriteAllBytes(csharpSignaturePath, csharpSignature);
            string[] contextOptions = ctxLength == 0
                ? Array.Empty<string>()
                : new[] { "-pkeyopt", $"context-string:{System.Text.Encoding.ASCII.GetString(context)}" };
            RunOpenSsl(openSslReference, new[] {
                "pkeyutl", "-verify", "-pubin", "-inkey", publicPath,
                "-sigfile", csharpSignaturePath, "-rawin", "-in", messagePath
            }.Concat(contextOptions).ToArray());
            RunOpenSsl(openSslReference, new[] {
                "pkeyutl", "-sign", "-inkey", privatePath, "-rawin",
                "-in", messagePath, "-out", openSslSignaturePath
            }.Concat(contextOptions).ToArray());
            Require(m.Verify(PemPublicKey(publicNumber), message,
                File.ReadAllBytes(openSslSignaturePath), context),
                $"{set}: C# rejected OpenSSL signature");
        }
    }
    finally
    {
        Directory.Delete(tempDirectory, recursive: true);
    }
    Console.WriteLine("OpenSSL CLI interoperability: 9 cases passed.");
}
else Console.WriteLine("OpenSSL CLI interoperability not run: MLDSA_OPENSSL_REFERENCE is not set.");

string? goReference = Environment.GetEnvironmentVariable("MLDSA_GO_REFERENCE");
if (goReference is not null)
{
    foreach (var set in Enum.GetValues<MlDsaParameterSet>())
    foreach (int ctxLength in new[] { 0, 1, 255 })
    {
        var m = new MlDsa(set);
        byte[] seed = Enumerable.Range(0, 32).Select(i => (byte)(i + ctxLength)).ToArray();
        byte[] context = Enumerable.Range(0, ctxLength).Select(i => (byte)i).ToArray();
        byte[] message = "Go interoperability test"u8.ToArray();
        var (pk, sk) = m.GenerateKeyPairFromSeed(seed);
        byte[] signature = m.Sign(sk, message, context);
        string setName = set switch
        {
            MlDsaParameterSet.MlDsa44 => "ML-DSA-44",
            MlDsaParameterSet.MlDsa65 => "ML-DSA-65",
            _ => "ML-DSA-87"
        };
        var request = new {
            set = setName, seed = Convert.ToHexString(seed),
            message = Convert.ToHexString(message), context = Convert.ToHexString(context),
            signature = Convert.ToHexString(signature)
        };
        using var process = Process.Start(new ProcessStartInfo(goReference) {
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            UseShellExecute = false
        }) ?? throw new Exception("Could not start Go interop process.");
        process.StandardInput.Write(JsonSerializer.Serialize(request));
        process.StandardInput.Close();
        string output = process.StandardOutput.ReadToEnd();
        string error = process.StandardError.ReadToEnd();
        process.WaitForExit();
        Require(process.ExitCode == 0, $"Go reference failed: {error}");
        using var result = JsonDocument.Parse(output);
        var response = result.RootElement;
        Require(response.GetProperty("verified").GetBoolean(), $"{set}: Go rejected C# signature");
        Require(pk.AsSpan().SequenceEqual(Bytes(response, "publicKey")), $"{set}: Go public key mismatch");
        byte[] goSignature = Bytes(response, "signature");
        Require(m.Verify(pk, message, goSignature, context), $"{set}: C# rejected Go signature");
        Require(m.Sign(sk, message, context, true).AsSpan().SequenceEqual(goSignature),
            $"{set}: deterministic signature mismatch");
    }
    Console.WriteLine("Go interoperability: 9 cases passed.");
}
else Console.WriteLine("Go interoperability not run: MLDSA_GO_REFERENCE is not set.");

string? cReference = Environment.GetEnvironmentVariable("MLDSA_C_REFERENCE");
if (cReference is not null)
{
    string tempDirectory = Directory.CreateDirectory(
        Path.Combine(Path.GetTempPath(), $"mldsa-c-{Guid.NewGuid():N}")).FullName;
    try
    {
        foreach (var (setName, set, privateNumber, publicNumber) in new[] {
            ("ML-DSA-44", MlDsaParameterSet.MlDsa44, 2, 10),
            ("ML-DSA-65", MlDsaParameterSet.MlDsa65, 5, 11),
            ("ML-DSA-87", MlDsaParameterSet.MlDsa87, 8, 12) })
        foreach (int ctxLength in new[] { 0, 1, 255 })
        {
            var m = new MlDsa(set);
            byte[] context = Enumerable.Range(0, ctxLength).Select(i => (byte)i).ToArray();
            byte[] message = "C interoperability test"u8.ToArray();
            byte[] csharpSignature = m.Sign(PemExpandedPrivateKey(privateNumber), message, context);
            string privatePath = NormalizePem(
                Path.Combine(AppContext.BaseDirectory, "Vectors", "rfc9881", $"{privateNumber:D2}.pem"),
                tempDirectory);
            string publicPath = NormalizePem(
                Path.Combine(AppContext.BaseDirectory, "Vectors", "rfc9881", $"{publicNumber:D2}.pem"),
                tempDirectory);
            using var process = Process.Start(new ProcessStartInfo(cReference) {
                ArgumentList = {
                    setName,
                    privatePath, publicPath,
                    Convert.ToHexString(message), Convert.ToHexString(context),
                    Convert.ToHexString(csharpSignature)
                },
                RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false
            }) ?? throw new Exception("Could not start C interop process.");
            string output = process.StandardOutput.ReadToEnd().Trim();
            string error = process.StandardError.ReadToEnd();
            process.WaitForExit();
            Require(process.ExitCode == 0, $"C reference failed: {error}");
            Require(m.Verify(PemPublicKey(publicNumber), message, Convert.FromHexString(output), context),
                $"{setName}: C# rejected C signature");
        }
        Console.WriteLine("OpenSSL C interoperability: 9 cases passed.");
    }
    finally
    {
        Directory.Delete(tempDirectory, recursive: true);
    }
}
else Console.WriteLine("C interoperability not run: MLDSA_C_REFERENCE is not set.");
