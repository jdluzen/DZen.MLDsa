using System.Diagnostics;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text.Json;
using DZen.MLDsa;

static void Require(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException(message);
}

Require(!typeof(MlDsa).Assembly.GetCustomAttributes<InternalsVisibleToAttribute>().Any(),
    "The released library must not grant friend-assembly access.");

foreach (var parameterSet in Enum.GetValues<MlDsaParameterSet>())
{
    var algorithm = new MlDsa(parameterSet);
    byte[] seed = Enumerable.Range(0, MlDsa.SeedSize).Select(i => (byte)(i + (int)parameterSet)).ToArray();
    byte[] message = "DZen.MLDsa package consumer test"u8.ToArray();
    byte[] context = [0, 1, 255];
    var keys = algorithm.GenerateKeyPairFromSeed(seed);
    Require(algorithm.ValidatePrivateKey(keys.PrivateKey), $"{parameterSet}: private-key validation");
    Require(algorithm.IsPreHashAllowed(MlDsaPreHash.Sha512), $"{parameterSet}: strong prehash policy check");
    Require(!algorithm.IsPreHashAllowed(MlDsaPreHash.Sha224), $"{parameterSet}: weak prehash policy check");
    Require(!algorithm.IsPreHashAllowed((MlDsaPreHash)int.MaxValue), $"{parameterSet}: undefined prehash policy check");

    byte[] signature = algorithm.Sign(keys.PrivateKey, message, context, deterministic: true);
    Require(algorithm.Verify(keys.PublicKey, message, signature, context), $"{parameterSet}: pure signature");

    byte[] prehashSignature = algorithm.SignPreHash(keys.PrivateKey, message, MlDsaPreHash.Sha512,
        context, deterministic: true);
    Require(algorithm.VerifyPreHash(keys.PublicKey, message, prehashSignature, MlDsaPreHash.Sha512,
        context), $"{parameterSet}: HashML-DSA signature");
}

Console.WriteLine("Clean package consumer checks passed for all parameter sets; no friend assemblies are present.");

string? rustReference = Environment.GetEnvironmentVariable("MLDSA_RUST_REFERENCE");
if (rustReference is not null)
{
    foreach (var parameterSet in Enum.GetValues<MlDsaParameterSet>())
    foreach (int contextLength in new[] { 0, 1, 255 })
    {
        var algorithm = new MlDsa(parameterSet);
        byte[] seed = Enumerable.Range(0, MlDsa.SeedSize).Select(i => (byte)(i + contextLength)).ToArray();
        byte[] message = "DZen.MLDsa package interoperability test"u8.ToArray();
        byte[] context = Enumerable.Range(0, contextLength).Select(i => (byte)i).ToArray();
        var (publicKey, privateKey) = algorithm.GenerateKeyPairFromSeed(seed);
        byte[] signature = algorithm.Sign(privateKey, message, context, deterministic: true);
        string set = parameterSet switch
        {
            MlDsaParameterSet.MlDsa44 => "44",
            MlDsaParameterSet.MlDsa65 => "65",
            MlDsaParameterSet.MlDsa87 => "87",
            _ => throw new ArgumentOutOfRangeException(nameof(parameterSet))
        };
        var request = new
        {
            set,
            seed = Convert.ToHexString(seed),
            message = Convert.ToHexString(message),
            context = Convert.ToHexString(context),
            signature = Convert.ToHexString(signature)
        };
        using var process = Process.Start(new ProcessStartInfo(rustReference)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        }) ?? throw new InvalidOperationException("Could not start Rust interop process.");
        process.StandardInput.Write(JsonSerializer.Serialize(request));
        process.StandardInput.Close();
        string output = process.StandardOutput.ReadToEnd();
        string error = process.StandardError.ReadToEnd();
        process.WaitForExit();
        Require(process.ExitCode == 0, $"Rust reference failed: {error}");
        using var result = JsonDocument.Parse(output);
        JsonElement response = result.RootElement;
        Require(response.GetProperty("verified").GetBoolean(), $"{parameterSet}: Rust rejected package signature");
        Require(publicKey.AsSpan().SequenceEqual(Convert.FromHexString(response.GetProperty("publicKey").GetString()!)),
            $"{parameterSet}: package public key mismatch");
        byte[] rustSignature = Convert.FromHexString(response.GetProperty("signature").GetString()!);
        Require(algorithm.Verify(publicKey, message, rustSignature, context),
            $"{parameterSet}: package rejected Rust signature");
        Require(signature.AsSpan().SequenceEqual(rustSignature),
            $"{parameterSet}: package/Rust deterministic signature mismatch");
    }

    Console.WriteLine("Package Rust interoperability passed for all parameter sets and context lengths.");
}
