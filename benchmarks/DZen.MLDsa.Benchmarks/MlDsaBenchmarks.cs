using BenchmarkDotNet.Attributes;
using DZen.MLDsa;
using PQnet;

namespace DZen.MLDsa.Benchmarks;

[MemoryDiagnoser]
[ShortRunJob]
public class MlDsaBenchmarks
{
    private MlDsa algorithm = null!;
    private byte[] seed = null!;
    private byte[] publicKey = null!;
    private byte[] privateKey = null!;
    private byte[] signature = null!;
    private byte[] message = null!;
    private byte[] context = null!;

    [Params(MlDsaParameterSet.MlDsa44, MlDsaParameterSet.MlDsa65, MlDsaParameterSet.MlDsa87)]
    public MlDsaParameterSet ParameterSet { get; set; }

    [ParamsSource(nameof(Implementations))]
    public MlDsaImplementation Implementation { get; set; }

    public IEnumerable<MlDsaImplementation> Implementations =>
        PolynomialKernels.GetSupportedImplementations().Prepend(MlDsaImplementation.Auto);

    [GlobalSetup]
    public void Setup()
    {
        algorithm = new MlDsa(ParameterSet, Implementation);
        seed = Enumerable.Range(0, MlDsa.SeedSize).Select(i => (byte)i).ToArray();
        message = Enumerable.Range(0, 1024).Select(i => (byte)i).ToArray();
        context = "benchmark"u8.ToArray();
        (publicKey, privateKey) = algorithm.GenerateKeyPairFromSeed(seed);
        signature = algorithm.Sign(privateKey, message, context, deterministic: true);
    }

    [Benchmark]
    public (byte[] PublicKey, byte[] PrivateKey) KeyGeneration() =>
        algorithm.GenerateKeyPairFromSeed(seed);

    [Benchmark]
    public byte[] DeterministicSigning() =>
        algorithm.Sign(privateKey, message, context, deterministic: true);

    [Benchmark]
    public bool Verification() =>
        algorithm.Verify(publicKey, message, signature, context);
}
