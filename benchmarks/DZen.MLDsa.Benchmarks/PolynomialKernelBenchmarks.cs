using BenchmarkDotNet.Attributes;
using DZen.MLDsa;
using PQnet;

namespace DZen.MLDsa.Benchmarks;

[MemoryDiagnoser]
[ShortRunJob]
public class PolynomialKernelBenchmarks
{
    private const int N = 256;
    private readonly int[] left = new int[N];
    private readonly int[] right = new int[N];
    private readonly int[] destination = new int[N];
    private readonly int[] reduction = new int[N];
    private readonly int[] conditionalAdd = new int[N];

    [ParamsSource(nameof(Implementations))]
    public MlDsaImplementation Implementation { get; set; }

    public IEnumerable<MlDsaImplementation> Implementations => PolynomialKernels.GetSupportedImplementations();

    [GlobalSetup]
    public void Setup()
    {
        var random = new Random(0x4D4C4453);
        for (int i = 0; i < N; i++)
        {
            left[i] = random.Next(-8_380_417, 8_380_418);
            right[i] = random.Next(-8_380_417, 8_380_418);
            reduction[i] = (int)random.NextInt64(-2_143_289_344L, 2_143_289_344L);
            conditionalAdd[i] = random.Next(-8_380_417, 8_380_418);
        }
    }

    [Benchmark]
    public void Add() => PolynomialKernels.Add(left, right, destination, Implementation);

    [Benchmark]
    public void Subtract() => PolynomialKernels.Subtract(left, right, destination, Implementation);

    [Benchmark]
    public void Reduce32() => PolynomialKernels.Reduce32(reduction, Implementation);

    [Benchmark]
    public void Caddq() => PolynomialKernels.Caddq(conditionalAdd, Implementation);
}
