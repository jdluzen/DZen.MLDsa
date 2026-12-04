using BenchmarkDotNet.Attributes;
using PQnet;

namespace DZen.MLDsa.Benchmarks;

[MemoryDiagnoser]
[MediumRunJob]
[DisassemblyDiagnoser(maxDepth: 3)]
public class InverseNttBenchmarks
{
    private const int N = 256;
    private const int BatchSize = 8192;
    private readonly MlDsaBase algorithm = new MlDsa44(deterministic: true);
    private readonly int[] input = new int[N];
    private readonly int[][] current = new int[BatchSize][];
    private readonly int[][] cachedIndex = new int[BatchSize][];

    [GlobalSetup]
    public void Setup()
    {
        var random = new Random(0x4D4C4453);
        for (int i = 0; i < input.Length; i++)
            input[i] = random.Next(-8_380_417, 8_380_417);

        for (int i = 0; i < BatchSize; i++)
        {
            current[i] = new int[N];
            cachedIndex[i] = new int[N];
            Array.Copy(input, current[i], N);
            Array.Copy(input, cachedIndex[i], N);
            algorithm.invntt_tomont(current[i]);
            InvNttWithCachedIndex(cachedIndex[i]);
        }
        if (!current[0].AsSpan().SequenceEqual(cachedIndex[0]))
            throw new InvalidOperationException("Inverse NTT benchmark variants disagree.");
    }

    [IterationSetup(Target = nameof(CurrentLoop))]
    public void ResetCurrent()
    {
        foreach (int[] values in current)
            Array.Copy(input, values, N);
    }

    [IterationSetup(Target = nameof(CachedIndex))]
    public void ResetCachedIndex()
    {
        foreach (int[] values in cachedIndex)
            Array.Copy(input, values, N);
    }

    [Benchmark(Baseline = true, OperationsPerInvoke = BatchSize)]
    public void CurrentLoop()
    {
        foreach (int[] values in current)
            algorithm.invntt_tomont(values);
    }

    [Benchmark(OperationsPerInvoke = BatchSize)]
    public void CachedIndex()
    {
        foreach (int[] values in cachedIndex)
            InvNttWithCachedIndex(values);
    }

    private static void InvNttWithCachedIndex(int[] values)
    {
        uint start;
        uint len;
        uint j;
        uint k = N;
        for (len = 1; len < N; len <<= 1)
        {
            for (start = 0; start < N; start = j + len)
            {
                int zeta = -MlDsaBase.zetas[--k];
                for (j = start; j < start + len; ++j)
                {
                    uint second = j + len;
                    int t = values[j];
                    values[j] = t + values[second];
                    values[second] = t - values[second];
                    values[second] = MontgomeryReduce((long)zeta * values[second]);
                }
            }
        }

        for (j = 0; j < N; ++j)
            values[j] = MontgomeryReduce((long)MlDsaBase.f * values[j]);
    }

    private static int MontgomeryReduce(long value)
    {
        int t = (int)value * 58_728_449;
        return (int)((value - (long)t * 8_380_417) >> 32);
    }
}
