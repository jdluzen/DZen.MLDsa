using BenchmarkDotNet.Running;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics.X86;

Console.WriteLine($"Runtime: {RuntimeInformation.FrameworkDescription}; OS: {RuntimeInformation.OSDescription}; architecture: {RuntimeInformation.ProcessArchitecture}");
Console.WriteLine($"SIMD support: SSE2={Sse2.IsSupported}, AVX2={Avx2.IsSupported}; CPU model is included in BenchmarkDotNet reports.");
BenchmarkSwitcher.FromAssembly(typeof(Program).Assembly).Run(args);
