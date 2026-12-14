using System.Diagnostics;
using System.Reflection;

namespace AgentSandbox.Tests;

[AttributeUsage(AttributeTargets.Method)]
internal sealed class TestAttribute : Attribute;

internal sealed class AssertionException(string message) : Exception(message);

internal static class Assert
{
    public static void True(bool condition, string what)
    {
        if (!condition) throw new AssertionException(what);
    }

    public static void Equal<T>(T expected, T actual, string? what = null)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new AssertionException($"{what ?? "values differ"}: expected <{expected}>, got <{actual}>");
    }

    public static void Sequence<T>(IEnumerable<T> expected, IEnumerable<T> actual, string? what = null)
    {
        var e = expected.ToList();
        var a = actual.ToList();
        if (!e.SequenceEqual(a))
            throw new AssertionException($"{what ?? "sequences differ"}: expected [{string.Join(", ", e)}], got [{string.Join(", ", a)}]");
    }

    public static TException Throws<TException>(Action action, string what) where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException e)
        {
            return e;
        }
        throw new AssertionException($"{what}: expected {typeof(TException).Name}, nothing was thrown");
    }
}

/// <summary>Runs every [Test] method in this assembly (no packages to download). An optional argument
/// filters by name.</summary>
internal static class Program
{
    private static int Main(string[] args)
    {
        var tests = typeof(Program).Assembly.GetTypes()
            .SelectMany(t => t.GetMethods(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic))
            .Where(m => m.GetCustomAttribute<TestAttribute>() is not null)
            .Where(m => args.Length == 0 || $"{m.DeclaringType!.Name}.{m.Name}".Contains(args[0], StringComparison.OrdinalIgnoreCase))
            .OrderBy(m => m.DeclaringType!.Name).ThenBy(m => m.Name)
            .ToList();
        int failed = 0;
        var clock = Stopwatch.StartNew();
        foreach (var test in tests)
        {
            var name = $"{test.DeclaringType!.Name}.{test.Name}";
            try
            {
                test.Invoke(null, null);
                Console.WriteLine($"  ok    {name}");
            }
            catch (TargetInvocationException e)
            {
                failed++;
                var inner = e.InnerException!;
                Console.WriteLine($"  FAIL  {name}: {(inner is AssertionException ? inner.Message : inner.ToString())}");
            }
        }
        Console.WriteLine($"{tests.Count - failed} passed, {failed} failed in {clock.Elapsed.TotalSeconds:0.0} s");
        return failed == 0 && tests.Count > 0 ? 0 : 1;
    }
}
