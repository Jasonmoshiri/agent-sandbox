namespace AgentSandbox;

internal static class Paths
{
    /// <summary>A full path with 8.3 short names spelled out (TEMP often reads C:\Users\JOHNDO~1\...), so
    /// one folder always has one spelling: the container name and every comparison depend on it.</summary>
    public static unsafe string Full(string path)
    {
        var full = Path.GetFullPath(path);
        if (Path.GetPathRoot(full) != full) full = full.TrimEnd('\\');
        if (!full.Contains('~') || !Path.Exists(full)) return full;
        var buffer = new char[32768];
        fixed (char* b = buffer)
        {
            uint n = Native.GetLongPathName(full, b, (uint)buffer.Length);
            return n == 0 || n >= buffer.Length ? full : new string(b, 0, (int)n);
        }
    }
}
