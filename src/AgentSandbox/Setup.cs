namespace AgentSandbox;

/// <summary>`agent-sandbox setup`, run once from an administrator terminal. Some folders only an
/// administrator may open to anyone: drive roots, C:\Users, and tool folders such as C:\Program
/// Files\nodejs that come with their own locked list. Setup opens them to the tools capability alone,
/// which only sandboxes carry: tool folders to read and run, the others only to see that they exist.</summary>
internal static class Setup
{
    public static int Run(TextWriter output)
    {
        if (!Elevation.IsElevated)
        {
            output.WriteLine("agent-sandbox setup changes folders that only an administrator may change.");
            output.WriteLine("Open a terminal as administrator and run agent-sandbox setup there, once.");
            return 1;
        }
        var toolsSid = Capabilities.Derive(Plan.ToolsCapabilityName);
        var grants = new Grants(Grants.DefaultStateFile);
        var path = Environment.GetEnvironmentVariable("PATH") ?? "";
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

        var planned = new List<Grant>();
        var tools = Plan.FindTools(Plan.DefaultTools, path)
            .Where(t => !Plan.IsUnder(t.Folder, windows) && !Grants.OpenToAllContainers(t.Folder, false))
            .ToList();
        planned.AddRange(tools.Select(t => t.Folder).Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(f => new Grant(f, toolsSid, Access.Read)));
        var lookups = DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady).Select(d => d.RootDirectory.FullName)
            .Append(Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile).TrimEnd('\\'))!)
            .Concat(Plan.Ancestors(tools.Select(t => t.Folder), toolsSid).Select(g => g.Path))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Where(d => !Grants.OpenToAllContainers(d, false));
        planned.AddRange(lookups.Select(d => new Grant(d, toolsSid, Access.Lookup)));

        int added = 0, failed = 0;
        foreach (var grant in planned)
        {
            string result;
            try
            {
                bool changed = grants.Add(grant);
                if (changed) added++;
                result = changed ? "opened" : "already";
            }
            catch (Exception e) when (e is UnauthorizedAccessException or IOException or System.ComponentModel.Win32Exception)
            {
                failed++;
                result = "FAILED";
            }
            output.WriteLine($"  {result,-8} {grant.Access.ToString().ToLowerInvariant(),-7} {Display.Path(grant.Path)}");
        }
        // Devices git opens. Windows 11 opens them to every container; Windows Server doesn't.
        foreach (var device in Device.All.Where(d => !d.OpenToAllContainers))
        {
            string result;
            try
            {
                bool changed = device.Add(toolsSid);
                grants.RecordDevice(device.Name, true);
                if (changed) added++;
                result = changed ? "opened" : "already";
            }
            catch (Exception e) when (e is UnauthorizedAccessException or System.ComponentModel.Win32Exception)
            {
                failed++;
                result = "FAILED";
            }
            output.WriteLine($"  {result,-8} {"device",-7} {device.Label}; Windows resets this at every restart: run setup again then");
        }
        output.WriteLine($"setup done: {added} entries added for the agent-sandbox tools capability ({toolsSid}).");
        if (failed > 0) output.WriteLine($"{failed} folders could not be opened; the lines marked FAILED name them.");
        output.WriteLine("agent-sandbox clean, run as administrator, takes them back.");
        return failed == 0 ? 0 : 1;
    }
}
