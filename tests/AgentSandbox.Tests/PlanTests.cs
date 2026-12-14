namespace AgentSandbox.Tests;

internal static class PlanTests
{
    private const string Home = @"C:\Users\avery";

    [Test]
    public static void Install_folder_is_the_parent_of_bin_cmd_and_scripts()
    {
        Assert.Equal(@"C:\Program Files\Git", Plan.InstallFolder(@"C:\Program Files\Git\cmd\git.exe", Home));
        Assert.Equal(@"C:\Tools\Python312", Plan.InstallFolder(@"C:\Tools\Python312\Scripts\pip.exe", Home));
        Assert.Equal(@"C:\Tools\Python312", Plan.InstallFolder(@"C:\Tools\Python312\python.exe", Home));
        Assert.Equal(@"C:\Program Files\nodejs", Plan.InstallFolder(@"C:\Program Files\nodejs\node.exe", Home));
    }

    [Test]
    public static void A_bin_folder_in_the_home_folder_is_not_widened()
    {
        Assert.Equal(Home + @"\.local\bin", Plan.InstallFolder(Home + @"\.local\bin\agent.exe", Home));
        Assert.Equal(Home + @"\.cargo\bin", Plan.InstallFolder(Home + @"\.cargo\bin\cargo.exe", Home));
        Assert.Equal(Home + @"\bin", Plan.InstallFolder(Home + @"\bin\tool.exe", Home));
    }

    [Test]
    public static void Keys_drives_and_the_home_folder_are_refused()
    {
        foreach (var path in new[] { @"C:\", @"D:\", Home, @"C:\Users", Home + @"\.ssh", Home + @"\.ssh\keys", Home + @"\.aws",
                     Home + @"\AppData", Home + @"\AppData\Local", Home + @"\AppData\Local\Google\Chrome", Home + @"\.claude" })
            Assert.Throws<UsageException>(() => Plan.Refuse(path, force: false, Home), $"refuses {path}");
    }

    [Test]
    public static void Project_folders_are_allowed_and_force_overrides()
    {
        foreach (var path in new[] { Home + @"\code\app", @"D:\work\app", Home + @"\AppData\Local\Temp\scratch" })
            Plan.Refuse(path, force: false, Home);
        Plan.Refuse(Home, force: true, Home);
    }

    [Test]
    public static void Secret_looking_variables_are_held_back()
    {
        foreach (var name in new[] { "GH_TOKEN", "GITHUB_TOKEN", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "AWS_SECRET_ACCESS_KEY",
                     "AWS_PROFILE", "DATABASE_PASSWORD", "NPM_AUTH", "SLACK_BOT_TOKEN", "AZURE_CLIENT_SECRET", "SSH_AUTH_SOCK",
                     "SIGNING_PRIVATE_KEY_PASSWORD", "MY_CREDENTIALS" })
            Assert.True(Plan.LooksSecret(name), $"{name} looks secret");
        foreach (var name in new[] { "PATH", "HOME", "USERNAME", "SESSIONNAME", "COMPUTERNAME", "LANG", "CLAUDE_CODE_SESSION_ID", "TERM" })
            Assert.True(!Plan.LooksSecret(name), $"{name} is ordinary");
    }

    [Test]
    public static void Container_names_are_stable_per_folder()
    {
        var a = Plan.ContainerNameFor(@"C:\Work\App");
        Assert.Equal(a, Plan.ContainerNameFor(@"c:\work\app\"), "case and a trailing slash don't matter");
        Assert.True(a != Plan.ContainerNameFor(@"C:\Work\App2"), "another folder gets another container");
        Assert.True(a.Length <= 64, "AppContainer names stop at 64 characters");
        Assert.True(a.StartsWith("agent-sandbox.", StringComparison.Ordinal), "the name says who made it");
    }

    [Test]
    public static void Ancestors_reach_the_drive()
    {
        Assert.Sequence([@"D:\a\b", @"D:\a", @"D:\"], Plan.Ancestors([@"D:\a\b\c"], "S-1-1-0").Select(g => g.Path));
        Assert.True(Plan.Ancestors([@"D:\a\b\c"], "S-1-1-0").All(g => g.Access == Access.Lookup), "parents only get lookup");
    }

    [Test]
    public static void Protected_paths_must_be_inside_the_project()
    {
        Assert.Equal(@"D:\app\.git\config", Plan.InProject(@"D:\app", ".git/config"));
        Assert.Throws<UsageException>(() => Plan.InProject(@"D:\app", @"..\other\.git\config"), "refuses a path outside");
        Assert.Throws<UsageException>(() => Plan.InProject(@"D:\app", "."), "refuses the project itself");
    }

    [Test]
    public static void Home_and_temp_move_into_the_container_folder()
    {
        var folders = Plan.HomeFolders(@"C:\U\AppData\Local\Packages\agent-sandbox.abc\AC", "agent-sandbox.abc");
        Assert.Equal(@"C:\U\AppData\Local\Packages\agent-sandbox.abc\AC\home", folders["USERPROFILE"]);
        Assert.Equal(folders["USERPROFILE"], folders["HOME"]);
        // Windows puts a container's temp folder at LOCALAPPDATA\Packages\<name>\AC\Temp, whatever TEMP says.
        Assert.Equal(Path.Combine(folders["LOCALAPPDATA"], @"Packages\agent-sandbox.abc\AC\Temp"), folders["TEMP"]);
        Assert.Equal(folders["TEMP"], folders["TMP"]);
    }

    [Test]
    public static void Resolve_uses_path_and_skips_app_aliases()
    {
        var dir = Scratch.NewFolder();
        try
        {
            var alias = Directory.CreateDirectory(Path.Combine(dir, @"Microsoft\WindowsApps")).FullName;
            var real = Directory.CreateDirectory(Path.Combine(dir, "real")).FullName;
            File.WriteAllText(Path.Combine(alias, "tool.exe"), "");
            File.WriteAllText(Path.Combine(real, "tool.cmd"), "");
            Assert.Equal(Path.Combine(real, "tool.cmd").ToLowerInvariant(), Plan.Resolve("tool", [alias, real])?.ToLowerInvariant(),
                "found in the second folder (PATHEXT may spell the extension in capitals)");
            Assert.Equal(null, Plan.Resolve("missing", [alias, real]));
        }
        finally
        {
            Scratch.Delete(dir);
        }
    }
}
