using System.Security.AccessControl;

namespace AgentSandbox.Tests;

/// <summary>Real access lists on scratch folders, for a capability SID only these tests use.</summary>
internal static class GrantsTests
{
    private static readonly string Sid = Capabilities.Derive("agentSandboxTestsOnly");

    private static string Sddl(string path) =>
        (Directory.Exists(path) ? (FileSystemSecurity)new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access)
            : new FileInfo(path).GetAccessControl(AccessControlSections.Access)).GetSecurityDescriptorSddlForm(AccessControlSections.Access)
        .Replace("D:AI(", "D:(", StringComparison.Ordinal); // Windows may add "auto-inherited" when a list is rewritten

    private static void With(Action<string, Grants> test)
    {
        var dir = Scratch.NewFolder();
        try
        {
            test(dir, new Grants(Path.Combine(dir, "state.json")));
        }
        finally
        {
            Scratch.Delete(dir);
        }
    }

    [Test]
    public static void Write_is_added_once_and_taken_back_exactly()
    {
        With((dir, grants) =>
        {
            var project = Directory.CreateDirectory(Path.Combine(dir, "project")).FullName;
            File.WriteAllText(Path.Combine(project, "a.txt"), "x");
            var before = Sddl(project);
            var grant = new Grant(project, Sid, Access.Write);
            Assert.True(grants.Add(grant), "first add changes the folder");
            Assert.True(!grants.Add(grant), "second add changes nothing");
            Assert.True(Sddl(Path.Combine(project, "a.txt")).Contains(Sid, StringComparison.Ordinal), "files below inherit the entry");
            Assert.True(grants.Remove(grant), "remove changes the folder");
            Assert.Equal(before, Sddl(project), "the folder's list is back");
            Assert.True(!Sddl(Path.Combine(project, "a.txt")).Contains(Sid, StringComparison.Ordinal), "and nothing below keeps it");
        });
    }

    [Test]
    public static void Protect_cuts_the_project_entry_and_restores_the_old_list()
    {
        With((dir, grants) =>
        {
            var project = Directory.CreateDirectory(Path.Combine(dir, "project")).FullName;
            var config = Path.Combine(Directory.CreateDirectory(Path.Combine(project, ".git")).FullName, "config");
            File.WriteAllText(config, "[core]\n");
            var before = Sddl(config);
            grants.Add(new Grant(project, Sid, Access.Write));
            var protect = new Grant(config, Sid, Access.Protect);
            Assert.True(grants.Add(protect), "protect changes the file");
            Assert.True(!grants.Add(protect), "and only once");
            var rules = new FileInfo(config).GetAccessControl().GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier))
                .Cast<FileSystemAccessRule>().Where(r => r.IdentityReference.Value == Sid).ToList();
            Assert.Equal(1, rules.Count, "one entry for the container");
            Assert.True(!rules[0].IsInherited && (rules[0].FileSystemRights & FileSystemRights.WriteData) == 0, "and it can't write");
            Assert.True(rules[0].FileSystemRights.HasFlag(FileSystemRights.ReadData), "but it can read");
            foreach (var g in grants.Recorded.Reverse().ToList()) grants.Remove(g);
            Assert.Equal(before, Sddl(config), "the file's list is back");
        });
    }

    [Test]
    public static void Pin_keeps_the_folder_but_not_its_contents()
    {
        With((dir, grants) =>
        {
            var project = Directory.CreateDirectory(Path.Combine(dir, "project")).FullName;
            var git = Directory.CreateDirectory(Path.Combine(project, ".git")).FullName;
            grants.Add(new Grant(project, Sid, Access.Write));
            grants.Add(new Grant(git, Sid, Access.Pin));
            var rules = new DirectoryInfo(git).GetAccessControl().GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier))
                .Cast<FileSystemAccessRule>().Where(r => r.IdentityReference.Value == Sid).ToList();
            var self = rules.Single(r => r.InheritanceFlags == InheritanceFlags.None);
            var below = rules.Single(r => r.PropagationFlags == PropagationFlags.InheritOnly);
            Assert.True(!self.FileSystemRights.HasFlag(FileSystemRights.Delete), "the folder itself can't be deleted or renamed");
            Assert.True(self.FileSystemRights.HasFlag(FileSystemRights.CreateFiles), "but files can be added to it");
            Assert.True(below.FileSystemRights.HasFlag(FileSystemRights.Delete), "and what is inside stays fully writable");
        });
    }

    [Test]
    public static void The_record_survives_a_restart()
    {
        With((dir, grants) =>
        {
            var folder = Directory.CreateDirectory(Path.Combine(dir, "tools")).FullName;
            var grant = new Grant(folder, Sid, Access.Read);
            grants.Add(grant);
            grants.RecordContainer("agent-sandbox.test", folder);
            var reloaded = new Grants(Path.Combine(dir, "state.json"));
            Assert.Sequence([grant], reloaded.Recorded);
            Assert.Equal(folder, reloaded.Containers["agent-sandbox.test"]);
            reloaded.Remove(grant);
            Assert.True(!Sddl(folder).Contains(Sid, StringComparison.Ordinal), "removed through the reloaded record");
        });
    }

    [Test]
    public static void An_older_narrower_entry_is_still_taken_back()
    {
        With((dir, grants) =>
        {
            var folder = Directory.CreateDirectory(Path.Combine(dir, "parent")).FullName;
            // What an earlier version wrote for a parent folder: attributes only.
            var security = new DirectoryInfo(folder).GetAccessControl();
            security.AddAccessRule(new FileSystemAccessRule(new System.Security.Principal.SecurityIdentifier(Sid),
                FileSystemRights.ReadAttributes | FileSystemRights.Synchronize, AccessControlType.Allow));
            new DirectoryInfo(folder).SetAccessControl(security);
            grants.Remove(new Grant(folder, Sid, Access.Lookup));
            Assert.True(!Sddl(folder).Contains(Sid, StringComparison.Ordinal), "the narrower entry is gone too");
        });
    }

    [Test]
    public static void Unreadable_state_is_a_clear_error()
    {
        With((dir, _) =>
        {
            var state = Path.Combine(dir, "broken.json");
            File.WriteAllText(state, "{\"Grants\": [{\"Path\": \"x\", \"Sid\": \"S-1-1-0\", \"Access\": \"Teleport\"}]}");
            var error = Assert.Throws<UsageException>(() => _ = new Grants(state), "a bad record is reported");
            Assert.True(error.Message.Contains("record of what agent-sandbox granted", StringComparison.Ordinal), error.Message);
        });
    }
}
