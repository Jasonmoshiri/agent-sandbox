using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace AgentSandbox;

internal enum Access
{
    /// <summary>See that this folder exists and pass through it; list and open nothing in it. Given to each
    /// parent of a granted folder: git checks every folder up to the drive before it creates one, and
    /// PowerShell checks each parent to settle its start folder.</summary>
    Lookup,
    /// <summary>Read and run everything below.</summary>
    Read,
    /// <summary>Read, write, create and delete everything below.</summary>
    Write,
    /// <summary>Read-only, even inside the writable project. Windows ignores deny entries that name an
    /// AppContainer, so this can't be a deny: the path stops inheriting the project's entries, keeps
    /// copies of everyone else's, and the container gets read alone. Its old list is saved and restored.</summary>
    Protect,
    /// <summary>The folder itself can't be renamed or deleted, so a protected file inside can't be swapped
    /// out by moving its folder away. Everything inside stays writable.</summary>
    Pin,
}

/// <summary>One access-control entry, as raw rights and flags.</summary>
internal readonly record struct Entry(FileSystemRights Rights, AceFlags Flags);

internal sealed record Grant(string Path, string Sid, Access Access)
{
    private const AceFlags Below = AceFlags.ContainerInherit | AceFlags.ObjectInherit;
    private const FileSystemRights ReadRights = FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize;
    private const FileSystemRights ModifyRights = FileSystemRights.Modify | FileSystemRights.Synchronize;

    /// <summary>Protect and Pin give the path a list of its own instead of adding to the one it has.</summary>
    internal bool Isolates => Access is Access.Protect or Access.Pin;

    /// <summary>The entries this grant puts on its path.</summary>
    internal IReadOnlyList<Entry> Entries()
    {
        var below = Directory.Exists(Path) ? Below : AceFlags.None;
        return Access switch
        {
            Access.Lookup => [new(FileSystemRights.ReadAttributes | FileSystemRights.Traverse
                                  | FileSystemRights.Synchronize, AceFlags.None)],
            Access.Read or Access.Protect => [new(ReadRights, below)],
            Access.Write => [new(ModifyRights, below)],
            // The folder: everything but Delete. What is inside: everything Write gives.
            Access.Pin => [new(ReadRights | FileSystemRights.Write, AceFlags.None), new(ModifyRights, Below | AceFlags.InheritOnly)],
            _ => throw new ArgumentOutOfRangeException(nameof(Access)),
        };
    }
}

internal sealed class State
{
    public List<Grant> Grants { get; set; } = [];
    /// <summary>AppContainer profile name to the project folder it was made for.</summary>
    public Dictionary<string, string> Containers { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>The access list a path had before Protect or Pin gave it one of its own (SDDL).</summary>
    public Dictionary<string, string> Saved { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>The devices (see Device) setup gave the tools capability an entry on.</summary>
    public List<string> Devices { get; set; } = [];
}

/// <summary>Adds and removes the access-control entries that let a container in. Every entry it adds is
/// recorded in a state file outside the container's reach, so `revoke` and `clean` can take it back.
/// It edits the raw list: it inserts and removes its own entries and never reorders anyone else's, so it
/// also works on lists that .NET calls non-canonical (common on drives formatted with older tools).</summary>
internal sealed class Grants
{
    private readonly string _stateFile;
    private readonly State _state;

    public Grants(string stateFile)
    {
        _stateFile = stateFile;
        try
        {
            _state = File.Exists(stateFile)
                ? JsonSerializer.Deserialize(File.ReadAllText(stateFile), StateJson.Default.State) ?? new State()
                : new State();
        }
        catch (JsonException e)
        {
            throw new UsageException($"can't read {stateFile}, the record of what agent-sandbox granted: {e.Message}");
        }
    }

    public static string DefaultStateFile => System.IO.Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "agent-sandbox", "state.json");

    public IReadOnlyList<Grant> Recorded => _state.Grants;
    public IReadOnlyDictionary<string, string> Containers => _state.Containers;

    public void RecordContainer(string name, string project)
    {
        if (_state.Containers.TryGetValue(name, out var known) && known == project) return;
        _state.Containers[name] = project;
        Save();
    }

    public void ForgetContainer(string name)
    {
        if (_state.Containers.Remove(name)) Save();
    }

    public IReadOnlyList<string> Devices => _state.Devices;

    public void RecordDevice(string name, bool opened)
    {
        bool known = _state.Devices.Contains(name, StringComparer.OrdinalIgnoreCase);
        if (known == opened) return;
        if (opened) _state.Devices.Add(name);
        else _state.Devices.RemoveAll(d => string.Equals(d, name, StringComparison.OrdinalIgnoreCase));
        Save();
    }

    /// <summary>Adds the entries unless the path already has them. Returns whether the path changed. Throws
    /// UnauthorizedAccessException when only an administrator may change this path's access list.</summary>
    public bool Add(Grant grant)
    {
        var entries = grant.Entries();
        var sid = new SecurityIdentifier(grant.Sid);
        bool changed = Edit(grant.Path, Managed(grant), (descriptor, dacl) =>
        {
            if (grant.Isolates)
            {
                bool isolated = (descriptor.ControlFlags & ControlFlags.DiscretionaryAclProtected) != 0;
                if (isolated && HasExactly(dacl, sid, entries)) return false;
                _state.Saved.TryAdd(Key(grant.Path), Sddl(descriptor));
                // Stop inheriting, keeping a copy of every inherited entry but the container's own.
                descriptor.SetFlags(descriptor.ControlFlags | ControlFlags.DiscretionaryAclProtected);
                for (int i = dacl.Count - 1; i >= 0; i--)
                {
                    var ace = dacl[i];
                    if (ace is KnownAce known && known.SecurityIdentifier == sid) dacl.RemoveAce(i);
                    else if (ace.IsInherited) ace.AceFlags &= ~AceFlags.Inherited;
                }
            }
            else if (entries.All(e => Has(dacl, sid, e)))
            {
                return false;
            }
            foreach (var entry in entries.Reverse()) dacl.InsertAce(0, Allow(sid, entry));
            return true;
        });
        if (!_state.Grants.Contains(grant)) _state.Grants.Add(grant);
        Save();
        return changed;
    }

    /// <summary>Takes the entries off the path (if the path is still there) and out of the record. A path
    /// that Protect or Pin gave its own list gets its old list back.</summary>
    public bool Remove(Grant grant)
    {
        bool changed = false;
        if (Path.Exists(grant.Path))
        {
            var sid = new SecurityIdentifier(grant.Sid);
            changed = Edit(grant.Path, Managed(grant), (descriptor, dacl) =>
            {
                if (grant.Isolates)
                {
                    if (_state.Saved.TryGetValue(Key(grant.Path), out var saved))
                    {
                        var old = new RawSecurityDescriptor(saved);
                        descriptor.SetFlags(old.ControlFlags);
                        Replace(dacl, old.DiscretionaryAcl);
                    }
                    else
                    {
                        descriptor.SetFlags(descriptor.ControlFlags & ~ControlFlags.DiscretionaryAclProtected);
                        RemoveWhere(dacl, ace => ace.SecurityIdentifier == sid && !ace.IsInherited);
                    }
                    return true;
                }
                var entries = grant.Entries();
                int removed = RemoveWhere(dacl, ace => ace.SecurityIdentifier == sid && !ace.IsInherited
                    && entries.Any(e => (ace.AceFlags & ~AceFlags.Inherited) == e.Flags
                                        && (ace.AccessMask & (int)e.Rights & ~(int)FileSystemRights.Synchronize) != 0));
                if (removed == 0) return false;
                // Another recorded grant for the same path and SID may have shared an entry: put it back.
                foreach (var other in _state.Grants.Where(g => g != grant && !g.Isolates && g.Sid == grant.Sid
                                                              && string.Equals(g.Path, grant.Path, StringComparison.OrdinalIgnoreCase)))
                    foreach (var entry in other.Entries())
                        if (!Has(dacl, sid, entry)) dacl.InsertAce(0, Allow(sid, entry));
                return true;
            });
        }
        if (grant.Isolates) _state.Saved.Remove(Key(grant.Path));
        _state.Grants.Remove(grant);
        Save();
        return changed;
    }

    // Looking ------------------------------------------------------------------------------------------

    /// <summary>Whether a path already lets in every AppContainer (or, for LPAC, every restricted one).</summary>
    public static bool OpenToAllContainers(string path, bool lessPrivileged) =>
        Allows(path, lessPrivileged ? "S-1-15-2-2" : "S-1-15-2-1");

    /// <summary>Whether a path lets this SID read and run what is in it.</summary>
    public static bool Allows(string path, string sid)
    {
        var target = new SecurityIdentifier(sid);
        var dacl = Read(path).DiscretionaryAcl;
        return dacl is not null && dacl.OfType<CommonAce>().Any(a => a.AceQualifier == AceQualifier.AccessAllowed
            && a.SecurityIdentifier == target && (a.AceFlags & AceFlags.InheritOnly) == 0
            && (Mapped(a.AccessMask) & (int)FileSystemRights.ReadAndExecute) == (int)FileSystemRights.ReadAndExecute);
    }

    /// <summary>Whether a sandbox carrying this SID can see that the folder exists (Lookup or more).</summary>
    public static bool Shows(string path, string sid)
    {
        var target = new SecurityIdentifier(sid);
        var dacl = Read(path).DiscretionaryAcl;
        return dacl is not null && dacl.OfType<CommonAce>().Any(a => a.AceQualifier == AceQualifier.AccessAllowed
            && a.SecurityIdentifier == target && (a.AceFlags & AceFlags.InheritOnly) == 0
            && (Mapped(a.AccessMask) & (int)FileSystemRights.ReadAttributes) != 0);
    }

    private static string Key(string path) => path.TrimEnd('\\').ToLowerInvariant();

    // Entries that reach below a folder must be handed down to what is already there, and a list that
    // stops inheriting must go through the managed call: SetFileSecurity ignores "protected" and lets the
    // inherited entries straight back in.
    private static bool Managed(Grant grant) => grant.Isolates || (Directory.Exists(grant.Path) && grant.Access is Access.Read or Access.Write);

    private static CommonAce Allow(SecurityIdentifier sid, Entry entry) =>
        new(entry.Flags, AceQualifier.AccessAllowed, (int)entry.Rights, sid, false, null);

    private static bool Has(RawAcl dacl, SecurityIdentifier sid, Entry entry) =>
        dacl.OfType<CommonAce>().Any(a => a.AceQualifier == AceQualifier.AccessAllowed && a.SecurityIdentifier == sid
            && !a.IsInherited && (a.AceFlags & ~AceFlags.Inherited) == entry.Flags
            && (a.AccessMask & (int)entry.Rights) == (int)entry.Rights);

    private static bool HasExactly(RawAcl dacl, SecurityIdentifier sid, IReadOnlyList<Entry> entries)
    {
        var present = dacl.OfType<KnownAce>().Where(a => a.SecurityIdentifier == sid).ToList();
        return present.Count == entries.Count && present.All(a => a is CommonAce { AceQualifier: AceQualifier.AccessAllowed }
            && !a.IsInherited && entries.Any(e => e.Flags == a.AceFlags && (int)e.Rights == a.AccessMask));
    }

    // Generic rights in an entry, mapped to the file rights they stand for.
    private static int Mapped(int mask)
    {
        const int genericRead = unchecked((int)0x80000000), genericExecute = 0x20000000, genericAll = 0x10000000;
        if ((mask & genericAll) != 0) mask |= (int)FileSystemRights.FullControl;
        if ((mask & genericRead) != 0) mask |= (int)FileSystemRights.Read;
        if ((mask & genericExecute) != 0) mask |= (int)(FileSystemRights.ExecuteFile | FileSystemRights.ReadAttributes);
        return mask;
    }

    private static int RemoveWhere(RawAcl dacl, Func<KnownAce, bool> match)
    {
        int removed = 0;
        for (int i = dacl.Count - 1; i >= 0; i--)
        {
            if (dacl[i] is KnownAce ace && match(ace))
            {
                dacl.RemoveAce(i);
                removed++;
            }
        }
        return removed;
    }

    private static void Replace(RawAcl dacl, RawAcl? with)
    {
        while (dacl.Count > 0) dacl.RemoveAce(dacl.Count - 1);
        if (with is null) return;
        for (int i = 0; i < with.Count; i++) dacl.InsertAce(i, with[i]);
    }

    private static string Sddl(RawSecurityDescriptor descriptor)
    {
        var copy = new RawSecurityDescriptor(descriptor.ControlFlags, null, null, null, descriptor.DiscretionaryAcl);
        return copy.GetSddlForm(AccessControlSections.Access);
    }

    // Reading and writing ------------------------------------------------------------------------------

    private static FileSystemSecurity Security(string path) => Directory.Exists(path)
        ? new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access)
        : new FileInfo(path).GetAccessControl(AccessControlSections.Access);

    private static RawSecurityDescriptor Read(string path) => new(Security(path).GetSecurityDescriptorBinaryForm(), 0);

    private static bool Edit(string path, bool managed, Func<RawSecurityDescriptor, RawAcl, bool> change)
    {
        var security = Security(path);
        var descriptor = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
        var dacl = descriptor.DiscretionaryAcl
                   ?? throw new UnauthorizedAccessException($"{path} has no access list at all (everyone may do anything): leaving it alone");
        if (!change(descriptor, dacl)) return false;
        descriptor.DiscretionaryAcl = dacl;
        var bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        if (!managed)
        {
            // An entry for this folder alone: write just this one list. The managed call below would also
            // revisit everything under the folder, which on a drive or a home folder takes minutes.
            WriteDaclOnly(path, bytes);
            return true;
        }
        security.SetSecurityDescriptorBinaryForm(bytes, AccessControlSections.Access);
        if (security is DirectorySecurity directory) new DirectoryInfo(path).SetAccessControl(directory);
        else new FileInfo(path).SetAccessControl((FileSecurity)security);
        return true;
    }

    private static unsafe void WriteDaclOnly(string path, byte[] descriptor)
    {
        fixed (byte* sd = descriptor)
        {
            if (!Native.SetFileSecurity(path, Native.DACL_SECURITY_INFORMATION, sd))
            {
                int error = Marshal.GetLastPInvokeError();
                if (error == 5) throw new UnauthorizedAccessException($"Access to the path '{path}' is denied.");
                throw new Win32Exception(error, $"changing access on {path}");
            }
        }
    }

    private void Save()
    {
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(_stateFile)!);
        var temp = _stateFile + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(_state, StateJson.Default.State));
        // Replacing a file fails for a moment while another program (often a virus scanner) has it open.
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                File.Move(temp, _stateFile, overwrite: true);
                return;
            }
            catch (Exception e) when (e is UnauthorizedAccessException or IOException && attempt < 20)
            {
                Thread.Sleep(50);
            }
        }
    }
}

internal static class Elevation
{
    public static bool IsElevated { get; } =
        new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
}

[JsonSourceGenerationOptions(WriteIndented = true, UseStringEnumConverter = true)]
[JsonSerializable(typeof(State))]
internal partial class StateJson : JsonSerializerContext;
