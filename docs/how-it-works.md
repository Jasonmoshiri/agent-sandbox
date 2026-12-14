# How it works, and what Windows did that I didn't expect

AppContainer is the sandbox Windows gives Store apps and browser renderers. A process in one carries a container
SID and some capability SIDs, runs at low integrity, and can open an object only if that object's access list lets
in its container SID, one of its capabilities, or "ALL APPLICATION PACKAGES". On top of that, the normal check for
the user must also pass. Network access is a capability (`internetClient`), and loopback is closed to containers
unless Windows exempts them.

That model fits an agent well: give the project to the container's SID, give the tools to a capability, and nothing
else in your profile is reachable. Getting real developer tools to run in it took the work below. Each point was
found by a failing run, not from documentation.

## 1. Deny entries naming a container are ignored

The first version kept `.git/config` read-only by adding a deny entry for the container SID on top of the project's
inherited allow. `icacls` showed the deny in place, and the sandboxed probe appended to the file anyway. An
explicit Medium integrity label didn't stop it either. Windows evaluates a container's own SID and capabilities in a
second pass, and in this test that pass honored only the allow entries.

So protection works by withholding the allow. The protected path stops inheriting from the project. It keeps a copy
of every inherited entry except the container's, and the container gets read alone. The old list is saved first (as
SDDL in the state file) and put back by `revoke`. Renaming a protected file's folder is blocked the same way: the
folder (`.git`, `.claude`) gets an entry with every right except Delete for itself, and the full Modify for what is
inside.

## 2. `SetFileSecurity` ignores "protected"

Writing a single folder's list with `SetFileSecurity` is fast. It doesn't walk the tree below the way
`SetSecurityInfo` (and .NET's `SetAccessControl`) do, and that matters on a home folder or a drive root. But a list
written that way that was meant to stop inheriting came back with the inherited entries re-derived: the
"protected" flag in the descriptor was dropped. So agent-sandbox uses `SetFileSecurity` only for entries on one
folder alone (the parent-folder lookups) and the managed call for anything that changes inheritance.

## 3. The temp folder isn't `TEMP`

With `LOCALAPPDATA` moved into the container's folder, `Path.GetTempPath()` inside returned
`<that LOCALAPPDATA>\Packages\<container>\AC\Temp`, a path that didn't exist. For a container process, Windows
builds the temp path from `LOCALAPPDATA` and the container's name, whatever `TEMP` says. agent-sandbox creates
exactly that folder and points `TEMP` and `TMP` at it, so programs that read the variable and programs that ask
Windows agree.

## 4. The parent folders matter

Inside a container, `C:\`, `C:\Users` and any other drive root are invisible: they let in no container, and only an
administrator may change that. Three tools care:

- **git** resolves `git init` and `git clone` targets to absolute paths, then checks every folder from the drive
  root before creating one, and fails at `C:\`. Day-to-day git in an existing repository uses relative paths and
  works.
- **node** resolves a script's real path one folder at a time from the drive root, so `node script.js` fails with
  `EPERM: lstat 'C:\'`, while `node -e` works. npm, and every node-based agent, is a script.
- **PowerShell** falls back to `C:\` as its start folder.

Read-attributes plus traverse on each parent is enough for all three, so that is all agent-sandbox gives: no listing,
so a sandbox can't see the names in your home folder. Parents you own get it on the first run. Drive roots and
`C:\Users` get it from `setup`, which also opens tool folders that ship with their own locked list (node's installer
gives `C:\Program Files\nodejs` one).

## 5. Access lists .NET won't edit

New folders on one of the test drives came out with inherited and non-inherited entries interleaved. Windows
produces this on volumes whose root carries older-style entries. .NET's access-control classes refuse to modify
such a list ("not in canonical form"). agent-sandbox edits the raw list instead: it inserts its own allow entries at
the front and removes only its own. An allow-only addition means the same in any position, and nobody else's entries
move.

## 6. Smaller things

- `%TEMP%` is often an 8.3 short path (`C:\Users\ABCDEF~1\...`). Paths are expanded to their long form before
  hashing them into a container name, so one folder always gets one container.
- App execution aliases under `WindowsApps` are links a container can't follow, so tool lookup skips them.
- `.cmd` and `.bat` tools (npm, for one) run through `cmd.exe`, which reads `%` and quotes its own way. Arguments
  with those characters are refused instead of guessed at.
- A process started with redirected output passes its pipe to anything it starts. The check therefore waits for
  the process, not for the pipe to close. Otherwise a leftover child would hold it open and mask exactly the escape
  being tested.
- A less-privileged container (`--lpac`) needs `registryRead` and four `lpac*` capabilities before Winsock,
  Python or (on Windows Server) PowerShell will start in it.
