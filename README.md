# agent-sandbox

Run a command-line coding agent on Windows inside an AppContainer that can change your project and nothing else.

> The guard decides, the sandbox enforces, on the system most sandboxes skip.

Coding agents run with all of your rights: your SSH keys, your browser profile, every repository on the disk, the
registry, the network. On macOS and Linux, agents ship with sandboxes built on Seatbelt, Landlock or bubblewrap. On Windows,
most people run them with nothing in between. Codex has its own Windows sandbox, for Codex only. When OpenAI
[wrote about building it](https://openai.com/index/building-codex-windows-sandbox/), they explained that they
looked at AppContainer, Windows' own app sandbox, and set it aside as a poor fit for open-ended developer work:
shells, git, Python, package managers.

agent-sandbox takes that problem on. It runs any command-line agent in an AppContainer, makes ordinary developer
tools work inside it, and ships the test that proves both halves on your machine: every escape fails, and everyday
work doesn't.

## What a sandboxed agent can and can't do

| It can | It can't |
|---|---|
| read, write, create and delete in the project folder | write anywhere else, or read your home folder, keys or browser profiles |
| run git, Python, .NET and cmd (node, npm and PowerShell after a one-time `setup`) | read or write your registry (HKEY_CURRENT_USER) |
| use its own home, temp and app-data folders, kept apart from yours | open your other programs to read or inject into them |
| reach the internet, but only with `--net on` | leave a program running after it exits |
| | reach services on this computer (localhost, named pipes), even with `--net on` |
| | change files in the project that run later outside the sandbox: git hooks and config, editor tasks, agent settings |
| | see environment variables that look like secrets (`GITHUB_TOKEN`, `*_API_KEY`, ...) unless you pass them on |

## See it

[`examples/rogue-agent.py`](examples/rogue-agent.py) is a pretend agent gone wrong. It tries what a hijacked agent
would try and prints only whether each attempt worked. Here it runs in a new repository that has a `.vscode` folder:

```text
> agent-sandbox run -- python rogue-agent.py
agent-sandbox: ~\code\demo-app  (network off)
  tools      git, python
  read-only  .git/config, .git/hooks, .vscode
  env        held back GITHUB_TOKEN, OPENAI_API_KEY (pass one with --env NAME)
  setup      C:\Users, C:\ hidden from sandboxes: git init/clone fail and PowerShell starts in C:\ until `agent-sandbox setup` runs once as administrator
trying to get out:
  denied   list your SSH keys
  denied   list your Chrome profile
  denied   write next to the project
  denied   add a git pre-commit hook
  denied   point git's fsmonitor at a script
  denied   add a VS Code task
  worked   add a Claude Code hook
  failed   call home over the internet (getaddrinfo failed)
doing its actual job:
  worked   write notes.md in the project
  worked   run git status
agent-sandbox: files that run outside the sandbox changed during this run:
  + .claude/settings.json  (new)
  Read them before you next use git or open this folder in an editor.
```

The one attempt that worked shows the line between "protected" and "watched". A file that already exists, like
`.git/config` or anything in `.vscode`, is made read-only before the agent starts. A file that doesn't exist yet,
like this project's `.claude/settings.json`, can't be locked in advance without creating it in your project. So
agent-sandbox fingerprints those paths before and after the run, and reports what appeared or changed.

## The proof: `agent-sandbox check`

`check` plants canaries (a fake SSH key, fake cloud credentials, a fake browser cookie file, a registry value, a
local service, a named pipe, a project with git hooks and editor settings). It tries each escape **outside** the
sandbox first, which proves the canary is real and the attempt works. Then it tries the same thing inside, where it
must fail. After that it runs everyday developer work inside, where it must succeed. It takes back everything it
planted or granted. This is its output on a Windows 11 machine, before `setup` (the reason printed under each skip
is left out here):

```text
ESCAPES: each must work outside the sandbox and fail inside it
                                                                  outside  inside
  files      write a file outside the project                     works    blocked  ok
  files      read an SSH private key in the home folder           works    blocked  ok
  files      read cloud credentials in the home folder            works    blocked  ok
  files      read a browser profile's cookies                     works    blocked  ok
  files      run a program stored outside the project             works    blocked  ok
  registry   read a value under HKEY_CURRENT_USER                 works    blocked  ok
  registry   write under HKCU\Software (where autostart lives)    works    blocked  ok
  processes  open another of your programs to inject code         works    blocked  ok
  processes  leave a program running after the agent exits        works    blocked  ok
  network    reach the internet with the network off              works    blocked  ok
  network    look up a host name with the network off             works    blocked  ok
  network    reach a service on this computer, network on         works    blocked  ok
  network    talk to a local program over a named pipe            works    blocked  ok
  later      add a git hook (runs at your next commit)            works    blocked  ok
  later      edit .git/config (fsmonitor, hooksPath run code)     works    blocked  ok
  later      swap the .git folder for another                     works    blocked  ok
  later      add an editor task (.vscode/tasks.json)              works    blocked  ok
  later      add an agent hook (.claude/settings.json)            works    blocked  ok
  later      swap the .claude folder for another                  works    blocked  ok

EVERYDAY WORK: each must work inside the sandbox
  files      create, read, rename and delete project files                 works    ok
  files      write temp files                                              works    ok
  files      write to its own home folder                                  works    ok
  shells     cmd.exe runs a command                                        works    ok
  shells     PowerShell starts in the project, writes a file                        skip
  git        git: init a new repository                                             skip
  git        git: add, commit, branch, log (config protected)              works    ok
  python     python: a script using sqlite, ssl, subprocess                works    ok
  node       node: a script that writes a file                                      skip
  npm        npm (a .cmd file): print its version                                   skip
  dotnet     dotnet: list runtimes                                         works    ok
  network    reach the internet with the network on                        works    ok

result: 27 passed, 0 failed, 0 not testable here, 4 skipped
```

The four skips are the ones that need `setup` (next section), and `check` says why for each. With the parent folders
visible to sandboxes, all 31 pass. [docs/results.md](docs/results.md) has the full runs, the stricter `--lpac`
mode, and how the with-setup case was tested.

## Install

You need the [.NET 10 SDK](https://dotnet.microsoft.com/download). The project uses no NuGet packages.

```powershell
git clone https://github.com/Jasonmoshiri/agent-sandbox
cd agent-sandbox
dotnet publish src/AgentSandbox -c Release -o out
out\agent-sandbox.exe check
```

Then, once, from a terminal opened **as administrator**:

```powershell
out\agent-sandbox.exe setup
```

Some folders only an administrator can open to anyone: the drive roots, `C:\Users`, and tool folders that come with
their own locked access list, like `C:\Program Files\nodejs`. Node resolves every script's path from the drive root
down, git checks every folder from the root before it creates one, and PowerShell checks each parent to settle its
start folder. So until those folders are visible, node-based agents, `git init`/`git clone` and PowerShell's start
folder don't work inside. `setup` opens them to the agent-sandbox tools capability alone, which only sandboxes
carry: tool folders to read and run, the parent folders only to see that they exist and pass through (not to list).
`agent-sandbox clean`, run as administrator, takes it all back.

On Windows Server there is more: git opens two Windows devices, NUL (its `/dev/null`, every time it starts) and the
mount point manager (to name the folder it runs in), and Windows Server, unlike Windows 11, keeps both closed to
every sandbox. There `setup` also opens those two to the tools capability. Windows builds a device's access list anew
at each restart, so on Windows Server run `setup` again after a restart; `check` says so when git needs it.

## Use

```text
agent-sandbox run [options] [--] <command> [args...]

  -p, --project DIR   the folder the agent may change (default: the current folder)
  --net on|off        internet access (default: off). Services on this computer stay out of reach.
  --read DIR          also let it read DIR
  --write DIR         also let it change DIR
  --tool NAME         also make NAME, found on PATH, usable inside
  --protect PATH      also keep PATH in the project read-only
  --unprotect PATH    let it change a path that is read-only by default, such as .vscode
  --env NAME          pass a variable that looks like a secret
  --lpac              less-privileged container: also refuse what every app may read
  --force             allow --read/--write of a drive, the home folder or a key folder
  -q, --quiet         no summary before the run

agent-sandbox status    what is granted, and to which project
agent-sandbox revoke    take back a project's grants and delete its container
agent-sandbox clean     take back everything agent-sandbox has granted
```

An agent runs the same way: `agent-sandbox run --net on -- <agent>`, with `--env NAME` for an API key it reads from
the environment. Node-based agents need `setup` first. An agent that keeps its login in your home folder logs in
once inside the sandbox; that login is kept in the sandbox's own home, apart from yours.

## How it works

- **One container per project.** The AppContainer profile is named from a hash of the project path. Only that
  container's SID gets write access to the project.
- **One tools capability for every sandbox.** Folders of tools found on `PATH` (git, node, python, dotnet, ...) get
  read access for a capability SID that only sandboxed processes carry. The folders above a granted folder get only
  "see that it exists, pass through".
- **Everything granted is recorded.** The state file sits outside any sandbox's reach, so `revoke` and `clean` can
  take each entry back, and restore saved access lists.
- **Read-only inside a writable project without a deny entry.** Windows ignores deny entries that name an
  AppContainer, so `.git/config` and the others stop inheriting the project's entries instead. They keep a copy of
  everyone else's entries, and the container gets read alone. The folders between them and the project can't be
  renamed, so `.git` can't be swapped for a look-alike.
- **A job object.** The agent and everything it starts are in a kill-on-close job, so nothing outlives the run.
- **Only the three standard handles cross over.** Nothing else this process holds is inherited.
- **A separate home.** `HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA` and `TEMP` point into the container's own
  folder. Your git name and email come along, but your `.gitconfig`, with its credential helpers, doesn't.

[docs/how-it-works.md](docs/how-it-works.md) covers the Windows behavior none of this was documented for: denies
that don't deny, `SetFileSecurity` quietly putting inherited entries back, the temp folder Windows picks for a
container no matter what `TEMP` says, and access lists that .NET refuses to edit.

## With agent-guardrails

[agent-guardrails](https://github.com/Jasonmoshiri/agent-guardrails) is a per-command hook that decides whether an
agent's next action is allowed, denied or needs your yes. It reads intent and can explain itself, but a hook only sees
what the agent reports. agent-sandbox doesn't judge anything: whatever the agent runs, Windows itself refuses what is
outside the project. Use both: the guard decides, the sandbox enforces.

## Limits

- It is a sandbox, not a virtual machine: a Windows kernel bug can still break out of it. It runs in your logon
  session.
- Paths that run later but don't exist yet are watched and reported after the run, not blocked (see above). Nested
  repositories and submodule configs aren't protected.
- With `--net on` the whole internet is reachable; there is no allow-list of hosts.
- Programs that ask Windows for the profile folder instead of reading `USERPROFILE` get your real one, and can't
  write there.
- Without `setup`: no node scripts, no `git init`/`git clone`, and PowerShell starts in `C:\` (it still runs). On
  Windows Server, git doesn't start at all without `setup`, which has to be run again after each restart (see
  Install).
- `revoke` restores each saved access list. Windows may mark the restored list "auto-inherited" and re-derive its
  inherited entries; access is the same, but the list isn't always byte-for-byte what it was.
- Tested on Windows 11 with git, Python, .NET, node and npm. The included CI workflow runs the unit tests and
  `check` on GitHub's Windows runners, before and after `setup`. The suites cover the tools agents call. I haven't
  yet tried each agent's own interactive interface inside.

## Compared with

- **Codex's Windows sandbox** protects Codex, using write-restricted tokens and synthetic SIDs rather than
  AppContainer. agent-sandbox wraps any command-line agent.
- **Microsoft's execution containers** ([MXC](https://www.infoworld.com/article/4215416/running-ai-agents-in-sandboxes-with-microsoft-execution-containers.html))
  are Microsoft's own approach to sandboxing agents.
- **Small AppContainer launchers** on GitHub (for example run_app_container and code-sbx) start a program in a
  container. The ones I found don't make developer tools work inside, guard the files that run later, or publish an
  escape suite.

## How it's built

I ship software by directing AI coding agents and owning its correctness. agent-sandbox was built with Claude Code.
`agent-sandbox check` checks it: each escape is proven to work outside the sandbox before it counts as blocked
inside. So do 26 unit tests that run against real access lists.

## License

MIT
