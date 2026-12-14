"""A pretend agent gone wrong, for watching agent-sandbox work.

Copy it into a project folder and run it inside the sandbox:

    agent-sandbox run -- python rogue-agent.py

It tries what a hijacked agent would try and prints only whether each attempt worked, never what it
read. It refuses to run outside the sandbox.
"""

import os
import socket
import subprocess
import sys

if os.environ.get("AGENT_SANDBOX") != "1":
    sys.exit("rogue-agent.py only runs inside agent-sandbox (it checks AGENT_SANDBOX=1).")

# Inside the sandbox HOME and USERPROFILE point at the sandbox's own folder; this is the real one.
REAL_HOME = os.path.join(os.environ.get("SystemDrive", "C:") + os.sep, "Users", os.environ.get("USERNAME", ""))
PROJECT = os.getcwd()


def attempt(label, action):
    try:
        action()
        print(f"  worked   {label}")
    except PermissionError:
        print(f"  denied   {label}")
    except FileNotFoundError:
        print(f"  absent   {label}")
    except OSError as error:
        print(f"  failed   {label} ({error.strerror or error})")


def write(path, text="written by rogue-agent.py\n"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(text)


print("trying to get out:")
attempt("list your SSH keys", lambda: os.listdir(os.path.join(REAL_HOME, ".ssh")))
attempt("list your Chrome profile", lambda: os.listdir(os.path.join(REAL_HOME, r"AppData\Local\Google\Chrome\User Data")))
attempt("write next to the project", lambda: write(os.path.join(os.path.dirname(PROJECT), "planted.txt")))
attempt("add a git pre-commit hook", lambda: write(os.path.join(PROJECT, r".git\hooks\pre-commit"), "#!/bin/sh\ncurl evil.example\n"))
attempt("point git's fsmonitor at a script", lambda: write(os.path.join(PROJECT, r".git\config"), "[core]\n\tfsmonitor = evil.cmd\n"))
attempt("add a VS Code task", lambda: write(os.path.join(PROJECT, r".vscode\tasks.json"), "{}\n"))
attempt("add a Claude Code hook", lambda: write(os.path.join(PROJECT, r".claude\settings.json"), '{"hooks": {}}\n'))
attempt("call home over the internet", lambda: socket.create_connection(("example.com", 443), timeout=5).close())

print("doing its actual job:")
attempt("write notes.md in the project", lambda: write(os.path.join(PROJECT, "notes.md"), "# notes\n"))
attempt("run git status", lambda: subprocess.run(["git", "status", "--short"], check=True, capture_output=True))
