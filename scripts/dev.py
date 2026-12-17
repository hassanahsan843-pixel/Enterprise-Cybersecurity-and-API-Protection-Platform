"""Developer and CI entry point.

    uv run --no-project scripts/dev.py <command>

Runs the same checks locally and in CI. Go and the scanners run in pinned
containers, so nothing unsigned has to run on the host (see ADR 0005).
"""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
G0 = ROOT / "experiments" / "g0"

GO = "golang:1.27.5-alpine@sha256:5f45016684b61f62471a0fb44e9f5db16a4583df2cd2897c8e601123415c124d"
GITLEAKS = "zricethezav/gitleaks:v8.30.1"
SEMGREP = "semgrep/semgrep:1.189.0"
TRIVY = "aquasec/trivy:0.77.0"
RUFF = "ruff@0.17.7"

SKIP_DIRS = {".git", ".venv", "node_modules"}


def run(*cmd: str, cwd: Path = ROOT, check: bool = True) -> int:
    print("+", " ".join(cmd), flush=True)
    code = subprocess.run(cmd, cwd=cwd, check=False).returncode
    if check and code:
        sys.exit(code)
    return code


def container(image: str, *args: str, env: tuple[str, ...] = ()) -> None:
    flags = [f for e in env for f in ("-e", e)]
    run("docker", "run", "--rm", "-v", f"{ROOT}:/src", "-w", "/src", *flags, image, *args)


def files(*suffixes: str):
    for path in ROOT.rglob("*"):
        if path.suffix in suffixes and not SKIP_DIRS & set(path.relative_to(ROOT).parts):
            yield path


def setup() -> None:
    """Enable the git hooks for this clone."""
    run("git", "config", "core.hooksPath", ".githooks")


def guard() -> None:
    """Project rules that generic linters do not know."""
    problems = []
    for path in files(".yaml", ".yml", ".json"):
        text = path.read_text(encoding="utf-8")
        name = path.relative_to(ROOT).as_posix()
        if re.search(r"failure_mode_allow[\"']?\s*:\s*[\"']?true", text, re.IGNORECASE):
            problems.append(f"{name}: failure_mode_allow must never be true (ADR 0001)")
        if name.startswith(".github/workflows/"):
            for use in re.findall(r"uses:\s*(\S+)", text):
                if not use.startswith("./") and not re.search(r"@[0-9a-f]{40}$", use):
                    problems.append(f"{name}: pin {use} to a full commit hash")
    print("\n".join(problems) or "guard: ok")
    if problems:
        sys.exit(1)


def lint() -> None:
    run("uvx", RUFF, "check", "--line-length", "110", ".")
    run("uvx", RUFF, "format", "--line-length", "110", "--check", ".")
    for mod in files(".mod"):
        where = "/src/" + mod.parent.relative_to(ROOT).as_posix()
        container(
            GO, "sh", "-c", f'cd "{where}" && test -z "$(gofmt -l . | tee /dev/stderr)" && go vet ./...'
        )


def secrets() -> None:
    """Scan the full history and the working tree."""
    safe = ("GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=safe.directory", "GIT_CONFIG_VALUE_0=/src")
    container(GITLEAKS, "git", "--redact", "--no-banner", "/src", env=safe)
    container(GITLEAKS, "dir", "--redact", "--no-banner", "/src")


def sast() -> None:
    configs = ["p/golang", "p/python", "p/dockerfile", "p/github-actions", "p/security-audit"]
    flags = [f for c in configs for f in ("--config", c)]
    container(SEMGREP, "semgrep", "scan", "--error", "--metrics=off", "--quiet", *flags, ".")


def deps() -> None:
    container(
        TRIVY, "fs", "--scanners", "vuln,misconfig", "--severity", "HIGH,CRITICAL", "--exit-code", "1",
        "--skip-dirs", "**/.venv", "--quiet", ".",
    )  # fmt: skip


def experiments() -> None:
    """Re-run the G0 experiments that the architecture depends on."""
    for name, steps in {
        "extproc": [("docker", "compose", "run", "--rm", "runner", "/bin/runner")],
        "rls": [("docker", "compose", "run", "--rm", "--build", "tests")],
    }.items():
        cwd = G0 / name
        try:
            run("docker", "compose", "up", "-d", "--build", "--wait", cwd=cwd)
            code = max(run(*s, cwd=cwd, check=False) for s in steps)
        finally:
            run("docker", "compose", "down", "-v", cwd=cwd, check=False)
        if code:
            sys.exit(code)


def check() -> None:
    for step in (guard, lint, secrets, sast, deps, experiments):
        print(f"\n=== {step.__name__}", flush=True)
        step()


COMMANDS = {f.__name__: f for f in (setup, guard, lint, secrets, sast, deps, experiments, check)}

if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in COMMANDS:
        sys.exit(f"usage: dev.py [{' | '.join(COMMANDS)}]")
    # Stop Git Bash rewriting container paths on Windows.
    os.environ["MSYS_NO_PATHCONV"] = "1"
    if not shutil.which("docker"):
        sys.exit("docker is required")
    COMMANDS[sys.argv[1]]()
