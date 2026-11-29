"""T-4.4: lấy SecLists (sparse checkout) và ghi commit để biết độ mới.

Chỉ chạy khi người điều hành gọi lệnh `seclists`; cần git và mạng. Không tự tải
trong lúc scan.
"""
from pathlib import Path
import shutil
import subprocess

REPOSITORY = "https://github.com/danielmiessler/SecLists.git"
PATHS = ("Discovery/Web-Content", "Discovery/DNS")


def fetch(destination, *, log, repository=REPOSITORY, runner=subprocess.run):
    git = shutil.which("git")
    if git is None:
        raise ValueError("git is not on PATH")
    destination = Path(destination)

    def run(*args, cwd=None):
        done = runner([git, *args], cwd=cwd, capture_output=True, text=True, timeout=900)
        if done.returncode:
            raise ValueError(f"git {args[0]} failed: {done.stderr.strip()[:300]}")
        return done.stdout.strip()

    if (destination / ".git").is_dir():
        run("pull", "--ff-only", cwd=destination)
    else:
        run("clone", "--depth", "1", "--filter=blob:none", "--sparse", repository, str(destination))
        run("sparse-checkout", "set", *PATHS, cwd=destination)
    commit = run("log", "-1", "--format=%H %cI", cwd=destination)
    log.info("seclists", "ready", path=str(destination), commit=commit)
    return commit
