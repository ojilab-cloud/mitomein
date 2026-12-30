"""Rebuild from source and audit every DA theorem with the pinned Lean kernel."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
MODULES = ("Delegation", "Proofs", "Examples", "Audit")
FORBIDDEN = re.compile(
    r"\b(?:sorry|admit|axiom|unsafe|native_decide|implemented_by|extern|ofReduceBool)\b"
    r"|debug\.skipKernelTC"
)


def guard(text: str) -> None:
    match = FORBIDDEN.search(text)
    if match:
        raise ValueError(f"Forbidden proof escape: {match.group()}")


def lean(directory: Path, module: str, *, expect_failure: str | None = None) -> str:
    result = subprocess.run(
        ["lean", "-j1", "-DwarningAsError=true", "-o", f"{module}.olean", f"{module}.lean"],
        cwd=directory,
        env={**os.environ, "LEAN_PATH": str(directory)},
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    if expect_failure:
        if result.returncode == 0 or expect_failure not in result.stdout:
            raise RuntimeError(f"Expected rejection {expect_failure!r}:\n{result.stdout}")
    elif result.returncode:
        raise RuntimeError(result.stdout)
    return result.stdout


def self_test(directory: Path) -> None:
    for token in ("sorry", "admit", "axiom", "unsafe", "native_decide", "debug.skipKernelTC"):
        try:
            guard(token)
        except ValueError:
            pass
        else:
            raise RuntimeError(f"Source guard failed to reject {token}")
    (directory / "Unapproved.lean").write_text(
        "import Examples\naxiom unapproved : False\n"
        "theorem DA.unapproved_probe : False := unapproved\n"
    )
    lean(directory, "Unapproved")
    audit = (directory / "Audit.lean").read_text().replace("import Examples", "import Unapproved", 1)
    (directory / "AuditReject.lean").write_text(audit)
    lean(directory, "AuditReject", expect_failure="Unapproved assumption unapproved")
    (directory / "Incomplete.lean").write_text(
        "import Examples\ntheorem DA.incomplete_probe : False := by sorry\n"
    )
    lean(directory, "Incomplete", expect_failure="declaration uses 'sorry'")
    print("Verifier self-tests passed: source guard, unapproved axiom, incomplete proof.")


def main() -> None:
    toolchain = (ROOT / "lean-toolchain").read_text().strip()
    if not re.fullmatch(r"leanprover/lean4:v\d+\.\d+\.\d+", toolchain):
        raise RuntimeError("Invalid pinned lean-toolchain")
    version = toolchain.split(":v")[1]
    actual = subprocess.check_output(["lean", "--version"], text=True).strip()
    if not actual.startswith(f"Lean (version {version},"):
        raise RuntimeError(f"Expected Lean {version}, got {actual}")
    print(f"{actual}; uid={os.geteuid()}", flush=True)
    sources = set(ROOT.glob("*.lean"))
    expected = {ROOT / f"{module}.lean" for module in MODULES}
    if sources != expected:
        raise RuntimeError(f"Unregistered Lean modules: {sources ^ expected}")
    for source in sorted(sources):
        guard(source.read_text())
    with tempfile.TemporaryDirectory(prefix="mitomein-formal-") as tmp:
        directory = Path(tmp)
        for source in sorted(sources):
            shutil.copyfile(source, directory / source.name)
        for module in MODULES:
            output = lean(directory, module)
            print(f"Checked {module}.lean", flush=True)
            if output:
                print(output, end="", flush=True)
        self_test(directory)
    print("PASS: clean Lean proofs, examples, axiom audit, and verifier self-tests.")


if __name__ == "__main__":
    main()
