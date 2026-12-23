"""Compile Terraform scenario directories into UTF-8 JSON plans (tfplan.json)."""

import argparse
import os
import shutil
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

DEFAULT_SCENARIOS_DIR = Path(__file__).resolve().parent.parent / "scenarios"
PLAN_BINARY_NAME = "tfplan.bin"
PLAN_JSON_NAME = "tfplan.json"


def find_scenario_dirs(scenarios_dir: Path) -> list[Path]:
    """Return sorted directories under scenarios_dir containing a main.tf file."""
    dirs = {
        tf_file.parent
        for tf_file in scenarios_dir.rglob("main.tf")
        if tf_file.is_file() and ".terraform" not in tf_file.parts
    }
    return sorted(dirs)


def build_terraform_env() -> dict[str, str]:
    """Return subprocess environment preserving and preparing TF_PLUGIN_CACHE_DIR if set."""
    env = os.environ.copy()
    raw_cache_dir = env.get("TF_PLUGIN_CACHE_DIR", "").strip()
    if raw_cache_dir:
        cache_dir = Path(raw_cache_dir).expanduser().resolve()
        try:
            cache_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise RuntimeError(
                f"Failed to create TF_PLUGIN_CACHE_DIR at '{cache_dir}': {exc}"
            ) from exc
        env["TF_PLUGIN_CACHE_DIR"] = str(cache_dir)
    return env


def run_terraform(
    terraform_bin: str,
    args: Sequence[str],
    cwd: Path,
    env: dict[str, str],
    *,
    strict_utf8: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Execute a Terraform subcommand inside cwd with UTF-8 decoding."""
    errors = "strict" if strict_utf8 else "replace"
    return subprocess.run(
        [terraform_bin, *args],
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors=errors,
        check=False,
    )


def format_command_failure(cmd: Sequence[str], result: subprocess.CompletedProcess[str]) -> str:
    """Format a concise diagnostic message for a failed Terraform command."""
    cmd_text = " ".join(cmd)
    details = (result.stderr or result.stdout or "").strip()
    if details:
        return f"Command failed ({cmd_text}, exit {result.returncode}):\n{details}"
    return f"Command failed ({cmd_text}, exit {result.returncode}) with no output."


def compile_scenario(
    terraform_bin: str,
    scenario_dir: Path,
    env: dict[str, str],
) -> None:
    """Initialize, plan, export tfplan.json (UTF-8), and remove tfplan.bin for one scenario."""
    plan_bin = scenario_dir / PLAN_BINARY_NAME
    plan_json = scenario_dir / PLAN_JSON_NAME

    try:
        init_args = ["init", "-backend=false", "-input=false"]
        init_result = run_terraform(terraform_bin, init_args, scenario_dir, env)
        if init_result.returncode != 0:
            raise RuntimeError(format_command_failure(["terraform", *init_args], init_result))

        plan_args = ["plan", "-input=false", f"-out={PLAN_BINARY_NAME}"]
        plan_result = run_terraform(terraform_bin, plan_args, scenario_dir, env)
        if plan_result.returncode != 0:
            raise RuntimeError(format_command_failure(["terraform", *plan_args], plan_result))

        show_args = ["show", "-json", PLAN_BINARY_NAME]
        try:
            show_result = run_terraform(
                terraform_bin,
                show_args,
                scenario_dir,
                env,
                strict_utf8=True,
            )
        except UnicodeDecodeError as exc:
            raise RuntimeError(
                f"Failed to decode output of 'terraform {' '.join(show_args)}' as UTF-8: {exc}"
            ) from exc

        if show_result.returncode != 0:
            raise RuntimeError(format_command_failure(["terraform", *show_args], show_result))

        plan_json.write_text(show_result.stdout, encoding="utf-8", newline="\n")
    finally:
        plan_bin.unlink(missing_ok=True)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description=(
            "Walk scenarios/ for directories containing main.tf and compile each "
            "into a UTF-8 tfplan.json using Terraform."
        )
    )
    parser.add_argument(
        "--scenarios-dir",
        type=Path,
        default=DEFAULT_SCENARIOS_DIR,
        help=f"Root directory to scan for main.tf files (default: {DEFAULT_SCENARIOS_DIR}).",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning a POSIX-style exit code."""
    args = parse_args(argv)
    scenarios_dir = args.scenarios_dir.expanduser().resolve()

    terraform_bin = shutil.which("terraform")
    if terraform_bin is None:
        print(
            "Error: 'terraform' executable was not found on PATH.\n"
            "Install Terraform (https://developer.hashicorp.com/terraform/install) and ensure "
            "the directory containing the terraform binary is on your PATH, then re-run this script.",
            file=sys.stderr,
        )
        return 1

    if not scenarios_dir.exists() or not scenarios_dir.is_dir():
        print(
            f"Error: scenarios directory does not exist or is not a directory: '{scenarios_dir}'.",
            file=sys.stderr,
        )
        return 1

    try:
        env = build_terraform_env()
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if "TF_PLUGIN_CACHE_DIR" in env and os.environ.get("TF_PLUGIN_CACHE_DIR", "").strip():
        print(f"Using TF_PLUGIN_CACHE_DIR={env['TF_PLUGIN_CACHE_DIR']}")

    scenario_dirs = find_scenario_dirs(scenarios_dir)
    if not scenario_dirs:
        print(f"No directories containing main.tf found under '{scenarios_dir}'.")
        return 0

    failures: list[tuple[Path, str]] = []
    for scenario_dir in scenario_dirs:
        rel_dir = scenario_dir.relative_to(scenarios_dir)
        print(f"Compiling scenario: {rel_dir}")
        try:
            compile_scenario(terraform_bin, scenario_dir, env)
        except (FileNotFoundError, OSError, RuntimeError) as exc:
            message = str(exc)
            if isinstance(exc, FileNotFoundError):
                message = (
                    f"Terraform executable '{terraform_bin}' could not be executed: {exc}"
                )
            print(f"Error compiling '{rel_dir}': {message}", file=sys.stderr)
            failures.append((rel_dir, message))
        else:
            print(f"  Wrote {scenario_dir / PLAN_JSON_NAME}")

    if failures:
        print(
            f"Finished with {len(failures)} failure(s) out of {len(scenario_dirs)} scenario(s).",
            file=sys.stderr,
        )
        return 1

    print(f"Successfully compiled {len(scenario_dirs)} scenario(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
