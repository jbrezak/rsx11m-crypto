#!/usr/bin/env python3
import argparse
import json
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class CopiedFile:
    src: str
    dst: str


@dataclass
class PostProcessResult:
    configured: bool
    executed: bool
    exitCode: Optional[int] = None
    command: Optional[str] = None
    timedOut: bool = False
    stdout: str = ""
    stderr: str = ""


@dataclass
class HostBuildResult:
    target: str
    command: str
    executed: bool = False
    exitCode: Optional[int] = None
    timedOut: bool = False


@dataclass
class ReleaseResult:
    releaseRoot: str
    subdirs: List[str] = field(default_factory=list)
    files: List[CopiedFile] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    hostBuilds: List[HostBuildResult] = field(default_factory=list)
    postProcess: PostProcessResult = field(
        default_factory=lambda: PostProcessResult(configured=False, executed=False)
    )


def normalize_setdef_directory(directory: str) -> str:
    if not directory:
        return ""
    return re.sub(r"[/:]+$", "", directory.strip())


def remote_root_to_unix_name(remote_root: str) -> str:
    if not remote_root:
        return "root"

    m = re.search(r"\[([^\]]+)\]", remote_root)
    if m:
        name = re.sub(r"[^a-z0-9._-]", "_", m.group(1).lower())
        return name or "root"

    name = re.sub(r"^[A-Za-z]+:", "", remote_root)
    name = re.sub(r"[^a-z0-9._-]", "_", name.lower())
    return name or "root"


def rsx_basename(spec: str) -> str:
    if not spec:
        return ""

    is_rsx_path = ":" in spec or "]" in spec
    name = spec

    if is_rsx_path:
        last_rsx_sep = max(spec.rfind(":"), spec.rfind("]"))
        name = spec[last_rsx_sep + 1:]
    else:
        parts = spec.replace("\\", "/").split("/")
        name = parts[-1] if parts else spec

    slash = name.find("/")
    if slash >= 0:
        name = name[:slash]

    semi = name.find(";")
    if semi >= 0:
        name = name[:semi]

    dot = name.rfind(".")
    if dot > 0:
        prefix = name[:dot]
        if prefix.replace(".", ""):
            name = prefix

    return name.strip().upper()


def is_rsx_resident(path_spec: str) -> bool:
    return "[" in path_spec or ":" in path_spec


def is_makefile_path(path_spec: str) -> bool:
    return Path(path_spec).name.lower() == "makefile"


def resolve_local_path(path_spec: str, workspace_root: Path) -> Path:
    path = Path(path_spec)
    if path.is_absolute():
        return path
    return workspace_root / path


def collect_local_inputs(target: Dict[str, Any]) -> List[str]:
    gathered: List[str] = []

    def add_items(items: Any) -> None:
        if not isinstance(items, list):
            return
        for entry in items:
            if isinstance(entry, str):
                gathered.append(entry)

    add_items(target.get("sources"))
    add_items(target.get("includeFiles"))
    add_items(target.get("additionalFiles"))

    host_build = target.get("hostBuild")
    if isinstance(host_build, dict):
        add_items(host_build.get("outputs"))

    tkb = target.get("tkb")
    if isinstance(tkb, dict):
        # commandFile is handled separately in build_release_tree: if it exists
        # locally it is copied as-is, otherwise a .TKB file is generated.
        overlay = tkb.get("overlay")
        if isinstance(overlay, str):
            gathered.append(overlay)

    # Walk nested library entries — many models (e.g. krb5-rsx11m) store all
    # source files under target.libraries[].sources rather than at target level.
    for library in (target.get("libraries") or []):
        if not isinstance(library, dict):
            continue
        add_items(library.get("sources"))
        add_items(library.get("includeFiles"))
        add_items(library.get("additionalFiles"))

    return gathered


def strip_switches(value: str) -> str:
    slash = value.find("/")
    return value[:slash] if slash >= 0 else value


def extract_rsx_directory_specifier(value: str) -> Optional[str]:
    no_switches = strip_switches(value.strip()).upper()
    m = re.match(r"^([A-Z0-9$]+:\[[^\]]+\])", no_switches)
    if m:
        return m.group(1)
    m = re.match(r"^(\[[^\]]+\])", no_switches)
    if m:
        return m.group(1)
    m = re.match(r"^([A-Z0-9$]+:)", no_switches)
    if m:
        return m.group(1)
    return None


def render_tkb_remote_root_prefix(raw_prefix: str) -> str:
    trimmed = raw_prefix.strip().upper()
    m = re.search(r"(\[[^\]]+\])$", trimmed)
    if m:
        return m.group(1)
    return trimmed


def should_prefix_first_object_after_pre_libs(raw_prefix: Optional[str], pre_libs: List[str]) -> bool:
    if not raw_prefix or not pre_libs:
        return False

    last_explicit_dir: Optional[str] = None
    for entry in pre_libs:
        directory = extract_rsx_directory_specifier(entry)
        if directory:
            last_explicit_dir = directory

    if not last_explicit_dir:
        return False

    return render_tkb_remote_root_prefix(last_explicit_dir) != render_tkb_remote_root_prefix(raw_prefix)


def normalize_library_input(value: str) -> str:
    upper = value.upper()
    if "/" in upper:
        return upper
    if "." in upper or ":" in upper or "[" in upper or "]" in upper:
        return f"{upper}/LB"
    return f"{upper}.OLB/LB"


def generate_tkb_file_content(target: Dict[str, Any], config_tkb: Optional[Dict[str, Any]] = None) -> str:
    """Generates the content for a TKB indirect command file (.TKB).

    Mirrors src/core/tkb.ts:generateTkbFileContent so releases built without
    the extension produce byte-for-byte identical Task Builder command files.
    """
    output = target.get("output")
    artifact_base = str(rsx_basename(output) if output else (target.get("name") or "")).upper()
    tkb: Dict[str, Any] = target.get("tkb") or {}

    overlay_file = tkb.get("overlay")
    is_overlay_mode = bool(overlay_file)

    if is_overlay_mode and tkb.get("libs"):
        raise ValueError(
            f'Target "{target.get("name")}": "overlay" and "libs" are mutually exclusive. '
            f'When using overlay mode (/MP), library references must be in the ODL file, not in tkb.libs.'
        )

    sources = [
        Path(s).stem.upper()
        for s in (target.get("sources") or [])
        if isinstance(s, str)
    ]

    lines: List[str] = []
    map_switches_list = tkb.get("mapSwitches") or []
    map_switches = f"/{'/'.join(map_switches_list)}" if map_switches_list else "/-SP"

    stb_switches = list(tkb.get("stbSwitches") or []) + list((config_tkb or {}).get("stbSwitches") or [])
    has_stb = "stbSwitches" in tkb or "stbSwitches" in (config_tkb or {})
    stb_output = (
        f",{artifact_base}.STB" + (f"/{'/'.join(s.upper() for s in stb_switches)}" if stb_switches else "")
        if has_stb
        else ""
    )

    task_switches = list(tkb.get("taskSwitches") or []) + list((config_tkb or {}).get("taskSwitches") or [])
    switch_str = f"/{'/'.join(s.upper() for s in task_switches)}" if task_switches else ""

    if is_overlay_mode:
        odl_base = Path(overlay_file).stem.upper()
        lines.append(f"{artifact_base}.TSK{switch_str},{artifact_base}.MAP{map_switches}{stb_output}={odl_base}/MP")
    else:
        pre_libs = [
            normalize_library_input(entry)
            for entry in (list(tkb.get("preLibs") or []) + list((config_tkb or {}).get("preLibs") or []))
            if entry and entry.strip()
        ]

        input_objs = [f"{s}.OBJ" for s in sources]
        remote_root = target.get("remoteRoot")
        if input_objs and should_prefix_first_object_after_pre_libs(remote_root, pre_libs):
            input_objs[0] = f"{render_tkb_remote_root_prefix(remote_root)}{input_objs[0]}"

        olbs = [
            normalize_library_input(lib["output"])
            for lib in (target.get("libraries") or [])
            if isinstance(lib, dict) and str(lib.get("type") or "").lower() == "olb" and lib.get("output")
        ]

        tkb_libs = [
            normalize_library_input(entry)
            for entry in (tkb.get("libs") or [])
            if entry and entry.strip()
        ]

        all_inputs_list: List[str] = []
        seen_inputs = set()
        for item in [*pre_libs, *input_objs, *olbs, *tkb_libs]:
            if item and item.strip() and item not in seen_inputs:
                seen_inputs.add(item)
                all_inputs_list.append(item)

        # First line: EXE,MAP=INPUTS, wrapped at ~80 chars using TKB's
        # trailing-comma continuation convention.
        current_line = f"{artifact_base}.TSK{switch_str},{artifact_base}.MAP{map_switches}{stb_output}="
        for i, input_item in enumerate(all_inputs_list):
            is_last = i == len(all_inputs_list) - 1
            next_part = input_item + ("" if is_last else ",")

            if len(current_line) + len(next_part) > 78:
                if not current_line.endswith("=") and not current_line.endswith(","):
                    current_line += ","
                lines.append(current_line)
                current_line = next_part
            else:
                current_line += next_part
        lines.append(current_line)

    has_options = bool(tkb.get("task") or tkb.get("asg") or tkb.get("units") or tkb.get("uic") or tkb.get("options"))
    if has_options:
        if not is_overlay_mode:
            lines.append("/")

        if tkb.get("task"):
            task_name = tkb["task"].upper()
            if not task_name.startswith("...") and len(task_name) <= 3:
                task_name = f"...{task_name}"
            lines.append(f"TASK={task_name}")
        for asg in (tkb.get("asg") or []):
            lines.append(f"ASG={asg.upper()}")
        if tkb.get("uic"):
            lines.append(f"UIC={tkb['uic'].upper()}")
        if tkb.get("units"):
            lines.append(f"UNITS={tkb['units']}")
        for opt in (tkb.get("options") or []):
            lines.append(opt.upper())

    lines.append("//")  # End of TKB session pass

    return "\r\n".join(lines) + "\r\n"


def run_postprocess(cmd: str, cwd: Path, timeout_sec: int) -> PostProcessResult:
    result = PostProcessResult(configured=True, executed=True, command=cmd)
    try:
        completed = subprocess.run(
            cmd,
            cwd=str(cwd),
            shell=True,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        result.exitCode = completed.returncode
        result.stdout = completed.stdout or ""
        result.stderr = completed.stderr or ""
    except subprocess.TimeoutExpired as exc:
        result.exitCode = None
        result.timedOut = True
        result.stdout = exc.stdout or ""
        result.stderr = exc.stderr or ""
    return result


def run_target_host_build(
    target: Dict[str, Any],
    workspace_root: Path,
    result: ReleaseResult,
    timeout_sec: int,
) -> None:
    """Executes a target's hostBuild command in the workspace root.

    Mirrors the extension's build step 0 (src/commands/build.ts): output
    directories are created first, then the command runs with the workspace
    root as its working directory. Bundle targets (and any other target with
    a hostBuild section) rely on this to generate files that are then copied
    into the release tree via hostBuild.outputs.
    """
    host_build = target.get("hostBuild")
    if not isinstance(host_build, dict):
        return
    command = host_build.get("command")
    if not isinstance(command, str) or not command.strip():
        return

    target_name = str(target.get("name") or "")
    hb = HostBuildResult(target=target_name, command=command.strip())
    result.hostBuilds.append(hb)

    outputs = host_build.get("outputs")
    if isinstance(outputs, list):
        for out in outputs:
            if not isinstance(out, str) or not out or is_rsx_resident(out):
                continue
            try:
                resolve_local_path(out, workspace_root).parent.mkdir(parents=True, exist_ok=True)
            except OSError:
                pass

    try:
        completed = subprocess.run(
            hb.command,
            cwd=str(workspace_root),
            shell=True,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        hb.executed = True
        hb.exitCode = completed.returncode
        if completed.returncode != 0:
            stderr = (completed.stderr or "").strip()
            detail = f": {stderr}" if stderr else ""
            result.warnings.append(
                f'hostBuild for target "{target_name}" failed with exit code {completed.returncode}{detail}'
            )
    except subprocess.TimeoutExpired:
        hb.executed = True
        hb.timedOut = True
        result.warnings.append(f'hostBuild for target "{target_name}" timed out')
    except OSError as exc:
        result.warnings.append(f'hostBuild for target "{target_name}" failed to start: {exc}')


def build_target_tkb_file(
    target: Dict[str, Any],
    config: str,
    group_dir: Path,
    unix_name: str,
    workspace_root: Path,
    result: ReleaseResult,
) -> None:
    """Creates the .TKB Task Builder command file for a target in the release tree.

    Mirrors the extension's recipe (src/remotes/transfer.ts): if a local
    tkb.commandFile exists, copy it verbatim; otherwise generate one from the
    build model using the same logic as src/core/tkb.ts.
    """
    tkb = target.get("tkb")
    if not isinstance(tkb, dict):
        return

    command_file = tkb.get("commandFile")
    local_tkb_path: Optional[Path] = None
    if isinstance(command_file, str) and command_file:
        candidate = resolve_local_path(command_file, workspace_root)
        if candidate.exists() and candidate.is_file():
            local_tkb_path = candidate

    if local_tkb_path is not None:
        rsx_name = rsx_basename(str(local_tkb_path)).lower()
        ext = local_tkb_path.suffix.lower() or ".tkb"
        dest_path = group_dir / f"{rsx_name}{ext}"
        try:
            shutil.copyfile(local_tkb_path, dest_path)
            result.files.append(CopiedFile(src=command_file, dst=f"{unix_name}/{rsx_name}{ext}"))
        except OSError as exc:
            result.warnings.append(f"Failed to copy {command_file} to {dest_path}: {exc}")
        return

    config_entry = (target.get("configs") or {}).get(config)
    config_tkb = config_entry.get("tkb") if isinstance(config_entry, dict) else None

    tkb_name = (
        rsx_basename(command_file)
        if isinstance(command_file, str) and command_file
        else str(target.get("name") or "").upper()
    )
    if not tkb_name:
        result.warnings.append(f'Target "{target.get("name")}" has a "tkb" section but no usable command file name')
        return

    try:
        content = generate_tkb_file_content(target, config_tkb)
    except ValueError as exc:
        result.warnings.append(str(exc))
        return

    dest_path = group_dir / f"{tkb_name.lower()}.tkb"
    try:
        dest_path.write_bytes(content.encode("utf-8"))
        result.files.append(
            CopiedFile(src=f"<generated:{target.get('name')}>", dst=f"{unix_name}/{tkb_name.lower()}.tkb")
        )
    except OSError as exc:
        result.warnings.append(f"Failed to write generated TKB command file {dest_path}: {exc}")


def build_release_tree(
    model: Dict[str, Any],
    release_root: Path,
    workspace_root: Path,
    strict: bool,
    config: str = "REL",
    run_host_builds: bool = True,
    host_build_timeout: int = 300,
) -> ReleaseResult:
    result = ReleaseResult(releaseRoot=str(release_root))

    shutil.rmtree(release_root, ignore_errors=True)
    release_root.mkdir(parents=True, exist_ok=True)

    targets = model.get("targets")
    if not isinstance(targets, list) or not targets:
        result.warnings.append("No targets in build model")
        if strict:
            raise RuntimeError("Strict mode: no targets in build model")
        return result

    # Host build step: generate local files (e.g. bundle targets that convert
    # README.md to readme.txt) before inputs are collected and copied.
    if run_host_builds:
        for target in targets:
            if isinstance(target, dict):
                run_target_host_build(target, workspace_root, result, host_build_timeout)

    groups: Dict[str, List[Dict[str, Any]]] = {}
    for target in targets:
        if not isinstance(target, dict):
            result.warnings.append("Skipping non-object target entry")
            continue
        resolved_root = normalize_setdef_directory(str(target.get("remoteRoot") or ""))
        groups.setdefault(resolved_root, []).append(target)

    for remote_root, group_targets in groups.items():
        unix_name = remote_root_to_unix_name(remote_root)
        group_dir = release_root / unix_name
        group_dir.mkdir(parents=True, exist_ok=True)
        result.subdirs.append(unix_name)

        ordered_specs: List[str] = []
        seen_specs = set()
        for target in group_targets:
            for spec in collect_local_inputs(target):
                if spec not in seen_specs:
                    seen_specs.add(spec)
                    ordered_specs.append(spec)

        for spec in ordered_specs:
            if is_rsx_resident(spec):
                continue
            if is_makefile_path(spec):
                continue

            local_path = resolve_local_path(spec, workspace_root)
            if not local_path.exists() or not local_path.is_file():
                result.warnings.append(f"Local file not found: {local_path}")
                continue

            rsx_name = rsx_basename(str(local_path)).lower()
            ext = local_path.suffix.lower()
            remote_file_name = f"{rsx_name}{ext}"

            if remote_file_name == "makefile":
                continue

            dest_path = group_dir / remote_file_name
            try:
                shutil.copyfile(local_path, dest_path)
                result.files.append(CopiedFile(src=spec, dst=f"{unix_name}/{remote_file_name}"))
            except OSError as exc:
                result.warnings.append(f"Failed to copy {spec} to {dest_path}: {exc}")

        for target in group_targets:
            build_target_tkb_file(target, config, group_dir, unix_name, workspace_root, result)

    if strict and result.warnings:
        raise RuntimeError("Strict mode: warnings encountered during release tree build")

    return result


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Create a release snapshot tree from rsx11m.build.json (without makefile generation)."
    )
    parser.add_argument(
        "--model",
        default="./rsx11m.build.json",
        help="Path to build model JSON (default: ./rsx11m.build.json)",
    )
    parser.add_argument(
        "--workspace-root",
        default=".",
        help="Workspace root for resolving relative paths (default: current directory)",
    )
    parser.add_argument(
        "--release-root",
        default="./.vscode/rsx11m/targets/release",
        help="Output release root (default: ./.vscode/rsx11m/targets/release)",
    )
    parser.add_argument(
        "--run-postprocess",
        action="store_true",
        help="Run model.release.postProcess in release root after snapshot creation",
    )
    parser.add_argument(
        "--skip-hostbuild",
        action="store_true",
        help="Do not run target hostBuild commands before collecting inputs",
    )
    parser.add_argument(
        "--hostbuild-timeout",
        type=int,
        default=300,
        help="Per-target hostBuild timeout in seconds (default: 300)",
    )
    parser.add_argument(
        "--postprocess-timeout",
        type=int,
        default=300,
        help="Postprocess timeout in seconds (default: 300)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat warnings as failures",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON summary",
    )
    return parser.parse_args(argv)


def print_human_summary(result: ReleaseResult) -> None:
    print(f"release root: {result.releaseRoot}")
    print(f"subdirectories: {len(result.subdirs)}")
    if result.subdirs:
        print("  " + ", ".join(result.subdirs))
    for hb in result.hostBuilds:
        if not hb.executed:
            status = "not executed"
        elif hb.timedOut:
            status = "timed out"
        else:
            status = f"exit code {hb.exitCode}"
        print(f"hostbuild [{hb.target}]: {status} ({hb.command})")
    print(f"files copied: {len(result.files)}")
    print(f"warnings: {len(result.warnings)}")
    for warning in result.warnings:
        print(f"  warning: {warning}")

    pp = result.postProcess
    if not pp.configured:
        print("postprocess: not configured")
    elif not pp.executed:
        print("postprocess: configured but not executed")
    elif pp.timedOut:
        print("postprocess: timed out")
    else:
        print(f"postprocess: exit code {pp.exitCode}")


def print_json_summary(result: ReleaseResult) -> None:
    obj = asdict(result)
    print(json.dumps(obj, indent=2))


def load_model(model_path: Path) -> Dict[str, Any]:
    try:
        return json.loads(model_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ValueError(f"Build model not found: {model_path}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in build model {model_path}: {exc}") from exc


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)

    workspace_root = Path(args.workspace_root).resolve()
    model_path = Path(args.model)
    if not model_path.is_absolute():
        model_path = (workspace_root / model_path).resolve()

    release_root = Path(args.release_root)
    if not release_root.is_absolute():
        release_root = (workspace_root / release_root).resolve()

    try:
        model = load_model(model_path)
    except ValueError as exc:
        if args.json:
            error_obj = {"error": str(exc), "exitCode": 2}
            print(json.dumps(error_obj, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        result = build_release_tree(
            model=model,
            release_root=release_root,
            workspace_root=workspace_root,
            strict=args.strict,
            run_host_builds=not args.skip_hostbuild,
            host_build_timeout=args.hostbuild_timeout,
        )

        post_cmd = None
        release_section = model.get("release")
        if isinstance(release_section, dict):
            value = release_section.get("postProcess")
            if isinstance(value, str) and value.strip():
                post_cmd = value.strip()

        if post_cmd:
            result.postProcess.configured = True
            if args.run_postprocess:
                pp_result = run_postprocess(post_cmd, release_root, args.postprocess_timeout)
                result.postProcess = pp_result
                if pp_result.timedOut or pp_result.exitCode not in (0,):
                    if args.json:
                        print_json_summary(result)
                    else:
                        print_human_summary(result)
                        if pp_result.stdout:
                            print("postprocess stdout:")
                            print(pp_result.stdout.rstrip())
                        if pp_result.stderr:
                            print("postprocess stderr:")
                            print(pp_result.stderr.rstrip(), file=sys.stderr)
                    return 1
            else:
                result.postProcess.executed = False

        if args.json:
            print_json_summary(result)
        else:
            print_human_summary(result)

        return 0
    except RuntimeError as exc:
        if args.json:
            error_obj = {"error": str(exc), "exitCode": 1}
            print(json.dumps(error_obj, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
