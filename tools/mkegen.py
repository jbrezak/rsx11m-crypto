#!/usr/bin/env python3
import argparse
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

MKE_MAX_PHYSICAL_LINE_LENGTH = 72

# Per docs/MKE.DOC section 3.7: "Command lines in RSX cannot normally be
# more than 80 characters. If a longer command line is created by MKE, it
# will fail immediately." Lines over this limit must use the indirect
# '@' / '^Z' pattern instead.
RSX_COMMAND_LINE_MAX_LENGTH = 80


@dataclass
class Rule:
    target: str
    deps: List[str] = field(default_factory=list)
    commands: List[str] = field(default_factory=list)
    # Include-file lists: written once as variables and shared by the rules.
    shared: List[Tuple[str, ...]] = field(default_factory=list)


# An include list of at least this many files that more than one rule depends
# on is written as variables.
SHARED_MIN_DEPS = 4


def normalize_ext(ext: Optional[str], fallback: str) -> str:
    value = (ext.strip().upper() if ext and ext.strip() else fallback.upper())
    return value if value.startswith(".") else f".{value}"


def is_bp2_source_ext(ext: str) -> bool:
    return ext in {".BP2", ".B2S", ".BAS"}


def build_bp2_flags(flags) -> str:
    default_flags = ["LIST", "CROSS"]
    if isinstance(flags, str):
        tokens = [t.strip() for t in flags.strip().split("/") if t.strip()]
    elif isinstance(flags, list):
        tokens = [str(t).strip() for t in flags if isinstance(t, str) and str(t).strip()]
    else:
        tokens = []
    if not tokens:
        return ""
    upper = {t.upper() for t in tokens}
    for d in default_flags:
        if d not in upper:
            tokens.append(d)
    return "/".join(tokens)


def strip_switches(value: str) -> str:
    slash = value.find("/")
    return value[:slash] if slash >= 0 else value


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


def to_artifact_name(spec: Optional[str], default_base: str, default_ext: str) -> str:
    if not spec or not spec.strip():
        return f"{default_base.upper()}{normalize_ext(None, default_ext)}"
    cleaned = strip_switches(spec.strip())
    ext = Path(cleaned).suffix
    base = rsx_basename(cleaned) or default_base
    return f"{base.upper()}{normalize_ext(ext, default_ext)}"


def to_generated_tkb_name(target: dict) -> str:
    output = target.get("output")
    if output and str(output).strip():
        base = rsx_basename(strip_switches(str(output).strip()))
    else:
        base = rsx_basename(str(target.get("name") or ""))
    return f"{base.upper()}.TKB"


def to_source_name(source: str, default_ext: str = ".MAC") -> str:
    cleaned = strip_switches(Path(source).name)
    ext = Path(cleaned).suffix
    base = rsx_basename(cleaned)
    return f"{base.upper()}{normalize_ext(ext, default_ext)}"


def to_object_name(source: str) -> str:
    return f"{rsx_basename(source).upper()}.OBJ"


def to_object_name_from_base(base: str) -> str:
    return f"{base.strip().upper()}.OBJ"


def normalize_include_deps(paths: Optional[List[str]]) -> List[str]:
    if not paths:
        return []
    return [to_source_name(entry) for entry in paths if to_source_name(entry)]


def parse_sources(sources) -> List[Tuple[str, dict]]:
    if not sources:
        return []
    parsed: List[Tuple[str, dict]] = []
    idx = 0
    while idx < len(sources):
        cur = sources[idx]
        if isinstance(cur, str):
            nxt = sources[idx + 1] if idx + 1 < len(sources) else None
            if isinstance(nxt, dict):
                parsed.append((cur, nxt))
                idx += 2
            else:
                parsed.append((cur, {}))
                idx += 1
        else:
            idx += 1
    return parsed


def dedupe(values: List[str]) -> List[str]:
    seen = set()
    ordered: List[str] = []
    for value in values:
        key = value.strip().upper()
        if not key or key in seen:
            continue
        seen.add(key)
        ordered.append(key)
    return ordered


def wrap_mke_header_with_deps(header: str, deps: List[str], max_len: int = MKE_MAX_PHYSICAL_LINE_LENGTH) -> List[str]:
    normalized_header = header.rstrip()
    tokens = [d.strip() for d in deps if d and d.strip()]
    if not tokens:
        return [normalized_header]

    wrapped: List[str] = []
    token_index = 0
    line_prefix = normalized_header

    while token_index < len(tokens):
        current = line_prefix
        line_start_index = token_index

        while token_index < len(tokens):
            candidate = f"{current} {tokens[token_index]}"
            has_more_after_candidate = token_index < len(tokens) - 1
            allowed_length = (max_len - 1) if has_more_after_candidate else max_len
            if len(candidate) > allowed_length:
                break
            current = candidate
            token_index += 1

        if token_index == line_start_index:
            current = f"{current} {tokens[token_index]}"
            token_index += 1

        has_more = token_index < len(tokens)
        wrapped.append(f"{current}\\" if has_more else current)
        line_prefix = " "

    return wrapped


def wrap_indirect_command_args(tokens: List[str], max_len: int = RSX_COMMAND_LINE_MAX_LENGTH) -> List[str]:
    lines: List[str] = []
    token_index = 0

    while token_index < len(tokens):
        current = tokens[token_index]
        token_index += 1

        while token_index < len(tokens):
            candidate = f"{current},{tokens[token_index]}"
            has_more_after_candidate = token_index < len(tokens) - 1
            allowed_length = (max_len - 1) if has_more_after_candidate else max_len
            if len(candidate) > allowed_length:
                break
            current = candidate
            token_index += 1

        has_more = token_index < len(tokens)
        lines.append(f"{current},-" if has_more else current)

    return lines


def normalize_mac_library_spec(spec: str) -> str:
    value = spec.strip()
    if not value:
        return ""
    if "[" in value or ":" in value:
        return value.upper()
    return rsx_basename(value).upper()


def normalize_mac_additional_input(spec: str) -> str:
    value = spec.strip()
    if not value:
        return ""
    path_part = strip_switches(value)
    switch_part = value[len(path_part):]
    if "[" in path_part or ":" in path_part:
        return f"{path_part.upper()}{switch_part.upper()}"
    base = rsx_basename(path_part)
    return f"{base.upper()}{switch_part.upper()}"


def extract_rsx_directory_specifier(spec: str) -> Optional[str]:
    cleaned = spec.strip().upper()
    if not cleaned:
        return None
    no_switches = strip_switches(cleaned)
    import re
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


def normalize_setdef_directory(value: str) -> str:
    v = (value or "").strip().upper()
    if not v:
        return ""
    while v.endswith(":"):
        v = v[:-1]
    while v.endswith("/"):
        v = v[:-1]
    return v


def remote_root_to_unix_name(remote_root: str) -> str:
    if not remote_root:
        return "root"

    import re
    m = re.search(r"\[([^\]]+)\]", remote_root)
    if m:
        name = re.sub(r"[^a-z0-9._-]", "_", m.group(1).lower())
        return name or "root"

    name = re.sub(r"^[A-Za-z]+:", "", remote_root)
    name = re.sub(r"[^a-z0-9._-]", "_", name.lower())
    return name or "root"


def group_targets_by_remote_root(model: dict) -> List[Tuple[str, str, List[dict]]]:
    groups: Dict[str, List[dict]] = {}
    for target in (model.get("targets") or []):
        if not isinstance(target, dict):
            continue
        normalized = normalize_setdef_directory(str(target.get("remoteRoot") or ""))
        groups.setdefault(normalized, []).append(target)

    ordered: List[Tuple[str, str, List[dict]]] = []
    for remote_root in sorted(groups.keys()):
        ordered.append((remote_root, remote_root_to_unix_name(remote_root), groups[remote_root]))
    return ordered


def resolve_mac_source_ref(base_name: str, target: dict, libraries: List[str], additional_inputs: List[str]) -> str:
    raw_prefix = (target.get("remoteRoot") or "").strip()
    if not raw_prefix:
        return base_name

    last_explicit_dir = None
    for entry in libraries + additional_inputs:
        d = extract_rsx_directory_specifier(entry)
        if d:
            last_explicit_dir = d

    if not last_explicit_dir:
        return base_name

    target_dir = normalize_setdef_directory(raw_prefix)
    input_dir = normalize_setdef_directory(last_explicit_dir)
    if input_dir == target_dir:
        return base_name

    connector = "" if raw_prefix.endswith(":") or raw_prefix.endswith("]") or raw_prefix.endswith("/") else "/"
    return f"{raw_prefix}{connector}{base_name}"


def generate_mac_command_line(
    sources: List[str],
    libraries: List[str],
    additional_inputs: List[str],
    output_name: str,
    flags: str,
) -> str:
    flags_str = f"/{flags.upper()}" if flags else ""
    normalized_libs = []
    seen = set()
    for lib in libraries:
        up = lib.upper()
        if up not in seen:
            seen.add(up)
            normalized_libs.append(up)
    lib_parts = [l if l.endswith("/ML") else f"{l}/ML" for l in normalized_libs]
    all_inputs = lib_parts + [i.upper() for i in additional_inputs] + [s.upper() for s in sources]
    input_str = ",".join(all_inputs)
    single_line = f"mac {output_name},{output_name}={input_str}{flags_str}"
    if len(single_line) <= RSX_COMMAND_LINE_MAX_LENGTH:
        return single_line

    tokens = [output_name, f"{output_name}={all_inputs[0]}"] + all_inputs[1:]
    tokens[-1] = f"{tokens[-1]}{flags_str}"
    arg_lines = wrap_indirect_command_args(tokens)
    return "\n".join(["mac @"] + arg_lines + ["^Z"])


def target_output_artifact(target: dict) -> Optional[str]:
    ttype = (target.get("type") or "task").lower()
    if ttype == "bundle":
        return None
    if ttype == "mlb":
        return to_artifact_name(target.get("output"), target["name"], ".MLB")
    if ttype == "olb":
        nested_olb = None
        for lib in (target.get("libraries") or []):
            if (lib.get("type") or "").lower() == "olb":
                nested_olb = lib
                break
        nested_output = nested_olb.get("output") if nested_olb else None
        return to_artifact_name(target.get("output") or nested_output, target["name"], ".OLB")
    if target.get("tkb") or ttype in {"task", "common"}:
        return to_artifact_name(target.get("output"), target["name"], ".TSK")
    if target.get("output"):
        ext = Path(target["output"]).suffix or ".TSK"
        return to_artifact_name(target["output"], target["name"], ext)
    return None


def library_output_artifact(target: dict, library: dict) -> str:
    ltype = (library.get("type") or "").lower()
    fallback = library.get("name") or f"{target['name']}_{ltype}"
    ext = ".MLB" if ltype == "mlb" else ".OLB"
    return to_artifact_name(library.get("output"), fallback, ext)


def generate_mke_from_model(model: dict, config_name: Optional[str] = None, workspace_root: Optional[str] = None,
                            emit: Optional[List[dict]] = None) -> Tuple[str, List[str], List[str]]:
    """Generate a makefile for the targets in emit (default: all of the model's).
    Dependencies on targets left out keep their output names, with no rule."""
    _ = (config_name, workspace_root)
    targets = model.get("targets") or []
    emitted = targets if emit is None else emit

    target_map: Dict[str, dict] = {}
    library_owner: Dict[str, str] = {}
    library_output_by_name: Dict[str, str] = {}
    output_by_target: Dict[str, str] = {}

    for target in targets:
        key = target.get("name", "").strip().lower()
        if not key:
            continue
        if key in target_map:
            raise RuntimeError(f"Duplicate build target name '{target.get('name')}'.")
        target_map[key] = target

        output = target_output_artifact(target)
        if output:
            output_by_target[key] = output

        for library in (target.get("libraries") or []):
            lib_name = (library.get("name") or "").strip().lower()
            if not lib_name:
                continue
            if lib_name in library_owner:
                raise RuntimeError(f"Duplicate library name '{library.get('name')}'.")
            library_owner[lib_name] = key
            library_output_by_name[lib_name] = library_output_artifact(target, library)

    all_outputs = dedupe([
        output_by_target.get((target.get("name") or "").strip().lower(), "")
        for target in emitted
        if output_by_target.get((target.get("name") or "").strip().lower(), "")
    ])

    rules: Dict[str, Rule] = {}
    rule_order: List[str] = []

    def ensure_rule(target_name: str) -> Rule:
        key = target_name.upper()
        if key in rules:
            return rules[key]
        created = Rule(target=key)
        rules[key] = created
        rule_order.append(key)
        return created

    def append_rule(target_name: str, deps: List[str], commands: List[str],
                    shared: Optional[List[str]] = None) -> None:
        rule = ensure_rule(target_name)
        rule.deps = dedupe(rule.deps + deps)
        if shared:
            group = tuple(dedupe(shared))
            if group not in rule.shared:
                rule.shared.append(group)
        if not rule.commands and commands:
            rule.commands = commands

    def resolve_dependency_outputs(depends_on: Optional[List[str]]) -> List[str]:
        resolved: List[str] = []
        for dep_raw in (depends_on or []):
            dep = str(dep_raw).strip().lower()
            if not dep:
                continue
            if dep in output_by_target:
                resolved.append(output_by_target[dep])
                continue
            if dep in library_output_by_name:
                resolved.append(library_output_by_name[dep])
                continue
            owner = library_owner.get(dep)
            if owner and owner in output_by_target:
                resolved.append(output_by_target[owner])
        return resolved

    def add_object_rule(target: dict, source: str, source_cfg: dict, object_base: Optional[str] = None, extra_deps: Optional[List[str]] = None) -> str:
        source_name = to_source_name(source)
        object_name = to_object_name_from_base(object_base) if object_base else to_object_name(source)
        ext = Path(source_name).suffix.upper()
        extra_deps = extra_deps or []

        if is_bp2_source_ext(ext):
            bp2_flags = build_bp2_flags(source_cfg.get("flags"))
            if object_name != to_object_name(source):
                compile_cmd = f"BP2 @\nOLD $<\nCOMPILE $./{bp2_flags}"
            else:
                compile_cmd = f"BP2 $./{bp2_flags}" if bp2_flags else f"BP2 {source_name}"
        elif ext == ".C":
            compile_cmd = f"CC {source_name}"
        elif ext in {".F", ".FOR", ".F77"}:
            compile_cmd = f"FOR {source_name}"
        else:
            base = rsx_basename(source_name).upper()
            macro_libraries = [
                normalize_mac_library_spec(entry)
                for entry in (target.get("macroLibraries") or [])
                if normalize_mac_library_spec(entry)
            ]
            merged_inputs = (target.get("additionalFiles") or []) + (source_cfg.get("additionalFiles") or [])
            additional_inputs = [
                normalize_mac_additional_input(entry)
                for entry in merged_inputs
                if normalize_mac_additional_input(entry)
            ]
            source_ref = resolve_mac_source_ref(base, target, macro_libraries, additional_inputs)
            compile_cmd = generate_mac_command_line([source_ref], macro_libraries, additional_inputs, base, "").replace("mac ", "MAC ", 1)

        append_rule(object_name, [source_name] + extra_deps, [compile_cmd], extra_deps)
        if is_bp2_source_ext(ext) and build_bp2_flags(source_cfg.get("flags")):
            append_rule(object_name, ["MAKEFILE."], [])
        return object_name

    for target in emitted:
        target_key = (target.get("name") or "").strip().lower()
        if not target_key:
            continue

        ttype = (target.get("type") or "task").lower()
        if ttype == "bundle":
            # Bundles stage files (for example .CMD scripts) and are not buildable.
            continue

        parsed_sources = parse_sources(target.get("sources"))
        target_objects: List[str] = []
        target_include_deps = normalize_include_deps(target.get("includeFiles"))

        for source, source_cfg in parsed_sources:
            object_base = target.get("name") if len(parsed_sources) == 1 and ttype in {"task", "common"} else None
            target_objects.append(add_object_rule(target, source, source_cfg, object_base, target_include_deps))

        nested_library_outputs: List[str] = []
        for library in (target.get("libraries") or []):
            artifact = library_output_artifact(target, library)
            nested_library_outputs.append(artifact)
            ltype = (library.get("type") or "").lower()
            lib_dependency_outputs = resolve_dependency_outputs(library.get("dependsOn"))

            if ltype == "mlb":
                source_names = [to_source_name(source) for source in (library.get("sources") or [])]
                commands = [f"LBR {artifact}/CR::::MAC"] + [f"LBR {artifact}/RP={s}" for s in source_names]
                append_rule(artifact, lib_dependency_outputs + source_names, commands)
            else:
                library_objects: List[str] = []
                inc_deps = normalize_include_deps(library.get("includeFiles"))
                for source in (library.get("sources") or []):
                    library_objects.append(add_object_rule(target, source, {}, None, inc_deps))
                commands = [f"LBR {artifact}/CR"] + [f"LBR {artifact}/RP={rsx_basename(obj).upper()}" for obj in library_objects]
                # Explicit dependsOn entries (e.g. a macro library other sources need) must
                # come first so MKE builds them before the objects that implicitly require them.
                append_rule(artifact, lib_dependency_outputs + library_objects, commands)

        dependency_outputs = resolve_dependency_outputs(target.get("dependsOn"))

        ttype = (target.get("type") or "task").lower()
        if ttype == "mlb":
            output = output_by_target.get(target_key)
            if not output:
                continue
            source_names = [to_source_name(source) for source, _ in parsed_sources]
            commands = [f"LBR {output}/CR::::MAC"] + [f"LBR {output}/RP={s}" for s in source_names]
            append_rule(output, source_names + dependency_outputs, commands)
            continue

        if ttype == "olb" and not (target.get("libraries") or []):
            output = output_by_target.get(target_key)
            if not output:
                continue
            commands = [f"LBR {output}/CR"] + [f"LBR {output}/RP={rsx_basename(obj).upper()}" for obj in target_objects]
            append_rule(output, target_objects + dependency_outputs, commands)
            continue

        if target.get("tkb") or ttype in {"task", "common"}:
            output = output_by_target.get(target_key)
            if not output:
                continue
            tkb_artifact = to_generated_tkb_name(target)
            commands = [f"TKB @{tkb_artifact}"]
            append_rule(output, target_objects + nested_library_outputs + dependency_outputs + [tkb_artifact], commands)

    lines: List[str] = []
    variable_counter = 1

    def render_header(header_name: str, deps: List[str]) -> List[str]:
        nonlocal variable_counter
        normalized_deps = dedupe(deps)
        direct = wrap_mke_header_with_deps(f"{header_name}:", normalized_deps)
        if len(direct) == 1:
            return direct

        local_var_lines: List[str] = []
        var_prefix = "ALL" if header_name.upper() == "ALL" else "DEP"
        var_refs: List[str] = []
        dep_index = 0
        while dep_index < len(normalized_deps):
            var_name = f"{var_prefix}{variable_counter}"
            variable_counter += 1
            current = f"{var_name} ="
            packed_any = False

            while dep_index < len(normalized_deps):
                candidate = f"{current} {normalized_deps[dep_index]}"
                if len(candidate) > MKE_MAX_PHYSICAL_LINE_LENGTH:
                    break
                current = candidate
                dep_index += 1
                packed_any = True

            if not packed_any:
                current = f"{current} {normalized_deps[dep_index]}"
                dep_index += 1

            local_var_lines.append(current)
            var_refs.append(f"$({var_name})")

        return local_var_lines + wrap_mke_header_with_deps(f"{header_name}:", var_refs)

    lines.append("; Generated by RSX-11M VS Code extension from rsx11m.build.json")
    lines.append("")
    lines.extend(render_header("all", all_outputs))
    lines.append("")

    uses: Dict[Tuple[str, ...], int] = {}
    for rule in rules.values():
        for group in rule.shared:
            uses[group] = uses.get(group, 0) + 1
    group_refs: Dict[Tuple[str, ...], List[str]] = {}

    def shared_refs(group: Tuple[str, ...]) -> List[str]:
        """The variables holding group, defining them the first time."""
        nonlocal variable_counter
        if group not in group_refs:
            refs: List[str] = []
            current = ""
            for dep in group:
                if current and len(f"{current} {dep}") > MKE_MAX_PHYSICAL_LINE_LENGTH:
                    lines.append(current)
                    current = ""
                if not current:
                    current = f"INC{variable_counter} ="
                    refs.append(f"$(INC{variable_counter})")
                    variable_counter += 1
                current = f"{current} {dep}"
            lines.append(current)
            group_refs[group] = refs
        return group_refs[group]

    for rule_name in rule_order:
        rule = rules.get(rule_name)
        if not rule:
            continue
        deps = dedupe(rule.deps)
        for group in rule.shared:
            if len(group) >= SHARED_MIN_DEPS and uses[group] > 1:
                # The first dependency stays: it is what $< names.
                deps = deps[:1] + [d for d in deps[1:] if d not in group] + shared_refs(group)
        lines.extend(render_header(rule.target, deps))
        for command in rule.commands:
            for command_line in command.splitlines():
                lines.append(f"\t{command_line}")
        lines.append("")

    lines.append("clean:")
    lines.append("\t-PIP *.OBJ;*/DE")
    lines.append("\t-PIP *.LST;*/DE")
    lines.append("\t-PIP *.MAP;*/DE")
    lines.append("")

    return "\n".join(lines), all_outputs, list(rule_order)


def select_targets(model: dict, names: List[str]) -> List[dict]:
    """The named targets and everything they depend on, in model order.
    dependsOn may name a target or a library inside one."""
    by_name: Dict[str, dict] = {}
    for target in (model.get("targets") or []):
        by_name[str(target.get("name") or "").strip().lower()] = target
    for target in (model.get("targets") or []):
        for library in (target.get("libraries") or []):
            by_name.setdefault(str(library.get("name") or "").strip().lower(), target)

    chosen: Set[int] = set()
    pending = list(names)
    while pending:
        name = pending.pop().strip().lower()
        target = by_name.get(name)
        if target is None:
            if name in [n.strip().lower() for n in names]:
                raise RuntimeError(f"no build target named '{name}'")
            continue
        if id(target) in chosen:
            continue
        chosen.add(id(target))
        for owner in [target] + list(target.get("libraries") or []):
            pending.extend(str(dep) for dep in (owner.get("dependsOn") or []))
    return [t for t in (model.get("targets") or []) if id(t) in chosen]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate RSX-11M MKE makefile from rsx11m.build.json")
    parser.add_argument("--model", default="rsx11m.build.json", help="Path to build model JSON")
    parser.add_argument("--config", default=None, help="Build config name (e.g. DBG, PROD, REL)")
    parser.add_argument("--workspace-root", default=".", help="Workspace root path")
    parser.add_argument(
        "--outputRoot",
        default=None,
        help="Output root for per-remoteRoot directories (writes <outputRoot>/<remoteRootName>/makefile)",
    )
    parser.add_argument("--stdout", action="store_true", help="Write makefile to stdout")
    parser.add_argument(
        "--target", "--targets", action="append", default=[], metavar="NAME",
        help="Only NAME and what it depends on, written to NAME.mke "
             "(repeat, or give a comma list)",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    model_path = Path(args.model)
    if not model_path.exists():
        print(f"error: model file not found: {model_path}")
        return 2

    try:
        model = json.loads(model_path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"error: failed to parse model JSON: {exc}")
        return 2

    names = [n.strip() for value in args.target for n in value.split(",") if n.strip()]
    if names:
        try:
            model = dict(model, targets=select_targets(model, names))
        except RuntimeError as exc:
            print(f"error: {exc}")
            return 2

    grouped_targets = group_targets_by_remote_root(model)
    if not grouped_targets:
        print("error: no targets in model")
        return 1

    output_root = Path(args.outputRoot).resolve() if args.outputRoot else None
    if output_root:
        output_root.mkdir(parents=True, exist_ok=True)

    outputs = []
    for remote_root, remote_name, targets in grouped_targets:
        by_file: Dict[str, List[dict]] = {}
        for target in targets:
            # --target makes one self-contained file, whatever they name.
            group = names[0].lower() if names else str(target.get("makefile") or "")
            by_file.setdefault(group.strip().lower(), []).append(target)
        for group, members in sorted(by_file.items()):
            outputs.append((remote_root, remote_name, group, targets, members))

    if args.stdout and len(outputs) != 1:
        print("error: --stdout requires a model that yields one makefile")
        return 1

    for remote_root, remote_name, group, targets, members in outputs:
        # A group with nothing to build (a bundle's remoteRoot) gets no file.
        if group and not any(target_output_artifact(t) for t in members):
            continue
        sub_model = dict(model)
        sub_model["targets"] = targets
        try:
            content, _, _ = generate_mke_from_model(
                sub_model, config_name=args.config,
                workspace_root=args.workspace_root, emit=members)
        except Exception as exc:
            print(f"error: failed to generate makefile for remoteRoot '{remote_root}': {exc}")
            return 1
        # "clean" removes every object file: only the main makefile offers it.
        if group:
            content = content.split("\nclean:")[0] + "\n"

        if args.stdout:
            print(content)
            return 0

        if output_root:
            out_dir = output_root / remote_name
            out_dir.mkdir(parents=True, exist_ok=True)
            output_path = out_dir / (f"{group}.mke" if group else "makefile")
        else:
            output_path = Path.cwd() / (f"{group}.mke" if group else f"makefile.{remote_name}")

        output_path.write_text(content, encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
