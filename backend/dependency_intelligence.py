"""Conservative dependency inventory and Python static call-graph analysis.

Uploaded archives are inspected in memory. No uploaded code is executed and no
archive member is extracted to disk.
"""
from __future__ import annotations

import ast
import json
import re
import urllib.request
import urllib.error
import zipfile
from collections import defaultdict, deque
from io import BytesIO
from pathlib import PurePosixPath
from typing import Any
import xml.etree.ElementTree as ET

MAX_ARCHIVE_BYTES = 25 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 100 * 1024 * 1024
MAX_FILES = 5000
MAX_SOURCE_BYTES = 1_000_000
SKIP_PARTS = {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__", ".tox"}


def _safe_members(archive: zipfile.ZipFile):
    infos = archive.infolist()
    if len(infos) > MAX_FILES:
        raise ValueError(f"Archive contains too many entries (maximum {MAX_FILES}).")
    total = 0
    accepted = []
    for info in infos:
        path = PurePosixPath(info.filename)
        if path.is_absolute() or ".." in path.parts or "\\" in info.filename:
            continue
        if any(part in SKIP_PARTS for part in path.parts):
            continue
        if info.is_dir():
            continue
        total += max(0, info.file_size)
        if total > MAX_UNCOMPRESSED_BYTES:
            raise ValueError("Expanded archive exceeds the 100 MB analysis limit.")
        if info.file_size > MAX_SOURCE_BYTES:
            continue
        accepted.append(info)
    return accepted


def _parse_requirements(text: str) -> list[dict[str, str]]:
    result = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "-", "git+", "http:" , "https:")):
            continue
        line = line.split(";", 1)[0].strip()
        match = re.match(r"^([A-Za-z0-9_.-]+)\s*(?:===|==|~=|>=|<=|>|<)\s*([A-Za-z0-9_.+!-]+)", line)
        if match:
            result.append({"name": match.group(1), "version": match.group(2), "ecosystem": "PyPI"})
    return result


def _parse_package_lock(data: dict[str, Any]) -> list[dict[str, str]]:
    result = []
    packages = data.get("packages") or {}
    if isinstance(packages, dict):
        for path, item in packages.items():
            if not path or not isinstance(item, dict) or not item.get("version"):
                continue
            if "node_modules/" not in path:
                continue
            name = path.rsplit("node_modules/", 1)[-1]
            if name:
                result.append({"name": name, "version": str(item["version"]), "ecosystem": "npm"})
    if not result and isinstance(data.get("dependencies"), dict):
        def walk(deps):
            for name, item in deps.items():
                if isinstance(item, dict):
                    if item.get("version"):
                        result.append({"name": name, "version": str(item["version"]), "ecosystem": "npm"})
                    walk(item.get("dependencies") or {})
        walk(data["dependencies"])
    return result


def _parse_pom(text: str) -> list[dict[str, str]]:
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return []
    found = []
    for dependency in root.iter():
        if dependency.tag.split("}")[-1] != "dependency":
            continue
        values = {child.tag.split("}")[-1]: (child.text or "").strip() for child in dependency}
        if values.get("groupId") and values.get("artifactId") and values.get("version"):
            found.append({"name": f"{values['groupId']}:{values['artifactId']}", "version": values["version"], "ecosystem": "Maven"})
    return found


def _python_graph(sources: dict[str, str]):
    module_functions: dict[str, set[str]] = defaultdict(set)
    edges: dict[str, set[str]] = defaultdict(set)
    roots: set[str] = set()
    imports: dict[str, list[dict[str, Any]]] = defaultdict(list)
    parsed_files = 0
    parse_errors = []

    class Visitor(ast.NodeVisitor):
        def __init__(self, module: str, file: str):
            self.module, self.file = module, file
            self.scope = "<module>"
            self.functions: set[str] = set()
            self.calls: list[tuple[str, int, str]] = []
            self.imports: list[dict[str, Any]] = []

        def visit_FunctionDef(self, node):
            parent = self.scope
            qualified = f"{self.module}.{node.name}"
            self.functions.add(qualified)
            if node.name in {"main", "app", "create_app", "cli", "handler", "run"}:
                roots.add(qualified)
            if any((isinstance(d, ast.Call) and getattr(d.func, "attr", "") in {"get", "post", "put", "delete", "patch", "route"}) for d in node.decorator_list):
                roots.add(qualified)
            self.scope = qualified
            for child in node.body:
                self.visit(child)
            self.scope = parent

        visit_AsyncFunctionDef = visit_FunctionDef

        def _call_name(self, node):
            # Preserve qualified calls (for example requests.get) so an
            # advisory mapping for a package API is less likely to collide
            # with an unrelated function that happens to share its name.
            parts = []
            current = node
            while isinstance(current, ast.Attribute):
                parts.append(current.attr)
                current = current.value
            if isinstance(current, ast.Name):
                parts.append(current.id)
                return ".".join(reversed(parts))
            return None

        def visit_Call(self, node):
            name = self._call_name(node.func)
            if name:
                self.calls.append((self.scope, node.lineno, name))
            self.generic_visit(node)

        def visit_Import(self, node):
            for alias in node.names:
                self.imports.append({"module": alias.name, "alias": alias.asname, "line": node.lineno, "kind": "import"})

        def visit_ImportFrom(self, node):
            if node.module:
                for alias in node.names:
                    self.imports.append({"module": node.module, "symbol": alias.name, "alias": alias.asname, "line": node.lineno, "kind": "from_import"})

    all_function_names: dict[str, list[str]] = defaultdict(list)
    file_records = []
    all_call_sites = []
    for file, source in sources.items():
        if not file.endswith(".py"):
            continue
        try:
            tree = ast.parse(source, filename=file)
        except (SyntaxError, ValueError) as exc:
            parse_errors.append({"file": file, "reason": f"Python syntax could not be parsed at line {getattr(exc, 'lineno', '?')}"})
            continue
        parsed_files += 1
        module = re.sub(r"\.py$", "", file).replace("/", ".")
        module = re.sub(r"\.__init__$", "", module)
        visitor = Visitor(module, file)
        visitor.visit(tree)
        module_functions[module].update(visitor.functions)
        for fn in visitor.functions:
            all_function_names[fn.rsplit(".", 1)[-1]].append(fn)
        imports[file].extend(visitor.imports)
        all_call_sites.extend({"file": file, "caller": caller, "line": line, "symbol": called_name} for caller, line, called_name in visitor.calls)
        file_records.append({"file": file, "module": module, "calls": visitor.calls, "functions": visitor.functions})

    # Resolve calls conservatively by unique function name; ambiguous names are not linked.
    for record in file_records:
        for caller, line, called_name in record["calls"]:
            candidates = all_function_names.get(called_name.rsplit(".", 1)[-1], [])
            if len(candidates) == 1:
                edges[caller].add(candidates[0])

    # Entry points are explicit main/app/handler functions or route-decorated functions.
    # File names alone are not enough to claim that every function is externally reachable.

    reachable = set(roots)
    queue = deque(roots)
    while queue:
        current = queue.popleft()
        for target in edges.get(current, set()):
            if target not in reachable:
                reachable.add(target)
                queue.append(target)

    imported_roots = defaultdict(list)
    for file, items in imports.items():
        for item in items:
            top = item["module"].split(".", 1)[0].lower().replace("_", "-")
            imported_roots[top].append({"file": file, **item})
    function_names = {name for values in module_functions.values() for name in values}
    reachable_call_sites = [site for site in all_call_sites if site.get("caller") in reachable]
    return {
        "language": "Python",
        "parsed_files": parsed_files,
        "parse_errors": parse_errors[:100],
        "functions": sum(len(v) for v in module_functions.values()),
        "call_edges": sum(len(v) for v in edges.values()),
        "entry_points": sorted(roots)[:100],
        "reachable_functions": sorted(reachable)[:250],
        "unconnected_functions": sorted(function_names - reachable)[:250],
        "call_sites": all_call_sites[:2000],
        "reachable_call_sites": reachable_call_sites[:2000],
        "imports_by_package": dict(imported_roots),
        "coverage_note": "Static Python AST coverage only. Dynamic dispatch, reflection, framework-generated routes, native extensions and unresolved calls may be absent.",
    }


def _js_ts_graph(sources: dict[str, str]):
    """Conservative regex-based JS/TS call graph; no source is executed."""
    imports = defaultdict(list)
    functions = defaultdict(set)
    edges = defaultdict(set)
    roots, call_sites, errors = set(), [], []
    parsed = 0
    declarations = {}
    file_records = []
    fn_pattern = re.compile(r"(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?function\b")
    for file, source in sources.items():
        if not file.endswith((".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")):
            continue
        parsed += 1
        module = re.sub(r"\.(?:[cm]?[jt]sx?)$", "", file).replace("/", ".")
        file_imports = []
        for m in re.finditer(r"^\s*import\s+(?:(?:\{([^}]+)\}|\*\s+as\s+([\w$]+)|([\w$]+))\s+from\s+)?['\"]([^'\"]+)['\"]|^\s*const\s+([\w$]+)\s*=\s*require\(['\"]([^'\"]+)['\"]\)", source, re.M):
            module_name = m.group(4) or m.group(6)
            alias = m.group(3) or m.group(2) or m.group(5)
            named = m.group(1)
            if module_name and not module_name.startswith((".", "/")):
                item = {"file": file, "module": module_name, "alias": alias, "line": source.count("\n", 0, m.start()) + 1, "kind": "import"}
                file_imports.append(item)
                if named:
                    for part in named.split(","):
                        bits = re.split(r"\s+as\s+", part.strip())
                        if bits and bits[0]:
                            file_imports.append({**item, "symbol": bits[0].strip(), "alias": bits[-1].strip(), "kind": "named_import"})
        imports[file].extend(file_imports)
        names = []
        for m in fn_pattern.finditer(source):
            name = next((g for g in m.groups() if g), None)
            if name:
                qualified = f"{module}.{name}"
                names.append((name, qualified, m.start(), m.end()))
                functions[module].add(qualified)
                declarations.setdefault(name, []).append(qualified)
                if name in {"main", "start", "server", "app", "handler", "bootstrap", "run"}:
                    roots.add(qualified)
        # Common Node/Express entry point signals.
        if re.search(r"require\.main\s*===\s*module|import\.meta\.url|\.listen\s*\(", source):
            if names:
                roots.add(names[0][1])
        for idx, (name, qualified, start, end) in enumerate(names):
            stop = names[idx + 1][2] if idx + 1 < len(names) else len(source)
            body = source[end:stop]
            for m in re.finditer(r"\b((?:[A-Za-z_$][\w$]*\.)*[A-Za-z_$][\w$]*)\s*\(", body):
                called = m.group(1)
                if called in {"if", "for", "while", "switch", "catch", "function", "return", "new", "super"}:
                    continue
                line = source.count("\n", 0, start + (end-start) + m.start()) + 1
                call_sites.append({"file": file, "caller": qualified, "line": line, "symbol": called})
        file_records.append(file)
    for site in call_sites:
        candidates = declarations.get(site["symbol"], [])
        if len(candidates) == 1:
            edges[site["caller"]].add(candidates[0])
    reachable = set(roots)
    queue = deque(roots)
    while queue:
        cur = queue.popleft()
        for target in edges.get(cur, set()):
            if target not in reachable:
                reachable.add(target); queue.append(target)
    imported = defaultdict(list)
    for file, items in imports.items():
        for item in items:
            module_parts = item["module"].split("/")
            root = "/".join(module_parts[:2]) if module_parts[0].startswith("@") and len(module_parts) > 1 else module_parts[0]
            root = root.split(".", 1)[0].lower().replace("_", "-")
            imported[root].append(item)
    all_functions = {fn for vals in functions.values() for fn in vals}
    return {"language": "JavaScript / TypeScript", "parsed_files": parsed, "parse_errors": errors,
            "functions": len(all_functions), "call_edges": sum(map(len, edges.values())),
            "entry_points": sorted(roots)[:100], "reachable_functions": sorted(reachable)[:250],
            "unconnected_functions": sorted(all_functions-reachable)[:250], "call_sites": call_sites[:2000],
            "reachable_call_sites": [x for x in call_sites if x["caller"] in reachable][:2000],
            "imports_by_package": dict(imported),
            "coverage_note": "Conservative static JS/TS source scan. Regex parsing does not fully model scopes, overloads, decorators, dynamic imports, reflection or framework-generated routes."}


def _java_graph(sources: dict[str, str]):
    """Conservative Java import/method graph using bounded lexical patterns."""
    imports = defaultdict(list); functions = defaultdict(set); edges = defaultdict(set)
    roots, sites, declarations = set(), [], {}
    parsed = 0
    method_re = re.compile(r"(?:public|protected|private)?\s*(?:static\s+)?(?:final\s+)?[\w<>?,.\[\]]+\s+([A-Za-z_$][\w$]*)\s*\([^;{}]*\)\s*(?:throws\s+[\w, .]+)?\{")
    for file, source in sources.items():
        if not file.endswith(".java"):
            continue
        parsed += 1
        module = re.sub(r"\.java$", "", file).replace("/", ".")
        file_imports = []
        for m in re.finditer(r"^\s*import\s+(static\s+)?([\w.*]+)\s*;", source, re.M):
            full = m.group(2)
            file_imports.append({"file": file, "module": full, "alias": full.rsplit(".", 1)[-1], "line": source.count("\n",0,m.start())+1, "kind": "static_import" if m.group(1) else "import"})
        imports[file].extend(file_imports)
        names=[]
        for m in method_re.finditer(source):
            name=m.group(1); q=f"{module}.{name}"; names.append((name,q,m.start(),m.end()))
            functions[module].add(q); declarations.setdefault(name,[]).append(q)
            if name == "main": roots.add(q)
        for idx,(name,q,start,end) in enumerate(names):
            stop=names[idx+1][2] if idx+1<len(names) else len(source)
            body=source[end:stop]
            for m in re.finditer(r"\b((?:[A-Za-z_$][\w$]*\.)*[A-Za-z_$][\w$]*)\s*\(",body):
                called=m.group(1)
                if called in {"if","for","while","switch","catch","synchronized","new","return","super","this"}: continue
                sites.append({"file":file,"caller":q,"line":source.count("\n",0,start+m.start())+1,"symbol":called})
    for site in sites:
        candidates=declarations.get(site["symbol"],[])
        if len(candidates)==1: edges[site["caller"]].add(candidates[0])
    reachable=set(roots); queue=deque(roots)
    while queue:
        cur=queue.popleft()
        for target in edges.get(cur,set()):
            if target not in reachable: reachable.add(target); queue.append(target)
    imported=defaultdict(list)
    for file,items in imports.items():
        for item in items:
            root=item["module"].split(".",1)[0].lower().replace("_","-")
            imported[root].append(item)
    all_functions={fn for vals in functions.values() for fn in vals}
    return {"language":"Java", "parsed_files":parsed,"parse_errors":[],"functions":len(all_functions),
            "call_edges":sum(map(len,edges.values())),"entry_points":sorted(roots)[:100],
            "reachable_functions":sorted(reachable)[:250],"unconnected_functions":sorted(all_functions-reachable)[:250],
            "call_sites":sites[:2000],"reachable_call_sites":[x for x in sites if x["caller"] in reachable][:2000],
            "imports_by_package":dict(imported),
            "coverage_note":"Conservative Java source scan. It does not fully model overload resolution, inheritance, interfaces, annotations, reflection, dependency injection or framework-generated routes."}


def _merge_graphs(graphs: list[dict[str, Any]]):
    active=[g for g in graphs if g["parsed_files"] or g["functions"]]
    if not active:
        return _python_graph({})
    imports=defaultdict(list)
    for g in active:
        for key, vals in g["imports_by_package"].items(): imports[key].extend(vals)
    langs=[g["language"] for g in active]
    return {"language":" + ".join(langs),"parsed_files":sum(g["parsed_files"] for g in active),
            "parse_errors":[e for g in active for e in g["parse_errors"]][:100],
            "functions":sum(g["functions"] for g in active),"call_edges":sum(g["call_edges"] for g in active),
            "entry_points":[x for g in active for x in g["entry_points"]][:100],
            "reachable_functions":[x for g in active for x in g["reachable_functions"]][:750],
            "unconnected_functions":[x for g in active for x in g["unconnected_functions"]][:750],
            "call_sites":[x for g in active for x in g["call_sites"]][:6000],
            "reachable_call_sites":[x for g in active for x in g["reachable_call_sites"]][:6000],
            "imports_by_package":dict(imports),
            "coverage_note":" | ".join(g["coverage_note"] for g in active)}


def _query_osv(dependencies: list[dict[str, str]]) -> tuple[list[dict[str, Any]], str]:
    if not dependencies:
        return [], "No version-pinned dependencies were discovered."
    queries = []
    for dep in dependencies[:100]:
        queries.append({"package": {"name": dep["name"], "ecosystem": dep["ecosystem"]}, "version": dep["version"]})
    payload = json.dumps({"queries": queries}).encode("utf-8")
    request = urllib.request.Request(
        "https://api.osv.dev/v1/querybatch", data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "ARENA-Dependency-Intelligence/0.1"}, method="POST"
    )
    try:
        with urllib.request.urlopen(request, timeout=7) as response:
            data = json.loads(response.read(2_000_000).decode("utf-8"))
        output = []
        for dep, result in zip(dependencies[:100], data.get("results", [])):
            for vuln in result.get("vulns", [])[:30]:
                output.append({
                    "package": dep["name"], "version": dep["version"], "ecosystem": dep["ecosystem"],
                    "id": vuln.get("id", "Unknown advisory"),
                    "summary": (vuln.get("summary") or vuln.get("details") or "Advisory details unavailable.")[:500],
                    "aliases": vuln.get("aliases", [])[:10],
                    "references": [r.get("url") for r in vuln.get("references", [])[:5] if r.get("url")],
                    "affected_functions": (vuln.get("database_specific") or {}).get("affected_functions") or (vuln.get("ecosystem_specific") or {}).get("affected_functions") or [],
                })
        return output, "OSV enrichment completed." 
    except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
        return [], f"OSV enrichment unavailable ({type(exc).__name__}); dependency inventory and static analysis still completed."


def analyze_archive(data: bytes, filename: str, enrich_osv: bool = True) -> dict[str, Any]:
    if len(data) > MAX_ARCHIVE_BYTES:
        raise ValueError("Upload exceeds the 25 MB compressed archive limit.")
    if not zipfile.is_zipfile(BytesIO(data)):
        raise ValueError("Upload is not a valid ZIP archive.")
    with zipfile.ZipFile(BytesIO(data)) as archive:
        infos = _safe_members(archive)
        sources: dict[str, str] = {}
        dependencies: list[dict[str, str]] = []
        manifest_files = []
        for info in infos:
            name = info.filename
            base = name.rsplit("/", 1)[-1].lower()
            try:
                raw = archive.read(info)
            except (RuntimeError, zipfile.BadZipFile):
                continue
            if base in {"requirements.txt", "requirements-prod.txt", "requirements-dev.txt"}:
                dependencies.extend(_parse_requirements(raw.decode("utf-8", "replace")))
                manifest_files.append(name)
            elif base == "package-lock.json":
                try:
                    dependencies.extend(_parse_package_lock(json.loads(raw.decode("utf-8", "replace"))))
                    manifest_files.append(name)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    pass
            elif base in {"package.json"}:
                try:
                    manifest = json.loads(raw.decode("utf-8", "replace"))
                    for section in ("dependencies", "devDependencies", "optionalDependencies"):
                        for dep_name, version in (manifest.get(section) or {}).items():
                            if isinstance(version, str) and re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?", version):
                                dependencies.append({"name": dep_name, "version": version, "ecosystem": "npm"})
                    manifest_files.append(name)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    pass
            elif base == "pom.xml":
                dependencies.extend(_parse_pom(raw.decode("utf-8", "replace")))
                manifest_files.append(name)
            elif name.endswith((".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".java")):
                sources[name] = raw.decode("utf-8", "replace")

    # Keep the first exact package/version pair and report manifest duplicates separately.
    unique = {}
    for dep in dependencies:
        key = (dep["ecosystem"], dep["name"].lower(), dep["version"])
        unique[key] = dep
    deps = list(unique.values())[:500]
    graph = _merge_graphs([_python_graph(sources), _js_ts_graph(sources), _java_graph(sources)])
    osv_findings, osv_status = _query_osv(deps) if enrich_osv else ([], "OSV enrichment was disabled by the user.")
    imported = graph["imports_by_package"]
    for finding in osv_findings:
        normalized = finding["package"].split(":")[-1].lower().replace("_", "-")
        symbols = finding.get("affected_functions") or []
        symbol_names = set()
        for symbol in symbols if isinstance(symbols, list) else [symbols]:
            if isinstance(symbol, str):
                symbol_names.add(symbol.lower().replace("::", ".").strip())
            elif isinstance(symbol, dict) and symbol.get("name"):
                symbol_names.add(str(symbol["name"]).lower().replace("::", ".").strip())

        # Resolve package-level API calls even when OSV does not publish an
        # affected-function map. Such calls prove dependency usage, not that
        # the advisory's vulnerable code path is exploitable.
        package_roots = {normalized}
        maven_match_status = "NOT_APPLICABLE"
        if finding["ecosystem"] == "Maven":
            group, artifact = finding["package"].split(":", 1)
            group = group.strip().lower()
            package_roots.update({group.split(".")[-1], group, artifact.lower().replace("_", "-")})
            same_group_artifacts = [dep for dep in deps
                                    if dep.get("ecosystem") == "Maven"
                                    and str(dep.get("name", "")).split(":", 1)[0].strip().lower() == group]
            if len(same_group_artifacts) > 1:
                # A Java package namespace identifies a Maven group, not a unique
                # artifact. Never attribute the same imported class to one of
                # several artifacts that share that groupId.
                usage = []
                maven_match_status = "AMBIGUOUS_GROUP"
            else:
                usage = [item for values in imported.values() for item in values
                         if str(item.get("module", "")).lower().startswith(group + ".")
                         or str(item.get("module", "")).lower() == group]
                maven_match_status = "MATCHED_GROUP" if usage else "NO_GROUP_IMPORT_MATCH"
        else:
            usage = imported.get(normalized, [])
        package_calls = []
        for site in graph["call_sites"]:
            file_imports = [item for item in usage if item.get("file") == site.get("file")]
            called = str(site.get("symbol", "")).lower()
            matching_imports = []
            for item in file_imports:
                module_name = str(item.get("module", "")).lower()
                module_parts = module_name.split("/")
                module_root = "/".join(module_parts[:2]) if module_parts[0].startswith("@") and len(module_parts) > 1 else module_parts[0]
                module_root = module_root.split(".", 1)[0].replace("_", "-")
                if not any(module_root == root or module_root.startswith(root + ".") or module_root.startswith(root + "-") or (finding["ecosystem"] == "Maven" and module_name.startswith(group.lower())) for root in package_roots):
                    continue
                alias = item.get("alias")
                if item.get("kind") == "import":
                    prefix = str(alias or item.get("module", "")).lower()
                    if called == prefix or called.startswith(prefix + "."):
                        matching_imports.append(item)
                else:
                    imported_symbol = str(alias or item.get("symbol", "")).lower()
                    if called == imported_symbol or called.startswith(imported_symbol + "."):
                        matching_imports.append(item)
            if matching_imports:
                canonical_symbols = []
                for item in matching_imports:
                    if item.get("kind") in {"named_import", "from_import"}:
                        imported_name = str(item.get("alias") or item.get("symbol") or "")
                        original_name = str(item.get("symbol") or imported_name)
                        if imported_name and (called == imported_name or called.startswith(imported_name + ".")):
                            canonical_symbols.append(str(item.get("module", "")) + "." + original_name + called[len(imported_name):])
                    else:
                        alias_name = str(item.get("alias") or item.get("module", "")).lower()
                        if alias_name and (called == alias_name or called.startswith(alias_name + ".")):
                            canonical_symbols.append(str(item.get("module", "")) + called[len(alias_name):])
                package_calls.append({**site, "package_imports": matching_imports,
                                      "canonical_symbols": canonical_symbols})

        reachable_functions = set(graph["reachable_functions"])
        reachable_package_calls = [site for site in package_calls if site.get("caller") in reachable_functions]
        matched_calls = []
        for site in package_calls:
            called = str(site.get("symbol", "")).lower()
            canonical = [str(value).lower() for value in site.get("canonical_symbols", [])]
            candidates = [called, *canonical]
            if any(candidate == symbol or candidate.endswith("." + symbol) or symbol.endswith("." + candidate)
                   for candidate in candidates for symbol in symbol_names):
                matched_calls.append(site)
        reachable_calls = [site for site in matched_calls if site.get("caller") in reachable_functions]

        if finding["ecosystem"] == "Maven" and maven_match_status == "AMBIGUOUS_GROUP":
            reachability = "UNKNOWN"
            reason = "The Java package namespace matches a Maven groupId shared by multiple declared artifacts. ARENA cannot safely attribute this import or call to one artifact, so advisory-specific reachability is left UNKNOWN."
            evidence = []
        elif symbol_names and reachable_calls:
            reachability = "REACHABLE"
            reason = "A call matching advisory-provided affected-function metadata was found in a statically reachable function, with a matching dependency import. This is static evidence, not proof of exploitability."
            evidence = reachable_calls[:10]
        elif symbol_names and matched_calls:
            reachability = "REVIEW_REQUIRED"
            reason = "A matching affected-function call and dependency import were found, but the caller is not connected to a detected entry point in the current static graph."
            evidence = matched_calls[:10]
        elif not symbol_names and reachable_package_calls:
            reachability = "REVIEW_REQUIRED"
            reason = "A call to this dependency was found in a statically reachable application function, but OSV did not provide affected-function metadata. Dependency usage is confirmed; advisory-specific vulnerable-path reachability remains unverified."
            evidence = reachable_package_calls[:10]
        elif package_calls:
            reachability = "REVIEW_REQUIRED"
            reason = "A call to this dependency was found in source, but its caller is not connected to a detected entry point. Advisory-specific vulnerable-path reachability remains unverified."
            evidence = package_calls[:10]
        elif usage:
            reachability = "UNKNOWN"
            reason = "The dependency is imported, but no statically resolved call through that import was found. Import presence alone cannot establish runtime use or dormancy."
            evidence = []
        else:
            reachability = "UNKNOWN"
            reason = "No matching dependency import or package API call was found in supported source. This partial static analysis cannot prove dormancy."
            evidence = []

        finding["reachability"] = reachability
        if finding["ecosystem"] == "Maven":
            finding["dependency_match_status"] = maven_match_status
        finding["reachability_reason"] = reason
        finding["evidence"] = evidence
        finding["import_evidence"] = usage[:10]
        finding["priority"] = "REVIEW" if reachability in {"REACHABLE", "REVIEW_REQUIRED"} else "UNASSESSED"

    return {
        "filename": filename,
        "analysis_version": "0.4.0",
        "summary": {
            "dependencies": len(deps),
            "advisories": len(osv_findings),
            "reachable": sum(1 for f in osv_findings if f.get("reachability") == "REACHABLE"),
            "dormant": 0,
            "review_required": sum(1 for f in osv_findings if f.get("reachability") == "REVIEW_REQUIRED"),
            "unknown": sum(1 for f in osv_findings if f.get("reachability") == "UNKNOWN"),
        },
        "manifests": sorted(set(manifest_files)),
        "dependencies": deps,
        "advisories": osv_findings,
        "call_graph": graph,
        "osv_status": osv_status,
        "decision": "REVIEW_REQUIRED" if any(f.get("reachability") in {"REACHABLE", "REVIEW_REQUIRED"} for f in osv_findings) else ("UNASSESSED" if osv_findings else "NO_ADVISORIES_RETURNED"),
        "limitations": [
            "Python AST analysis and conservative JavaScript/TypeScript and Java static source scans are implemented. JS/TS and Java scanners use bounded lexical patterns, not full compiler semantic models.",
            "No uploaded source code is executed. Dynamic runtime tracing is not included in this milestone.",
            "DORMANT is not asserted by this version: absence from a partial static graph is not proof of non-execution.",
            "REACHABLE requires advisory affected-function metadata, a matching call, a dependency import in that file, and a path from a detected entry point. REVIEW_REQUIRED may indicate confirmed package API usage without advisory-specific function metadata.",
            "No CI/CD release gate or OpenVEX statement is emitted by this analyzer version.",
        ],
    }
