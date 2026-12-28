"""Python AST and JS/TS deterministic symbol, signature, and import-graph extractor."""

from __future__ import annotations

import ast
import os
import re
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

PYTHON_EXTS = {".py"}
JS_TS_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
SUPPORTED_EXTS = PYTHON_EXTS | JS_TS_EXTS

IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    ".tox",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".merge-lease",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "coverage",
    "target",
    ".eggs",
}


@dataclass(frozen=True)
class ParamSpec:
    name: str
    kind: str  # posonly | pos_or_kw | vararg | kwonly | varkw
    has_default: bool = False
    annotation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "has_default": self.has_default,
            "annotation": self.annotation,
        }


@dataclass
class SymbolInfo:
    name: str
    kind: str  # function | async_function | class | method | interface | type | const
    file: str
    line: int
    end_line: int
    exported: bool = True
    params: List[ParamSpec] = field(default_factory=list)
    return_annotation: str = ""
    calls: List[str] = field(default_factory=list)

    def signature_str(self) -> str:
        if self.kind in {"class", "interface", "type", "const"}:
            return f"{self.kind} {self.name}"
        parts: List[str] = []
        seen_posonly = False
        seen_kwonly = False
        for p in self.params:
            if p.kind == "posonly":
                seen_posonly = True
            elif seen_posonly:
                parts.append("/")
                seen_posonly = False
            if p.kind == "kwonly" and not seen_kwonly:
                if not any(x.kind == "vararg" for x in self.params):
                    parts.append("*")
                seen_kwonly = True
            prefix = "*" if p.kind == "vararg" else ("**" if p.kind == "varkw" else "")
            ann = f": {p.annotation}" if p.annotation else ""
            default = " = ..." if p.has_default else ""
            parts.append(f"{prefix}{p.name}{ann}{default}")
        if seen_posonly:
            parts.append("/")
        ret = f" -> {self.return_annotation}" if self.return_annotation else ""
        return f"{self.name}({', '.join(parts)}){ret}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "file": self.file,
            "line": self.line,
            "end_line": self.end_line,
            "exported": self.exported,
            "params": [p.to_dict() for p in self.params],
            "return_annotation": self.return_annotation,
            "signature": self.signature_str(),
        }


@dataclass
class ImportRef:
    module: str
    names: List[str] = field(default_factory=list)
    level: int = 0
    resolved_files: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "module": self.module,
            "names": list(self.names),
            "level": self.level,
            "resolved_files": list(self.resolved_files),
        }


@dataclass
class FileAnalysis:
    file: str
    language: str
    symbols: Dict[str, SymbolInfo] = field(default_factory=dict)
    imports: List[ImportRef] = field(default_factory=list)
    calls: Set[str] = field(default_factory=set)
    references: Set[str] = field(default_factory=set)
    parse_error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file": self.file,
            "language": self.language,
            "symbols": {k: v.to_dict() for k, v in self.symbols.items()},
            "imports": [i.to_dict() for i in self.imports],
            "calls": sorted(self.calls),
            "parse_error": self.parse_error,
        }


@dataclass
class RepoGraph:
    repo_root: str
    files: Dict[str, FileAnalysis] = field(default_factory=dict)
    imports_out: Dict[str, Set[str]] = field(default_factory=dict)
    importers_in: Dict[str, Set[str]] = field(default_factory=dict)


def _safe_unparse(node: Optional[ast.AST]) -> str:
    if node is None:
        return ""
    try:
        return ast.unparse(node)
    except Exception:
        return ""


def _extract_py_params(args: ast.arguments, drop_self: bool = False) -> List[ParamSpec]:
    params: List[ParamSpec] = []
    posonly = list(args.posonlyargs)
    regular = list(args.args)
    all_pos = posonly + regular
    num_pos = len(all_pos)
    defaults = list(args.defaults)
    default_offset = num_pos - len(defaults)

    for idx, arg in enumerate(all_pos):
        if drop_self and idx == 0 and arg.arg in {"self", "cls"}:
            continue
        kind = "posonly" if idx < len(posonly) else "pos_or_kw"
        has_default = idx >= default_offset
        params.append(
            ParamSpec(
                name=arg.arg,
                kind=kind,
                has_default=has_default,
                annotation=_safe_unparse(arg.annotation),
            )
        )

    if args.vararg is not None:
        params.append(
            ParamSpec(
                name=args.vararg.arg,
                kind="vararg",
                has_default=True,
                annotation=_safe_unparse(args.vararg.annotation),
            )
        )

    for kwarg, kw_default in zip(args.kwonlyargs, args.kw_defaults):
        params.append(
            ParamSpec(
                name=kwarg.arg,
                kind="kwonly",
                has_default=kw_default is not None,
                annotation=_safe_unparse(kwarg.annotation),
            )
        )

    if args.kwarg is not None:
        params.append(
            ParamSpec(
                name=args.kwarg.arg,
                kind="varkw",
                has_default=True,
                annotation=_safe_unparse(args.kwarg.annotation),
            )
        )

    return params


def _extract_py_calls(node: ast.AST) -> Tuple[Set[str], Set[str]]:
    calls: Set[str] = set()
    refs: Set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            fn = child.func
            if isinstance(fn, ast.Name):
                calls.add(fn.id)
                refs.add(fn.id)
            elif isinstance(fn, ast.Attribute):
                calls.add(fn.attr)
                refs.add(fn.attr)
                if isinstance(fn.value, ast.Name):
                    calls.add(f"{fn.value.id}.{fn.attr}")
                    refs.add(fn.value.id)
        elif isinstance(child, ast.Name):
            refs.add(child.id)
        elif isinstance(child, ast.Attribute):
            refs.add(child.attr)
    return calls, refs


def _extract_dunder_all(tree: ast.Module) -> Optional[Set[str]]:
    exported: Optional[Set[str]] = None
    for stmt in tree.body:
        target_is_all = False
        value: Optional[ast.AST] = None
        if isinstance(stmt, ast.Assign):
            for t in stmt.targets:
                if isinstance(t, ast.Name) and t.id == "__all__":
                    target_is_all = True
                    value = stmt.value
        elif isinstance(stmt, ast.AnnAssign):
            if isinstance(stmt.target, ast.Name) and stmt.target.id == "__all__":
                target_is_all = True
                value = stmt.value
        if target_is_all and isinstance(value, (ast.List, ast.Tuple, ast.Set)):
            names: Set[str] = set()
            for elt in value.elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    names.add(elt.value)
            exported = names
    return exported


def analyze_python_source(rel_path: str, source: str) -> FileAnalysis:
    analysis = FileAnalysis(file=rel_path, language="python")
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        analysis.parse_error = f"SyntaxError: {exc.msg} (line {exc.lineno})"
        return analysis

    dunder_all = _extract_dunder_all(tree)
    all_calls, all_refs = _extract_py_calls(tree)
    analysis.calls = all_calls
    analysis.references = all_refs

    def _top_level_nodes(body: List[ast.stmt]) -> List[ast.stmt]:
        """Top-level statements, descending into if/try/with blocks (e.g. version guards)."""
        out: List[ast.stmt] = []
        for st in body:
            out.append(st)
            if isinstance(st, ast.If):
                out.extend(_top_level_nodes(st.body))
                out.extend(_top_level_nodes(st.orelse))
            elif isinstance(st, ast.Try):
                out.extend(_top_level_nodes(st.body))
                for h in st.handlers:
                    out.extend(_top_level_nodes(h.body))
                out.extend(_top_level_nodes(st.orelse))
                out.extend(_top_level_nodes(st.finalbody))
            elif isinstance(st, (ast.With, ast.AsyncWith)):
                out.extend(_top_level_nodes(st.body))
        return out

    def _is_exported(name: str) -> bool:
        if dunder_all is not None:
            return name in dunder_all
        return not name.startswith("_")

    def _add_class(node: ast.ClassDef, prefix: str, parent_exported: bool) -> None:
        cls_name = f"{prefix}{node.name}"
        cls_exported = parent_exported and _is_exported(node.name)
        if cls_name not in analysis.symbols:
            analysis.symbols[cls_name] = SymbolInfo(
                name=cls_name,
                kind="class",
                file=rel_path,
                line=node.lineno,
                end_line=getattr(node, "end_lineno", node.lineno) or node.lineno,
                exported=cls_exported,
            )
        for item in node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                is_static = any(
                    isinstance(d, ast.Name) and d.id == "staticmethod"
                    for d in item.decorator_list
                )
                m_name = f"{cls_name}.{item.name}"
                m_exported = cls_exported and (
                    not item.name.startswith("_") or item.name == "__init__"
                )
                m_calls, _ = _extract_py_calls(item)
                analysis.symbols[m_name] = SymbolInfo(
                    name=m_name,
                    kind="method",
                    file=rel_path,
                    line=item.lineno,
                    end_line=getattr(item, "end_lineno", item.lineno) or item.lineno,
                    exported=m_exported,
                    params=_extract_py_params(item.args, drop_self=not is_static),
                    return_annotation=_safe_unparse(item.returns),
                    calls=sorted(m_calls),
                )
            elif isinstance(item, ast.ClassDef):
                _add_class(item, f"{cls_name}.", cls_exported)

    for node in _top_level_nodes(tree.body):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets: List[ast.AST] = list(node.targets) if isinstance(node, ast.Assign) else [node.target]
            ann_text = _safe_unparse(node.annotation) if isinstance(node, ast.AnnAssign) else ""
            for t in targets:
                names: List[str] = []
                if isinstance(t, ast.Name):
                    names.append(t.id)
                elif isinstance(t, (ast.Tuple, ast.List)):
                    names.extend(e.id for e in t.elts if isinstance(e, ast.Name))
                for nm in names:
                    if nm == "__all__" or nm in analysis.symbols:
                        continue
                    is_alias = ann_text == "TypeAlias" or ann_text.endswith(".TypeAlias")
                    analysis.symbols[nm] = SymbolInfo(
                        name=nm,
                        kind="type" if is_alias else "const",
                        file=rel_path,
                        line=node.lineno,
                        end_line=getattr(node, "end_lineno", node.lineno) or node.lineno,
                        exported=_is_exported(nm),
                    )
            continue
        if isinstance(node, ast.ClassDef):
            _add_class(node, "", True)
            continue
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            is_exported = (
                (node.name in dunder_all)
                if dunder_all is not None
                else (not node.name.startswith("_"))
            )
            fn_calls, _ = _extract_py_calls(node)
            analysis.symbols[node.name] = SymbolInfo(
                name=node.name,
                kind="async_function" if isinstance(node, ast.AsyncFunctionDef) else "function",
                file=rel_path,
                line=node.lineno,
                end_line=getattr(node, "end_lineno", node.lineno) or node.lineno,
                exported=is_exported,
                params=_extract_py_params(node.args, drop_self=False),
                return_annotation=_safe_unparse(node.returns),
                calls=sorted(fn_calls),
            )
        elif isinstance(node, ast.Import):
            for alias in node.names:
                analysis.imports.append(ImportRef(module=alias.name, names=[], level=0))
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            names = [alias.name for alias in node.names]
            analysis.imports.append(ImportRef(module=mod, names=names, level=node.level or 0))

    seen_imports = {(i.module, tuple(i.names), i.level) for i in analysis.imports}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                key = (alias.name, (), 0)
                if key not in seen_imports:
                    seen_imports.add(key)
                    analysis.imports.append(ImportRef(module=alias.name, names=[], level=0))
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            names = [alias.name for alias in node.names]
            key = (mod, tuple(names), node.level or 0)
            if key not in seen_imports:
                seen_imports.add(key)
                analysis.imports.append(ImportRef(module=mod, names=names, level=node.level or 0))

    return analysis


def _strip_js_comments(source: str) -> str:
    """Strip // and /* */ comments while preserving newlines and string literals."""
    out: List[str] = []
    i = 0
    n = len(source)
    quotes = {"'", '"', chr(96)}
    while i < n:
        ch = source[i]
        if ch in quotes:
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = source[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(source[i + 1])
                    i += 2
                    continue
                i += 1
                if c == quote:
                    break
        elif ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and source[i + 1] == "*":
            i += 2
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    i += 2
                    break
                if source[i] == "\n":
                    out.append("\n")
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _split_top_level_commas(text: str) -> List[str]:
    parts: List[str] = []
    buf: List[str] = []
    depth = 0
    i = 0
    n = len(text)
    quotes = {"'", '"', chr(96)}
    while i < n:
        ch = text[i]
        if ch in quotes:
            quote = ch
            buf.append(ch)
            i += 1
            while i < n:
                c = text[i]
                buf.append(c)
                if c == "\\" and i + 1 < n:
                    buf.append(text[i + 1])
                    i += 2
                    continue
                i += 1
                if c == quote:
                    break
            continue
        if ch in "([{<":
            depth += 1
            buf.append(ch)
        elif ch in ")]}>":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            part = "".join(buf).strip()
            if part:
                parts.append(part)
            buf = []
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_js_params(param_str: str) -> List[ParamSpec]:
    params: List[ParamSpec] = []
    if not param_str.strip():
        return params
    for raw in _split_top_level_commas(param_str):
        token = raw.strip()
        if not token:
            continue
        token = re.sub(r"^(?:public|private|protected|readonly)\s+", "", token)
        is_rest = token.startswith("...")
        if is_rest:
            token = token[3:].strip()
        has_default = False
        lhs = token
        depth = 0
        for idx, ch in enumerate(token):
            if ch in "([{<":
                depth += 1
            elif ch in ")]}>":
                depth = max(0, depth - 1)
            elif ch == "=" and depth == 0 and (idx + 1 >= len(token) or token[idx + 1] != ">"):
                lhs = token[:idx].strip()
                has_default = True
                break
        ann = ""
        name_part = lhs
        depth = 0
        for idx, ch in enumerate(lhs):
            if ch in "([{<":
                depth += 1
            elif ch in ")]}>":
                depth = max(0, depth - 1)
            elif ch == ":" and depth == 0:
                name_part = lhs[:idx].strip()
                ann = lhs[idx + 1 :].strip()
                break
        is_optional = name_part.endswith("?")
        if is_optional:
            name_part = name_part[:-1].strip()
            has_default = True
        if not name_part:
            continue
        params.append(
            ParamSpec(
                name=name_part,
                kind="vararg" if is_rest else "pos_or_kw",
                has_default=has_default or is_rest,
                annotation=ann,
            )
        )
    return params


def _extract_balanced_parens(text: str, open_idx: int) -> Tuple[str, int]:
    """Return content inside (...) starting at open_idx and index after closing ')'."""
    depth = 0
    i = open_idx
    n = len(text)
    quotes = {"'", '"', chr(96)}
    while i < n:
        ch = text[i]
        if ch in quotes:
            quote = ch
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i], i + 1
        i += 1
    return text[open_idx + 1 :], n


_JS_FN_RE = re.compile(
    r"^[ \t]*(?P<export>export\s+(?:default\s+)?)?(?P<async>async\s+)?function\s*\*?\s*(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>{}]*>)?\s*\(",
    re.MULTILINE,
)
_JS_ARROW_RE = re.compile(
    r"^[ \t]*(?P<export>export\s+)?(?:const|let|var)\s+(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=\n]+)?=\s*(?P<async>async\s+)?(?:<[^>{}]*>)?\s*\(",
    re.MULTILINE,
)
_JS_CLASS_RE = re.compile(
    r"^[ \t]*(?P<export>export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)",
    re.MULTILINE,
)
_JS_TYPE_RE = re.compile(
    r"^[ \t]*(?P<export>export\s+(?:default\s+)?)?(?:declare\s+)?(?P<kind>interface|type|enum)\s+(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)",
    re.MULTILINE,
)
_JS_ARROW_BARE_RE = re.compile(
    r"^[ \t]*(?P<export>export\s+)?(?:const|let|var)\s+(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=\n]+)?=\s*(?P<async>async\s+)?(?P<param>[A-Za-z_$][A-Za-z0-9_$]*)\s*=>",
    re.MULTILINE,
)
_JS_CONST_RE = re.compile(
    r"^[ \t]*(?P<export>export\s+)?(?:const|let|var)\s+(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=\n]+)?=",
    re.MULTILINE,
)
_JS_METHOD_RE = re.compile(
    r"^[ \t]*(?:(?:public|private|protected|static|readonly|abstract|override|async|get|set)\s+)*\*?\s*"
    r"(?P<name>[A-Za-z_$#][A-Za-z0-9_$]*)\s*(?:<[^>{}()]*>)?\s*\(",
    re.MULTILINE,
)
_JS_METHOD_SKIP = {
    "if", "for", "while", "switch", "catch", "return", "function", "constructor?",
}
_JS_REEXPORT_LIST_RE = re.compile(
    r"^[ \t]*export\s*\{([^}]*)\}(?!\s*from)",
    re.MULTILINE,
)
_JS_IMPORT_FROM_RE = re.compile(
    r"""(?:import|export)\s+(?:type\s+)?(?P<clause>[^;\n]*?)\s+from\s+['"](?P<mod>[^'"]+)['"]""",
    re.MULTILINE,
)
_JS_SIDE_EFFECT_IMPORT_RE = re.compile(
    r"""^[ \t]*import\s+['"](?P<mod>[^'"]+)['"]""",
    re.MULTILINE,
)
_JS_REQUIRE_RE = re.compile(
    r"""require\(\s*['"](?P<mod>[^'"]+)['"]\s*\)""",
)
_JS_CALL_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(")
_JS_KEYWORDS = {
    "if", "for", "while", "switch", "catch", "function", "return",
    "typeof", "new", "import", "export", "class", "super", "await",
}


def analyze_js_ts_source(rel_path: str, source: str) -> FileAnalysis:
    analysis = FileAnalysis(file=rel_path, language="js_ts")
    clean = _strip_js_comments(source)

    def line_of(offset: int) -> int:
        return clean.count("\n", 0, offset) + 1

    reexported: Set[str] = set()
    for m in _JS_REEXPORT_LIST_RE.finditer(clean):
        for item in m.group(1).split(","):
            item = item.strip()
            if not item:
                continue
            parts = re.split(r"\s+as\s+", item)
            reexported.add(parts[0].strip())

    for m in _JS_FN_RE.finditer(clean):
        name = m.group("name")
        open_idx = m.end() - 1
        param_str, _ = _extract_balanced_parens(clean, open_idx)
        ln = line_of(m.start())
        analysis.symbols[name] = SymbolInfo(
            name=name,
            kind="async_function" if m.group("async") else "function",
            file=rel_path,
            line=ln,
            end_line=ln,
            exported=bool(m.group("export")) or (name in reexported),
            params=_parse_js_params(param_str),
        )

    for m in _JS_ARROW_RE.finditer(clean):
        name = m.group("name")
        if name in analysis.symbols:
            continue
        open_idx = m.end() - 1
        param_str, after_paren = _extract_balanced_parens(clean, open_idx)
        lookahead = clean[after_paren : after_paren + 120]
        if "=>" not in lookahead.split("\n")[0] and "=>" not in lookahead[:80]:
            continue
        ln = line_of(m.start())
        analysis.symbols[name] = SymbolInfo(
            name=name,
            kind="async_function" if m.group("async") else "function",
            file=rel_path,
            line=ln,
            end_line=ln,
            exported=bool(m.group("export")) or (name in reexported),
            params=_parse_js_params(param_str),
        )

    for m in _JS_CLASS_RE.finditer(clean):
        name = m.group("name")
        ln = line_of(m.start())
        analysis.symbols[name] = SymbolInfo(
            name=name,
            kind="class",
            file=rel_path,
            line=ln,
            end_line=ln,
            exported=bool(m.group("export")) or (name in reexported),
        )

    for m in _JS_TYPE_RE.finditer(clean):
        name = m.group("name")
        ln = line_of(m.start())
        analysis.symbols[name] = SymbolInfo(
            name=name,
            kind=m.group("kind"),
            file=rel_path,
            line=ln,
            end_line=ln,
            exported=bool(m.group("export")) or (name in reexported),
        )

    for m in _JS_ARROW_BARE_RE.finditer(clean):
        name = m.group("name")
        if name in analysis.symbols:
            continue
        ln = line_of(m.start())
        param = m.group("param")
        analysis.symbols[name] = SymbolInfo(
            name=name,
            kind="async_function" if m.group("async") else "function",
            file=rel_path,
            line=ln,
            end_line=ln,
            exported=bool(m.group("export")) or (name in reexported),
            params=[] if param == "async" else [ParamSpec(name=param, kind="pos_or_kw")],
        )

    for m in _JS_CONST_RE.finditer(clean):
        name = m.group("name")
        if name in analysis.symbols:
            continue
        ln = line_of(m.start())
        analysis.symbols[name] = SymbolInfo(
            name=name,
            kind="const",
            file=rel_path,
            line=ln,
            end_line=ln,
            exported=bool(m.group("export")) or (name in reexported),
        )

    # Class methods / interface members: scan the balanced body of each class/interface.
    for m in list(_JS_CLASS_RE.finditer(clean)) + list(_JS_TYPE_RE.finditer(clean)):
        owner = m.group("name")
        owner_info = analysis.symbols.get(owner)
        if owner_info is None:
            continue
        brace = clean.find("{", m.end())
        if brace < 0:
            continue
        # Only accept a brace that belongs to this declaration (no ';' or '=' before it).
        between = clean[m.end() : brace]
        if ";" in between or "=" in between:
            continue
        depth = 0
        end = len(clean)
        for idx in range(brace, len(clean)):
            ch = clean[idx]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = idx
                    break
        body = clean[brace + 1 : end]
        # Mask nested braces so only direct members are matched.
        masked: List[str] = []
        d = 0
        for ch in body:
            if ch == "{":
                d += 1
                masked.append(" ")
            elif ch == "}":
                d = max(0, d - 1)
                masked.append(" ")
            elif d > 0:
                masked.append("\n" if ch == "\n" else " ")
            else:
                masked.append(ch)
        masked_body = "".join(masked)
        owner_info.end_line = line_of(end)
        is_iface = owner_info.kind in {"interface", "type"}
        member_re = _JS_METHOD_RE if not is_iface else re.compile(
            r"^[ \t]*(?:readonly\s+)?(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*\??\s*(?:<[^>{}()]*>)?\s*\(",
            re.MULTILINE,
        )
        for mm in member_re.finditer(masked_body):
            mname = mm.group("name")
            if mname in _JS_KEYWORDS or mname in {"constructor_skip"}:
                continue
            full = f"{owner}.{mname}"
            if full in analysis.symbols:
                continue
            open_idx = brace + 1 + mm.end() - 1
            param_str, _ = _extract_balanced_parens(clean, open_idx)
            ln = line_of(brace + 1 + mm.start())
            analysis.symbols[full] = SymbolInfo(
                name=full,
                kind="method",
                file=rel_path,
                line=ln,
                end_line=ln,
                exported=owner_info.exported and not mname.startswith("#")
                and "private" not in mm.group(0)
                and "protected" not in mm.group(0),
                params=_parse_js_params(param_str),
            )

    seen_mods: Set[Tuple[str, Tuple[str, ...]]] = set()
    for m in _JS_IMPORT_FROM_RE.finditer(clean):
        mod = m.group("mod")
        clause = m.group("clause").strip()
        names: List[str] = []
        brace = re.search(r"\{([^}]*)\}", clause)
        if brace:
            for item in brace.group(1).split(","):
                item = item.strip()
                if not item:
                    continue
                item = re.sub(r"^type\s+", "", item)
                orig = re.split(r"\s+as\s+", item)[0].strip()
                if orig:
                    names.append(orig)
        default_part = re.sub(r"\{[^}]*\}", "", clause).strip().strip(",").strip()
        if default_part and not default_part.startswith("*"):
            names.append(default_part)
        key = (mod, tuple(names))
        if key not in seen_mods:
            seen_mods.add(key)
            analysis.imports.append(ImportRef(module=mod, names=names, level=0))

    for m in _JS_SIDE_EFFECT_IMPORT_RE.finditer(clean):
        mod = m.group("mod")
        key = (mod, ())
        if key not in seen_mods:
            seen_mods.add(key)
            analysis.imports.append(ImportRef(module=mod, names=[], level=0))

    for m in _JS_REQUIRE_RE.finditer(clean):
        mod = m.group("mod")
        key = (mod, ())
        if key not in seen_mods:
            seen_mods.add(key)
            analysis.imports.append(ImportRef(module=mod, names=[], level=0))

    for m in _JS_CALL_RE.finditer(clean):
        ident = m.group(1)
        if ident not in _JS_KEYWORDS:
            analysis.calls.add(ident)
            analysis.references.add(ident)
    for ident in re.findall(r"\b[A-Za-z_$][A-Za-z0-9_$]*\b", clean):
        if ident not in _JS_KEYWORDS:
            analysis.references.add(ident)

    return analysis


GENERIC_DECL_EXTS = {
    ".go", ".rs", ".java", ".kt", ".kts", ".rb", ".cs", ".php", ".swift",
    ".c", ".h", ".cc", ".cpp", ".hpp", ".scala", ".ex", ".exs",
}

_GENERIC_DECL_RE = re.compile(
    r"^[ \t]*(?P<mods>(?:(?:export|pub(?:\([^)]*\))?|public|private|protected|internal|static|final|"
    r"abstract|async|open|override|inline|unsafe|extern(?:\s+\"[^\"]*\")?)\s+)*)"
    r"(?P<kw>def|fn|func|function|class|struct|enum|interface|trait|type|module|object|record|impl)\s+"
    r"(?:\([^)]*\)\s*)?"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)",
    re.MULTILINE,
)
_GENERIC_IMPORT_RE = re.compile(
    r"""^[ \t]*(?:use|import|require|require_relative|using|mod)\s+\(?\s*['"]?(?P<mod>[A-Za-z0-9_./:\\-]+)""",
    re.MULTILINE,
)


SUPPORTED_EXTS = SUPPORTED_EXTS | GENERIC_DECL_EXTS


def analyze_generic_source(rel_path: str, source: str) -> FileAnalysis:
    """Best-effort declaration extractor for Go, Rust, Java, Ruby and similar languages.

    It records top-level declarations so symbol leases, removed-symbol checks and
    changed-symbol comparisons work outside Python and JS/TS. Import edges are
    recorded but only resolved when they are explicit relative paths.
    """
    analysis = FileAnalysis(file=rel_path, language="generic")
    for m in _GENERIC_DECL_RE.finditer(source):
        name = m.group("name")
        kw = m.group("kw")
        mods = m.group("mods") or ""
        if name in analysis.symbols:
            continue
        ln = source.count("\n", 0, m.start()) + 1
        if "pub" in mods or "export" in mods or "public" in mods:
            exported = True
        elif "private" in mods or "protected" in mods:
            exported = False
        elif Path(rel_path).suffix.lower() == ".go":
            exported = name[:1].isupper()
        elif Path(rel_path).suffix.lower() == ".rs":
            exported = False
        else:
            exported = not name.startswith("_")
        kind = {
            "fn": "function", "func": "function", "def": "function", "function": "function",
            "class": "class", "struct": "class", "record": "class", "object": "class",
            "interface": "interface", "trait": "interface", "enum": "enum", "type": "type",
        }.get(kw, kw)
        analysis.symbols[name] = SymbolInfo(
            name=name, kind=kind, file=rel_path, line=ln, end_line=ln, exported=exported
        )
    for m in _GENERIC_IMPORT_RE.finditer(source):
        mod = m.group("mod")
        if mod:
            analysis.imports.append(ImportRef(module=mod, names=[], level=0))
    for ident in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", source):
        analysis.references.add(ident)
    for m in _JS_CALL_RE.finditer(source):
        analysis.calls.add(m.group(1))
    return analysis


def analyze_source(rel_path: str, source: str) -> FileAnalysis:
    ext = Path(rel_path).suffix.lower()
    if ext in PYTHON_EXTS:
        return analyze_python_source(rel_path, source)
    if ext in JS_TS_EXTS:
        return analyze_js_ts_source(rel_path, source)
    if ext in GENERIC_DECL_EXTS:
        return analyze_generic_source(rel_path, source)
    return FileAnalysis(file=rel_path, language="other")


def analyze_file(repo_root: str | Path, rel_path: str) -> FileAnalysis:
    root = Path(repo_root).resolve()
    full = root / rel_path
    try:
        source = full.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return FileAnalysis(file=rel_path, language="other", parse_error=str(exc))
    return analyze_source(rel_path, source)


def _discover_source_files(repo_root: Path) -> List[str]:
    result: List[str] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(
            d for d in dirnames if d not in IGNORED_DIRS and not d.endswith(".egg-info")
        )
        for fname in sorted(filenames):
            ext = Path(fname).suffix.lower()
            if ext in SUPPORTED_EXTS:
                full = Path(dirpath) / fname
                try:
                    rel = full.relative_to(repo_root).as_posix()
                except ValueError:
                    continue
                result.append(rel)
    return result


def _build_python_module_index(rel_files: Sequence[str]) -> Dict[str, str]:
    """Map dotted Python module names to relative file paths (supports flat & src/ layouts)."""
    index: Dict[str, str] = {}
    for rel in rel_files:
        if not rel.endswith(".py"):
            continue
        candidates = [rel]
        if rel.startswith("src/"):
            candidates.append(rel[4:])
        for cand in candidates:
            if cand.endswith("/__init__.py"):
                mod = cand[: -len("/__init__.py")].replace("/", ".")
            elif cand == "__init__.py":
                mod = ""
            else:
                mod = cand[:-3].replace("/", ".")
            if mod and mod not in index:
                index[mod] = rel
    return index


def _resolve_python_import(
    importer_file: str,
    imp: ImportRef,
    py_index: Dict[str, str],
    file_set: Set[str],
) -> List[str]:
    resolved: List[str] = []
    if imp.level > 0:
        importer_parts = importer_file.split("/")
        pkg_parts = importer_parts[:-1]
        up = imp.level - 1
        if up > len(pkg_parts):
            return []
        base_parts = pkg_parts[: len(pkg_parts) - up] if up > 0 else pkg_parts
        if imp.module:
            mod_parts = base_parts + imp.module.split(".")
            for cand in [
                "/".join(mod_parts) + ".py",
                "/".join(mod_parts) + "/__init__.py",
            ]:
                if cand in file_set and cand not in resolved:
                    resolved.append(cand)
        for name in imp.names:
            if name == "*":
                continue
            sub_parts = base_parts + (imp.module.split(".") if imp.module else []) + [name]
            for cand in [
                "/".join(sub_parts) + ".py",
                "/".join(sub_parts) + "/__init__.py",
            ]:
                if cand in file_set and cand not in resolved:
                    resolved.append(cand)
        if not resolved and base_parts:
            init_cand = "/".join(base_parts) + "/__init__.py"
            if init_cand in file_set:
                resolved.append(init_cand)
        return resolved

    if imp.module:
        if imp.module in py_index:
            resolved.append(py_index[imp.module])
        for name in imp.names:
            if name == "*":
                continue
            sub_mod = f"{imp.module}.{name}"
            if sub_mod in py_index and py_index[sub_mod] not in resolved:
                resolved.append(py_index[sub_mod])
    return resolved


def _resolve_js_import(importer_file: str, mod: str, file_set: Set[str]) -> List[str]:
    if not mod.startswith("."):
        return []
    base_dir = Path(importer_file).parent
    raw_target = os.path.normpath((base_dir / mod).as_posix()).replace("\\", "/")
    if raw_target.startswith("./"):
        raw_target = raw_target[2:]
    candidates = [raw_target]
    if raw_target.endswith(".js"):
        stem = raw_target[:-3]
        candidates.extend([stem + ".ts", stem + ".tsx", stem + ".jsx"])
    for ext in [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]:
        candidates.append(raw_target + ext)
        candidates.append(f"{raw_target}/index{ext}")
    resolved: List[str] = []
    for cand in candidates:
        if cand in file_set and cand not in resolved:
            resolved.append(cand)
    return resolved


def build_repo_graph(
    repo_root: str | Path,
    overrides: Optional[Dict[str, Optional[str]]] = None,
) -> RepoGraph:
    """Build symbol and import graph for repo_root.

    overrides maps rel_path -> file source text (or None if deleted) to analyze
    virtual or worktree states without mutating disk.
    """
    root = Path(repo_root).resolve()
    rel_files = _discover_source_files(root)
    file_set = set(rel_files)
    if overrides:
        for rel, content in overrides.items():
            if content is None:
                file_set.discard(rel)
            elif Path(rel).suffix.lower() in SUPPORTED_EXTS:
                file_set.add(rel)

    sorted_files = sorted(file_set)
    graph = RepoGraph(repo_root=str(root))
    py_index = _build_python_module_index(sorted_files)

    for rel in sorted_files:
        if overrides and rel in overrides:
            src = overrides[rel]
            if src is None:
                continue
            analysis = analyze_source(rel, src)
        else:
            analysis = analyze_file(root, rel)
        graph.files[rel] = analysis
        graph.imports_out.setdefault(rel, set())
        graph.importers_in.setdefault(rel, set())

    for rel, analysis in graph.files.items():
        for imp in analysis.imports:
            if analysis.language == "python":
                targets = _resolve_python_import(rel, imp, py_index, file_set)
            elif analysis.language == "js_ts":
                targets = _resolve_js_import(rel, imp.module, file_set)
            else:
                targets = []
            imp.resolved_files = [t for t in targets if t != rel]
            for t in imp.resolved_files:
                graph.imports_out[rel].add(t)
                graph.importers_in.setdefault(t, set()).add(rel)

    return graph


def find_symbol_callers(
    graph: RepoGraph,
    target_file: str,
    symbol_name: str,
) -> List[str]:
    """Return repo files (other than target_file) that import or call symbol_name."""
    base_name = symbol_name.split(".")[-1]
    class_name = symbol_name.split(".")[0] if "." in symbol_name else None
    callers: List[str] = []

    candidate_files: Set[str] = set(graph.importers_in.get(target_file, set()))
    for imp_file in list(candidate_files):
        if imp_file.endswith("/__init__.py") or imp_file == "__init__.py":
            candidate_files.update(graph.importers_in.get(imp_file, set()))

    for other in sorted(candidate_files):
        if other == target_file:
            continue
        fa = graph.files.get(other)
        if fa is None:
            continue
        imported_names: Set[str] = set()
        imports_target = False
        for imp in fa.imports:
            if target_file in imp.resolved_files or any(
                t.endswith("/__init__.py") and t in graph.importers_in.get(target_file, set())
                for t in imp.resolved_files
            ):
                imports_target = True
                imported_names.update(imp.names)
        if not imports_target:
            continue

        if class_name is not None:
            if (
                class_name in imported_names
                or class_name in fa.references
                or "*" in imported_names
                or not imported_names
            ):
                if base_name in fa.calls or symbol_name in fa.calls or (
                    base_name == "__init__" and class_name in fa.calls
                ):
                    callers.append(other)
        else:
            if (
                base_name in imported_names
                or base_name in fa.calls
                or base_name in fa.references
                or "*" in imported_names
            ):
                callers.append(other)

    return callers


def compute_blast_radius(
    repo_root: str | Path,
    files: Sequence[str],
    symbols: Optional[Sequence[str]] = None,
    max_depth: int = 3,
    graph: Optional[RepoGraph] = None,
) -> Dict[str, Any]:
    """Compute direct/transitive importers, dependencies, and symbol callers."""
    g = graph if graph is not None else build_repo_graph(repo_root)
    target_files = [f.replace("\\", "/").lstrip("./") for f in files]
    target_set = set(target_files)

    direct_importers: Set[str] = set()
    direct_dependencies: Set[str] = set()
    for f in target_files:
        direct_importers.update(g.importers_in.get(f, set()) - target_set)
        direct_dependencies.update(g.imports_out.get(f, set()) - target_set)

    transitive: Dict[str, int] = {}
    queue: deque[Tuple[str, int]] = deque((imp, 1) for imp in sorted(direct_importers))
    visited: Set[str] = set(target_set) | set(direct_importers)
    while queue:
        curr, depth = queue.popleft()
        transitive[curr] = min(transitive.get(curr, depth), depth)
        if depth >= max_depth:
            continue
        for nxt in sorted(g.importers_in.get(curr, set())):
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, depth + 1))

    symbol_callers: Dict[str, List[str]] = {}
    parsed_symbols: List[Tuple[str, str]] = []
    for sym in symbols or []:
        if "::" in sym:
            sf, sn = sym.split("::", 1)
            parsed_symbols.append((sf.replace("\\", "/").lstrip("./"), sn))
        else:
            for tf in target_files:
                fa = g.files.get(tf)
                if fa and sym in fa.symbols:
                    parsed_symbols.append((tf, sym))
    if not parsed_symbols:
        for tf in target_files:
            fa = g.files.get(tf)
            if fa:
                for sname, sinfo in fa.symbols.items():
                    if sinfo.exported:
                        parsed_symbols.append((tf, sname))

    for tf, sname in parsed_symbols:
        callers = find_symbol_callers(g, tf, sname)
        if callers:
            symbol_callers[f"{tf}::{sname}"] = callers

    impacted_files = sorted(transitive.keys())
    return {
        "target_files": target_files,
        "direct_importers": sorted(direct_importers),
        "transitive_importers": [
            {"file": f, "depth": transitive[f]} for f in impacted_files
        ],
        "direct_dependencies": sorted(direct_dependencies),
        "symbol_callers": symbol_callers,
        "impacted_file_count": len(impacted_files),
    }


def compare_signatures(old_sym: SymbolInfo, new_sym: SymbolInfo) -> List[str]:
    """Compare two versions of a callable symbol and return human-readable breaking changes."""
    callable_kinds = {"function", "async_function", "method"}
    if old_sym.kind not in callable_kinds or new_sym.kind not in callable_kinds:
        return []

    reasons: List[str] = []
    old_pos = [p for p in old_sym.params if p.kind in {"posonly", "pos_or_kw"}]
    new_pos = [p for p in new_sym.params if p.kind in {"posonly", "pos_or_kw"}]
    old_kwonly = {p.name: p for p in old_sym.params if p.kind == "kwonly"}
    new_kwonly = {p.name: p for p in new_sym.params if p.kind == "kwonly"}
    old_has_vararg = any(p.kind == "vararg" for p in old_sym.params)
    new_has_vararg = any(p.kind == "vararg" for p in new_sym.params)
    old_has_varkw = any(p.kind == "varkw" for p in old_sym.params)
    new_has_varkw = any(p.kind == "varkw" for p in new_sym.params)

    if old_has_vararg and not new_has_vararg:
        reasons.append("removed variadic positional parameter (*args)")
    if old_has_varkw and not new_has_varkw:
        reasons.append("removed variadic keyword parameter (**kwargs)")

    old_req_pos = [p for p in old_pos if not p.has_default]
    new_req_pos = [p for p in new_pos if not p.has_default]
    if len(new_req_pos) > len(old_req_pos):
        added = [p.name for p in new_req_pos[len(old_req_pos) :]]
        reasons.append(f"added required positional parameter(s): {', '.join(added)}")

    if len(new_pos) < len(old_pos) and not new_has_vararg:
        old_names = {p.name for p in old_pos}
        new_all_names = {p.name for p in new_pos} | set(new_kwonly.keys())
        removed = sorted(old_names - new_all_names)
        if removed:
            reasons.append(f"removed parameter(s): {', '.join(removed)}")
        else:
            reasons.append(
                f"reduced positional parameter count from {len(old_pos)} to {len(new_pos)}"
            )

    for idx in range(min(len(old_pos), len(new_pos))):
        op = old_pos[idx]
        np = new_pos[idx]
        if op.name != np.name and not new_has_varkw:
            reasons.append(
                f"parameter #{idx + 1} renamed/reordered from '{op.name}' to '{np.name}'"
            )
            break
        if op.has_default and not np.has_default:
            reasons.append(f"optional parameter '{op.name}' became required")

    for name, np in new_kwonly.items():
        if not np.has_default:
            if name not in old_kwonly and name not in {p.name for p in old_pos}:
                reasons.append(f"added required keyword-only parameter '{name}'")
            elif name in old_kwonly and old_kwonly[name].has_default:
                reasons.append(f"optional keyword-only parameter '{name}' became required")

    for name in old_kwonly:
        if name not in new_kwonly and name not in {p.name for p in new_pos} and not new_has_varkw:
            reasons.append(f"removed keyword-only parameter '{name}'")

    return reasons


def clone_graph_with_overrides(
    base_graph: RepoGraph,
    overrides: Dict[str, Optional[str]],
) -> RepoGraph:
    """Incrementally update a RepoGraph for modified/deleted files without re-parsing the repo."""
    if not overrides:
        return base_graph
    file_set = set(base_graph.files.keys())
    for rel, content in overrides.items():
        if content is None:
            file_set.discard(rel)
        elif Path(rel).suffix.lower() in SUPPORTED_EXTS:
            file_set.add(rel)

    sorted_files = sorted(file_set)
    py_index = _build_python_module_index(sorted_files)
    graph = RepoGraph(repo_root=base_graph.repo_root)

    for rel in sorted_files:
        if rel in overrides:
            src = overrides[rel]
            if src is None:
                continue
            graph.files[rel] = analyze_source(rel, src)
        else:
            graph.files[rel] = base_graph.files[rel]
        graph.imports_out.setdefault(rel, set())
        graph.importers_in.setdefault(rel, set())

    for rel, analysis in graph.files.items():
        if rel in overrides or any(
            t in overrides for t in base_graph.imports_out.get(rel, set())
        ):
            for imp in analysis.imports:
                if analysis.language == "python":
                    targets = _resolve_python_import(rel, imp, py_index, file_set)
                elif analysis.language == "js_ts":
                    targets = _resolve_js_import(rel, imp.module, file_set)
                else:
                    targets = []
                resolved = [t for t in targets if t != rel]
                for t in resolved:
                    graph.imports_out[rel].add(t)
                    graph.importers_in.setdefault(t, set()).add(rel)
        else:
            for t in base_graph.imports_out.get(rel, set()):
                if t in file_set and t != rel:
                    graph.imports_out[rel].add(t)
                    graph.importers_in.setdefault(t, set()).add(rel)

    return graph
