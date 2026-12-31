"""Offline parser subprocess. Only trusted code and installed grammars are imported."""

import ast
import json
import posixpath
import resource
import sys

import tree_sitter_javascript as js
import tree_sitter_typescript as ts
from tree_sitter import Language, Parser

JS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
TS_ALTERNATES = {
    ".js": (".ts", ".tsx"),
    ".jsx": (".tsx",),
    ".mjs": (".mts",),
    ".cjs": (".cts",),
}
PARSERS = {
    "js": Parser(Language(js.language())),
    "ts": Parser(Language(ts.language_typescript())),
    "tsx": Parser(Language(ts.language_tsx())),
}


class Imports:
    def __init__(self, paths):
        self.paths = paths
        self.ids = {path: i for i, path in enumerate(paths)}
        self.rows = set()

    def record(self, line, kind, target=None):
        self.rows.add((self.source, line, kind, self.ids.get(target)))
        if len(self.rows) > 50000:
            raise OverflowError

    def resolve(self, line, candidates, *, optional=False):
        hits = [p for p in candidates if p in self.ids]
        if len(hits) > 1:
            self.record(line, "ambiguous")
        elif hits:
            self.record(line, "import", hits[0])
        elif not optional:
            self.record(line, "unresolved")
        return bool(hits)

    def python(self, path, text):
        package = path.split("/")[:-1]
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.module(node.lineno, alias.name.split("."), [])
            elif isinstance(node, ast.ImportFrom):
                base = []
                if node.level:
                    if node.level > len(package):
                        self.record(node.lineno, "unresolved")
                        continue
                    base = package[: len(package) + 1 - node.level]
                if node.module:
                    base += node.module.split(".")
                self.module(node.lineno, base, node.names)
            elif isinstance(node, ast.Call) and (
                getattr(node.func, "id", "")
                in {"__import__", "import_module", "exec", "eval"}
                or getattr(node.func, "attr", "") == "import_module"
            ):
                self.record(node.lineno, "dynamic")

    def module(self, line, parts, names):
        if len(parts) > 64:
            self.record(line, "unsupported")
            return
        for i in range(1, len(parts)):
            parent = "/".join(parts[:i]) + "/__init__.py"
            if parent != self.paths[self.source]:
                self.resolve(line, [parent], optional=True)
        base = "/".join(parts)
        found = (
            names and self.paths[self.source] == base + "/__init__.py"
        ) or self.resolve(line, [base + ".py", base + "/__init__.py"], optional=True)
        for alias in names:
            if alias.name == "*":
                self.record(line, "wildcard")
                continue
            child = base + "/" + alias.name
            sub = self.resolve(
                line, [child + ".py", child + "/__init__.py"], optional=True
            )
            if not found and not sub:
                self.record(line, "unresolved")
        if not found and not names:
            self.record(line, "unresolved")

    def javascript(self, path, text):
        dialect = (
            "tsx"
            if path.endswith(".tsx")
            else ("ts" if path.endswith((".ts", ".mts", ".cts")) else "js")
        )
        root = PARSERS[dialect].parse(text.encode()).root_node
        if root.has_error:
            self.record(1, "syntax")
        stack = [root]
        while stack:
            node = stack.pop()
            stack.extend(node.named_children)
            line = node.start_point.row + 1
            if node.type in {
                "import_statement",
                "import_require_clause",
                "export_statement",
            }:
                literal = node.child_by_field_name("source")
                if literal is None:
                    continue
            elif node.type == "call_expression":
                func = node.child_by_field_name("function")
                if (
                    func
                    and func.type == "member_expression"
                    and func.text
                    in (
                        b"require.resolve",
                        b"require.context",
                        b"import.meta.glob",
                        b"module.require",
                    )
                ):
                    self.record(line, "unsupported")
                    continue
                if (
                    func is None
                    or func.type not in {"identifier", "import"}
                    or func.text not in (b"require", b"import")
                ):
                    continue
                args = node.child_by_field_name("arguments")
                literal = (
                    args.named_child(0) if args and args.type == "arguments" else None
                )
                if literal is None or literal.type != "string":
                    self.record(line, "dynamic")
                    continue
            else:
                continue
            spec = literal.text[1:-1].decode()
            if not spec.startswith(("./", "../")) or any(c in spec for c in "\\?#\0"):
                self.record(line, "unresolved")
                continue
            base = posixpath.normpath(posixpath.join(posixpath.dirname(path), spec))
            if base == ".." or base.startswith("../"):
                self.record(line, "unresolved")
                continue
            if base == ".":
                base = ""
            stem, suffix = posixpath.splitext(base)
            if suffix in JS:
                options = [base]
                options.extend(stem + ext for ext in TS_ALTERNATES.get(suffix, ()))
            else:
                options = [
                    p + ext for p in (base, posixpath.join(base, "index")) for ext in JS
                ]
            self.resolve(line, options)

    def parse(self, index, text):
        self.source = index
        path = self.paths[index]
        try:
            if path.endswith(".py"):
                self.python(path, text)
            else:
                self.javascript(path, text)
        except (SyntaxError, ValueError, RecursionError) as exc:
            self.record(getattr(exc, "lineno", None) or 1, "syntax")


if __name__ == "__main__":
    for key, limit in (
        (resource.RLIMIT_CPU, 20),
        (resource.RLIMIT_AS, 512 << 20),
        (resource.RLIMIT_FSIZE, 4 << 20),
        (resource.RLIMIT_CORE, 0),
    ):
        resource.setrlimit(key, (limit, limit))
    stream = sys.stdin.buffer
    imports = Imports(json.loads(stream.readline()))
    for entry in stream:
        imports.parse(*json.loads(entry))
    json.dump(sorted(imports.rows), sys.stdout)
