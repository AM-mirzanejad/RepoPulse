"""AST-based Python complexity & maintainability analyzer + JS/TS heuristic analyzer."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass

BRANCH_NODES = (
    ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.IfExp, ast.ExceptHandler
)


@dataclass
class ComplexityHotspot:
    file: str
    symbol: str
    line: int
    cyclomatic: int
    loc: int
    max_nesting: int


@dataclass
class ComplexityResult:
    hotspots: list[ComplexityHotspot]
    silent_excepts: list[tuple[str, int]]
    any_type_count: int = 0
    avg_complexity: float = 1.0


def _is_silent_except(node: ast.ExceptHandler) -> bool:
    is_broad = node.type is None or (isinstance(node.type, ast.Name) and node.type.id == "Exception")
    return is_broad and len(node.body) == 1 and isinstance(node.body[0], ast.Pass)


def _node_branch_delta(node: ast.AST) -> int:
    if isinstance(node, BRANCH_NODES):
        return 1
    if isinstance(node, ast.BoolOp):
        return max(0, len(node.values) - 1)
    if isinstance(node, ast.comprehension):
        return 1 + len(node.ifs)
    return 0


class _FunctionVisitor(ast.NodeVisitor):
    def __init__(self, file_path: str) -> None:
        self.file_path = file_path
        self.hotspots: list[ComplexityHotspot] = []
        self.silent_excepts: list[tuple[str, int]] = []

    def _measure_fn(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        complexity = 1
        max_depth = 0
        stack: list[tuple[ast.AST, int]] = [(stmt, 0) for stmt in node.body]

        while stack:
            cur, depth = stack.pop()
            max_depth = max(max_depth, depth)
            complexity += _node_branch_delta(cur)
            if isinstance(cur, ast.ExceptHandler) and _is_silent_except(cur):
                self.silent_excepts.append((self.file_path, cur.lineno))

            next_depth = depth + 1 if isinstance(cur, BRANCH_NODES) else depth
            for child in ast.iter_child_nodes(cur):
                if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    stack.append((child, next_depth))

        end_line = getattr(node, "end_lineno", node.lineno) or node.lineno
        self.hotspots.append(
            ComplexityHotspot(
                file=self.file_path,
                symbol=node.name,
                line=node.lineno,
                cyclomatic=complexity,
                loc=max(1, end_line - node.lineno + 1),
                max_nesting=max_depth,
            )
        )

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._measure_fn(node)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._measure_fn(node)
        self.generic_visit(node)


TS_ANY_RE = re.compile(r":\s*any\b|\bas\s+any\b")
JS_BRANCH_RE = re.compile(r"\b(?:if|else if|for|while|case|catch)\b|&&|\|\||\?")
JS_FN_RE = re.compile(r"^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z0-9_]+)\s*\(")


def analyze_python_ast(rel_path: str, text: str) -> ComplexityResult:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return ComplexityResult(hotspots=[], silent_excepts=[])
    visitor = _FunctionVisitor(rel_path)
    visitor.visit(tree)
    avg = (
        sum(h.cyclomatic for h in visitor.hotspots) / len(visitor.hotspots)
        if visitor.hotspots
        else 1.0
    )
    return ComplexityResult(
        hotspots=visitor.hotspots,
        silent_excepts=visitor.silent_excepts,
        avg_complexity=round(avg, 2),
    )


def analyze_ts_js(rel_path: str, text: str) -> ComplexityResult:
    any_count = len(TS_ANY_RE.findall(text)) if rel_path.endswith((".ts", ".tsx")) else 0
    lines = text.splitlines()
    hotspots: list[ComplexityHotspot] = []

    for idx, line in enumerate(lines, 1):
        m = JS_FN_RE.match(line)
        if not m:
            continue
        fn_name = m.group(1)
        snippet = "\n".join(lines[idx - 1 : min(len(lines), idx + 80)])
        branches = 1 + len(JS_BRANCH_RE.findall(snippet))
        if branches >= 15:
            hotspots.append(
                ComplexityHotspot(
                    file=rel_path,
                    symbol=fn_name,
                    line=idx,
                    cyclomatic=branches,
                    loc=min(80, len(lines) - idx + 1),
                    max_nesting=0,
                )
            )

    return ComplexityResult(hotspots=hotspots, silent_excepts=[], any_type_count=any_count)
