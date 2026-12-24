"""Produce an inspectable, standard-library-only script without importing the CLI."""
import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MODULES = {'transfer', 'node_state', 'execution', 'options'}


def render():
    source = (ROOT / 'rmcp.py').read_text(encoding='utf-8')
    lines = source.splitlines(keepends=True)
    seen = set()
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef) and node.name == '_artifact_bytes':
            lines[node.lineno-1:node.end_lineno] = ['def _artifact_bytes():\n    return Path(__file__).resolve().read_bytes()\n'] + [''] * (node.end_lineno-node.lineno)
        if isinstance(node, ast.ImportFrom) and node.module in MODULES:
            name = node.module
            assert name not in seen and node.lineno == node.end_lineno
            seen.add(name)
            text = (ROOT / (name + '.py')).read_text(encoding='utf-8')
            lines[node.lineno-1] = f'# BEGIN src/{name}.py\n{text}\n# END src/{name}.py\n'
    if seen != MODULES:
        raise ValueError('missing module imports')
    result = ''.join(lines).encode('utf-8')
    compile(result, 'rmcp.py', 'exec')
    _check_py310_compat(result.decode('utf-8'))
    return result


def _check_py310_compat(source: str) -> None:
    """Fail build if PEP 701 (Python 3.12+) f-string syntax slips in."""
    tree = ast.parse(source, filename='rmcp.py', feature_version=(3, 10))
    byte_lines = [ln.encode('utf-8') for ln in source.splitlines()]
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            for val in node.values:
                if isinstance(val, ast.FormattedValue):
                    expr = val.value
                    if expr.lineno == expr.end_lineno:
                        raw = byte_lines[expr.lineno - 1][expr.col_offset:expr.end_col_offset]
                    else:
                        parts = [byte_lines[expr.lineno - 1][expr.col_offset:]]
                        parts.extend(byte_lines[expr.lineno:expr.end_lineno - 1])
                        parts.append(byte_lines[expr.end_lineno - 1][:expr.end_col_offset])
                        raw = b'\n'.join(parts)
                    seg = raw.decode('utf-8', errors='replace')
                    if '\\' in seg:
                        raise SyntaxError(
                            f'Python 3.10/3.11 incompatible backslash in f-string expr at line {expr.lineno}: {seg}'
                        )


if __name__ == '__main__':
    output = ROOT.parent / 'dist' / 'rmcp.py'
    output.parent.mkdir(exist_ok=True)
    output.write_bytes(render())
    output.chmod(0o755)
