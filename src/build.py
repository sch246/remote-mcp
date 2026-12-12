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
    return result


if __name__ == '__main__':
    output = ROOT.parent / 'dist' / 'rmcp.py'
    output.parent.mkdir(exist_ok=True)
    output.write_bytes(render())
    output.chmod(0o755)
