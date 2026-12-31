"""Restricted Python analysis dialect: interpreted AST over a bounded byte slice.

No eval/exec of user code, attributes, imports, functions, classes, files or FFI.
This deliberately supports less than general Python. All outputs are unverified.
"""
import ast
import hashlib
import json
import math
import operator
import re
import time
from pathlib import Path

SOURCE_SHA256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
LIMITS = {'sourceChars': 4096, 'inputBytes': 65536, 'astNodes': 2048,
          'steps': 20000, 'wallSeconds': 1.5, 'loopItems': 1024,
          'outputs': 64, 'outputBytes': 32768, 'valueBytes': 8192}
ALLOWED = (ast.Module, ast.Expr, ast.Assign, ast.AugAssign, ast.For, ast.If,
           ast.Name, ast.Load, ast.Store, ast.Constant, ast.List, ast.Tuple,
           ast.Dict, ast.Subscript, ast.Slice, ast.BinOp, ast.UnaryOp,
           ast.BoolOp, ast.Compare, ast.Call, ast.Add, ast.Sub, ast.Mult,
           ast.FloorDiv, ast.Div, ast.Mod, ast.BitAnd, ast.BitOr, ast.BitXor,
           ast.LShift, ast.RShift, ast.USub, ast.UAdd, ast.Invert, ast.Not,
           ast.And, ast.Or, ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt,
           ast.GtE, ast.In, ast.NotIn, ast.Pass)


class ScriptLimit(ValueError):
    pass


class Runner:
    def __init__(self, data):
        self.data = bytes(data)
        self.steps = 0
        self.deadline = time.monotonic() + LIMITS['wallSeconds']
        self.outputs = []
        self.names = {'size': len(data)}
        self.functions = {'emit': self.emit, 'range': self.ranges,
                          'len': len, 'hex': self.hex_value, 'int': self.int_value,
                          'abs': abs, 'min': self.minimum, 'max': self.maximum,
                          'sum': self.sum_values, 'ascii': self.ascii_value,
                          'find': self.find, 'strings': self.strings,
                          'entropy': self.entropy}
        for width in (8, 16, 32, 64):
            for endian in ('little', 'big'):
                name = 'u8' if width == 8 else 'u' + str(width) + ('le' if endian == 'little' else 'be')
                self.functions[name] = self.reader(width // 8, endian)

    def tick(self, amount=1):
        self.steps += amount
        if self.steps > LIMITS['steps']:
            raise ScriptLimit('Script step budget exceeded')
        if time.monotonic() > self.deadline:
            raise ScriptLimit('Script wall budget exceeded')

    def bounded(self, value):
        used = 0
        def walk(v, depth=0):
            nonlocal used
            self.tick()
            if depth > 8:
                raise ScriptLimit('Value nesting exceeds 8')
            if v is None or type(v) is bool:
                used += 4
            elif type(v) is int:
                if not -(1 << 64) <= v < 1 << 64:
                    raise ScriptLimit('Integer outside bounded 64-bit magnitude')
                used += 24
            elif type(v) is float:
                if not math.isfinite(v):
                    raise ScriptLimit('Nonfinite result')
                used += 24
            elif type(v) is str:
                used += len(v.encode('utf8'))
            elif type(v) in (list, tuple):
                if len(v) > 1024:
                    raise ScriptLimit('List exceeds 1024 items')
                used += 2
                for x in v:
                    walk(x, depth + 1)
            elif type(v) is dict:
                if len(v) > 64 or any(type(k) is not str or len(k) > 80 for k in v):
                    raise ScriptLimit('Invalid dictionary keys/count')
                for k, x in v.items():
                    used += len(k.encode('utf8'))
                    walk(x, depth + 1)
            else:
                raise ScriptLimit('Unsupported value type')
            if used > LIMITS['valueBytes']:
                raise ScriptLimit('Value exceeds byte budget')
        walk(value)
        return value

    def index(self, offset, size=1):
        if type(offset) is not int or type(size) is not int or offset < 0 or size < 0 or offset + size > len(self.data):
            raise ScriptLimit('Read outside selected byte slice')
        self.tick(1 + size // 16)
        return offset

    def reader(self, width, endian):
        def read(offset):
            at = self.index(offset, width)
            return int.from_bytes(self.data[at:at + width], endian)
        return read

    def ranges(self, *args):
        if not 1 <= len(args) <= 3 or any(type(x) is not int for x in args):
            raise ScriptLimit('range requires 1–3 bounded integers')
        r = range(*args)
        if len(r) > LIMITS['loopItems']:
            raise ScriptLimit('range exceeds 1024 items')
        return list(r)

    def hex_value(self, value):
        if type(value) is not int:
            raise ScriptLimit('hex requires integer')
        return hex(value)

    def int_value(self, value):
        if type(value) is str:
            if len(value) > 24:
                raise ScriptLimit('int text exceeds 24 characters')
            return int(value, 0 if value.lower().startswith(('0x', '-0x')) else 10)
        if type(value) not in (int, float, bool):
            raise ScriptLimit('int requires scalar')
        return int(value)

    def minimum(self, value):
        return min(value)

    def maximum(self, value):
        return max(value)

    def sum_values(self, value):
        if type(value) not in (list, tuple) or any(type(x) is not int for x in value):
            raise ScriptLimit('sum requires an integer list')
        self.tick(len(value))
        return sum(value)

    def ascii_value(self, offset, length):
        if type(length) is not int or length > 256:
            raise ScriptLimit('ascii length exceeds 256')
        at = self.index(offset, length)
        return ''.join(chr(x) if 32 <= x <= 126 else '.' for x in self.data[at:at + length])

    def find(self, pattern):
        if type(pattern) is not str:
            raise ScriptLimit('find requires hex tokens')
        tokens = pattern.split()
        if not 1 <= len(tokens) <= 64 or any(not re.fullmatch(r'[0-9a-fA-F]{2}|\?\?', x) for x in tokens):
            raise ScriptLimit('find requires 1–64 hex tokens or ??')
        parsed = [None if x == '??' else int(x, 16) for x in tokens]
        result = []
        for i in range(len(self.data) - len(parsed) + 1):
            if i % 16 == 0:
                self.tick(len(parsed))
            if all(v is None or self.data[i + j] == v for j, v in enumerate(parsed)):
                result.append(i)
                if len(result) == 64:
                    break
        return result

    def strings(self):
        self.tick(1 + len(self.data) // 16)
        return [{'offset': m.start(), 'text': m.group()[:128].decode('ascii'), 'truncated': len(m.group()) > 128}
                for m in list(re.finditer(rb'[\x20-\x7e]{4,}', self.data))[:64]]

    def entropy(self):
        self.tick(1 + len(self.data) // 16)
        if not self.data:
            return 0.0
        counts = [0] * 256
        for v in self.data:
            counts[v] += 1
        return -sum((n / len(self.data)) * math.log2(n / len(self.data)) for n in counts if n)

    def transport(self, value):
        if type(value) is int and abs(value) > (1 << 53) - 1:
            return {'integer': str(value), 'encoding': 'decimal'}
        if type(value) in (list, tuple):
            return [self.transport(v) for v in value]
        if type(value) is dict:
            return {k: self.transport(v) for k, v in value.items()}
        return value

    def emit(self, label, value):
        if type(label) is not str or len(label) > 80 or len(self.outputs) >= LIMITS['outputs']:
            raise ScriptLimit('emit label/output bound exceeded')
        self.bounded(value)
        candidate = self.outputs + [{'label': label, 'value': self.transport(value)}]
        if len(json.dumps(candidate, ensure_ascii=False).encode('utf8')) > LIMITS['outputBytes']:
            raise ScriptLimit('Output exceeds 32 KiB')
        self.outputs = candidate
        return None

    def name(self, name):
        if not re.fullmatch('[A-Za-z][A-Za-z0-9_]{0,39}', name) or name in self.functions or name == 'size':
            raise ScriptLimit('Reserved/invalid assignment name')
        return name

    def binary(self, op, left, right):
        if isinstance(op, ast.Add) and type(left) is type(right) and type(left) in (str, list, tuple):
            if len(left) + len(right) > 1024:
                raise ScriptLimit('Concatenation exceeds 1024')
            return left + right
        if type(left) not in (int, float) or type(right) not in (int, float):
            raise ScriptLimit('Arithmetic requires numbers; repetition is unsupported')
        if isinstance(op, (ast.LShift, ast.RShift)) and (type(right) is not int or not 0 <= right <= 63):
            raise ScriptLimit('Shift outside 0–63')
        ops = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
               ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv,
               ast.Mod: operator.mod, ast.BitAnd: operator.and_, ast.BitOr: operator.or_,
               ast.BitXor: operator.xor, ast.LShift: operator.lshift, ast.RShift: operator.rshift}
        return ops[type(op)](left, right)

    def expr(self, node):
        self.tick()
        if isinstance(node, ast.Constant):
            value = node.value
        elif isinstance(node, ast.Name):
            if node.id not in self.names:
                raise ScriptLimit('Unknown name: ' + node.id[:40])
            value = self.names[node.id]
        elif isinstance(node, (ast.List, ast.Tuple)):
            value = [self.expr(x) for x in node.elts]
        elif isinstance(node, ast.Dict):
            value = {self.expr(k): self.expr(v) for k, v in zip(node.keys, node.values)}
        elif isinstance(node, ast.BinOp):
            value = self.binary(node.op, self.expr(node.left), self.expr(node.right))
        elif isinstance(node, ast.UnaryOp):
            fn = {ast.USub: operator.neg, ast.UAdd: operator.pos, ast.Invert: operator.invert, ast.Not: operator.not_}[type(node.op)]
            value = fn(self.expr(node.operand))
        elif isinstance(node, ast.BoolOp):
            value = self.expr(node.values[0])
            for item in node.values[1:]:
                if isinstance(node.op, ast.And) and not value or isinstance(node.op, ast.Or) and value:
                    break
                value = self.expr(item)
        elif isinstance(node, ast.Compare):
            left, value = self.expr(node.left), True
            ops = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt,
                   ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge,
                   ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b}
            for op, right in zip(node.ops, node.comparators):
                next_value = self.expr(right)
                if not ops[type(op)](left, next_value):
                    value = False
                    break
                left = next_value
        elif isinstance(node, ast.Subscript):
            target = self.expr(node.value)
            if type(target) not in (list, tuple, str, dict):
                raise ScriptLimit('Unsupported subscript target')
            if isinstance(node.slice, ast.Slice):
                parts = [self.expr(v) if v else None for v in (node.slice.lower, node.slice.upper, node.slice.step)]
                if any(v is not None and type(v) is not int for v in parts):
                    raise ScriptLimit('Slice requires integer indexes')
                value = target[slice(*parts)]
            else:
                value = target[self.expr(node.slice)]
        elif isinstance(node, ast.Call):
            if not isinstance(node.func, ast.Name) or node.func.id not in self.functions or node.keywords or len(node.args) > 3:
                raise ScriptLimit('Only documented helper calls are allowed')
            value = self.functions[node.func.id](*[self.expr(x) for x in node.args])
        else:
            raise ScriptLimit('Unsupported expression: ' + type(node).__name__)
        return self.bounded(value)

    def body(self, statements):
        for node in statements:
            self.tick()
            if isinstance(node, ast.Assign):
                if len(node.targets) != 1 or not isinstance(node.targets[0], ast.Name):
                    raise ScriptLimit('Assignment requires one simple name')
                self.names[self.name(node.targets[0].id)] = self.expr(node.value)
            elif isinstance(node, ast.AugAssign):
                if not isinstance(node.target, ast.Name):
                    raise ScriptLimit('Augmented assignment requires simple name')
                name = self.name(node.target.id)
                if name not in self.names:
                    raise ScriptLimit('Unknown assignment name')
                self.names[name] = self.bounded(self.binary(node.op, self.names[name], self.expr(node.value)))
            elif isinstance(node, ast.Expr):
                self.expr(node.value)
            elif isinstance(node, ast.If):
                self.body(node.body if self.expr(node.test) else node.orelse)
            elif isinstance(node, ast.For):
                if not isinstance(node.target, ast.Name):
                    raise ScriptLimit('for requires simple name')
                name, values = self.name(node.target.id), self.expr(node.iter)
                if type(values) not in (list, tuple, str) or len(values) > LIMITS['loopItems']:
                    raise ScriptLimit('for requires bounded sequence')
                for value in values:
                    self.tick()
                    self.names[name] = value
                    self.body(node.body)
                self.body(node.orelse)
            elif not isinstance(node, ast.Pass):
                raise ScriptLimit('Unsupported statement: ' + type(node).__name__)


def run_script(data, source):
    if not isinstance(source, str) or len(source) > LIMITS['sourceChars'] or not source.strip():
        raise ScriptLimit('Script requires 1–4096 source characters')
    if not 0 < len(data) <= LIMITS['inputBytes']:
        raise ScriptLimit('Script input requires 1–65536 bytes')
    tree = ast.parse(source, mode='exec')
    nodes = list(ast.walk(tree))
    if len(nodes) > LIMITS['astNodes'] or any(not isinstance(n, ALLOWED) for n in nodes):
        raise ScriptLimit('Unsupported Python syntax or AST budget exceeded')
    runner = Runner(data)
    runner.body(tree.body)
    return {'schema': 'browser-lab-script-v1', 'engine': 'Python restricted interpreter',
            'dialect': 'restricted-python-analysis-v1', 'scriptSha256': hashlib.sha256(source.encode()).hexdigest(),
            'sourceSha256': SOURCE_SHA256, 'sliceSha256': hashlib.sha256(data).hexdigest(),
            'outputs': runner.outputs, 'steps': runner.steps, 'limits': LIMITS,
            'status': 'completed-unverified', 'integerEncoding': 'Values outside JavaScript safe-integer range use {integer: decimal-string, encoding: decimal}', 'meaning': 'User analysis script output; not verified program semantics or authenticated provenance'}
