import unittest
from analysis_scripts import run_script, ScriptLimit


class ScriptTests(unittest.TestCase):
    def test_actual_read_loop_and_outputs(self):
        r = run_script(b'ABCD\x01\x02\x03\x04', 'total = 0\nfor i in range(4):\n    total += u8(i)\nemit("sum", total)\nemit("word", hex(u32le(4)))\nemit("hits", find("41 ?? 43"))\nemit("text", ascii(0,4))')
        self.assertEqual([x['value'] for x in r['outputs']], [266, '0x4030201', [0], 'ABCD'])
        self.assertLess(r['steps'], 20000)
        self.assertEqual(len(r['scriptSha256']), 64)

    def test_exact_wide_integer_transport(self):
        r = run_script(bytes([255]) * 8, 'emit("wide", u64le(0))')
        self.assertEqual(r['outputs'][0]['value'], {'integer': '18446744073709551615', 'encoding': 'decimal'})

    def test_control_and_data_only(self):
        r = run_script(b'ABCD', 'values = [1,2,3]\nif size == 4 and len(values) == 3:\n    emit("chosen", {"n": sum(values), "s": "ALDER"[1:3]})')
        self.assertEqual(r['outputs'][0]['value'], {'n': 6, 's': 'LD'})

    def test_refusals(self):
        for code in ['import os', 'from js import fetch', 'x = ().__class__', 'eval("1")', 'open("/input.bin")', 'while True: pass', 'def f(): pass', 'x = [i for i in range(2)]', 'emit = 1', 'x = "A" * 1000000', 'x = 2 ** 99', 'for i in range(1025): pass', 'x = 1 << 64', 'emit("bad", u32le(2))']:
            with self.subTest(code=code), self.assertRaises((ValueError, TypeError)):
                run_script(b'ABCD', code)

    def test_budgets_and_hidden_code(self):
        for code in ['for i in range(100):\n    for j in range(100):\n        x = u8(0)', 'for i in range(65): emit("n", i)', 'if False:\n    import os']:
            with self.assertRaises(ValueError):
                run_script(b'A', code)
        with self.assertRaises(ValueError):
            run_script(bytes(65537), 'emit("size",size)')
        with self.assertRaises(ValueError):
            run_script(b'A', 'x' * 4097)
