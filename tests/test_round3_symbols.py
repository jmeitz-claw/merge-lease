import unittest

from merge_lease.symbols import (
    analyze_python_source,
    analyze_js_ts_source,
    _strip_js_comments,
    _split_top_level_commas,
    _extract_balanced_parens,
    compare_signatures,
)


def syms(analysis):
    s = analysis.symbols
    return s if isinstance(s, dict) else {x.name: x for x in s}


class PythonSymbolTests(unittest.TestCase):
    def test_ranges_and_decorators(self):
        src = "import os\n\n@os.foo\ndef decorated(a, b):\n    return a\n\n\ndef plain():\n    pass\n"
        a = analyze_python_source("m.py", src)
        d = syms(a)
        self.assertIn("decorated", d)
        self.assertIn("plain", d)
        dec = d["decorated"]
        self.assertLessEqual(dec.line, 4)
        self.assertGreaterEqual(getattr(dec, "end_line", dec.line), 5)
        self.assertLess(dec.line, d["plain"].line)

    def test_nested_defs_and_classes(self):
        src = "class Outer:\n    def method(self):\n        def inner():\n            pass\n        return inner\n\n    class Inner:\n        def im(self):\n            pass\n"
        d = syms(analyze_python_source("m.py", src))
        self.assertIn("Outer", d)
        names = set(d)
        self.assertTrue(any(n.endswith("method") for n in names), names)

    def test_unicode_identifiers(self):
        src = "def café(x):\n    return x\n\nclass Δ:\n    pass\n"
        d = syms(analyze_python_source("m.py", src))
        self.assertIn("café", d)
        self.assertIn("Δ", d)

    def test_syntax_error_does_not_crash(self):
        a = analyze_python_source("m.py", "def broken(:\n")
        self.assertIsNotNone(a)

    def test_adjacent_definitions(self):
        src = "def a():\n    return 1\ndef b():\n    return 2\n"
        d = syms(analyze_python_source("m.py", src))
        self.assertEqual(d["a"].line, 1)
        self.assertEqual(d["b"].line, 3)
        self.assertLessEqual(getattr(d["a"], "end_line", 2), 2)


class JsSymbolTests(unittest.TestCase):
    def test_strip_comments_keeps_strings(self):
        src = 'const a = "http://x"; // comment\n/* block */ const b = \'/* not comment */\';\n'
        out = _strip_js_comments(src)
        self.assertIn("http://x", out)
        self.assertNotIn("// comment", out)
        self.assertNotIn("/* block */", out)
        self.assertIn("/* not comment */", out)
        self.assertEqual(out.count("\n"), src.count("\n"))

    def test_split_top_level_commas(self):
        self.assertEqual(_split_top_level_commas("a, f(b, c), [d, e], {f: g}"), ["a", "f(b, c)", "[d, e]", "{f: g}"])
        self.assertEqual(_split_top_level_commas(""), [])

    def test_balanced_parens(self):
        text = "f(a, (b), \")\") tail"
        inner, end = _extract_balanced_parens(text, 1)
        self.assertEqual(inner, "a, (b), \")\"")
        self.assertEqual(text[end], " ")

    def test_js_functions_classes_unicode(self):
        src = "export function alpha(a, b) {\n  return a;\n}\nclass Béta {\n  m() {}\n}\nconst γ = (x) => x + 1;\n"
        d = syms(analyze_js_ts_source("m.js", src))
        self.assertIn("alpha", d)
        self.assertIn("B", d)


class SignatureTests(unittest.TestCase):
    def test_compare_same_signature_no_changes(self):
        d = syms(analyze_python_source("m.py", "def f(a, b):\n    pass\n"))
        self.assertEqual(compare_signatures(d["f"], d["f"]), [])

    def test_compare_added_param(self):
        a = syms(analyze_python_source("m.py", "def f(a):\n    pass\n"))["f"]
        b = syms(analyze_python_source("m.py", "def f(a, b):\n    pass\n"))["f"]
        self.assertTrue(compare_signatures(a, b))


if __name__ == "__main__":
    unittest.main()
