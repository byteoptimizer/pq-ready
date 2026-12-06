"""Comment stripping keeps offsets and line numbers and never eats code."""

import unittest

import _paths  # noqa: F401
from pqready import source


class StripTest(unittest.TestCase):
    def check_same_shape(self, text, lang):
        st = source.strip(text, lang)
        self.assertEqual(len(st.text), len(text))
        self.assertEqual(st.text.count("\n"), text.count("\n"))
        return st

    def test_python_docstring_and_hash(self):
        text = 'def f():\n    """doc rsa.encrypt"""\n    x = "#not a comment"  # real comment\n'
        st = self.check_same_shape(text, "python")
        self.assertNotIn("rsa.encrypt", st.text)
        self.assertIn('"#not a comment"', st.text)
        self.assertNotIn("real comment", st.text)
        self.assertEqual(st.comments[3], ["# real comment"])

    def test_python_triple_quoted_argument_is_kept(self):
        text = 'q = run(\n    """\n    SELECT 1\n    """)\n'
        st = self.check_same_shape(text, "python")
        self.assertIn("SELECT 1", st.text)

    def test_js_url_and_template(self):
        text = 'const u = "http://x"; // c\nconst t = `a // b ${x}`;\n'
        st = self.check_same_shape(text, "javascript")
        self.assertIn('"http://x"', st.text)
        self.assertIn("`a // b ${x}`", st.text)
        self.assertNotIn("// c", st.text)

    def test_go_raw_string(self):
        text = "s := `// not a comment`\n/* block\n comment */ x := 1\n"
        st = self.check_same_shape(text, "go")
        self.assertIn("`// not a comment`", st.text)
        self.assertNotIn("block", st.text)
        self.assertIn("x := 1", st.text)

    def test_rust_lifetimes_and_raw(self):
        text = "fn f<'a>(x: &'a str) { let c = '\"'; let r = r#\"// x \"y\"\"#; } // tail\n"
        st = self.check_same_shape(text, "rust")
        self.assertIn("let r =", st.text)
        self.assertNotIn("tail", st.text)

    def test_csharp_verbatim(self):
        text = 'var p = @"C:\\dir\\"; var q = 1; // c\n'
        st = self.check_same_shape(text, "csharp")
        self.assertIn("var q = 1;", st.text)
        self.assertNotIn("// c", st.text)

    def test_php_attribute_is_not_comment(self):
        text = "#[Attr]\nclass A {} # c\n"
        st = self.check_same_shape(text, "php")
        self.assertIn("#[Attr]", st.text)
        self.assertNotIn("# c", st.text)

    def test_ruby_begin_end(self):
        text = "a = 1\n=begin\nhidden\n=end\nb = \"#{a}\"\n"
        st = self.check_same_shape(text, "ruby")
        self.assertNotIn("hidden", st.text)
        self.assertIn('"#{a}"', st.text)

    def test_apache_only_line_start_comments(self):
        text = "# comment\nSSLCipherSuite HIGH:!aNULL\n"
        st = self.check_same_shape(text, "apache")
        self.assertNotIn("comment", st.text)
        self.assertIn("HIGH:!aNULL", st.text)

    def test_many_comments_are_fast(self):
        import time
        text = "# c\n" * 150000
        t0 = time.time()
        st = source.strip(text, "python")
        self.assertEqual(len(st.comments), 150000)
        self.assertLess(time.time() - t0, 5.0)

    def test_rust_cfg_test_predicates(self):
        from pqready import engine
        req = engine._requires_test
        self.assertTrue(req("test"))
        self.assertTrue(req("all(test, unix)"))
        self.assertFalse(req("any(test, target_os = \"linux\")"))
        self.assertFalse(req('feature = "test-utils"'))
        self.assertFalse(req("not(test)"))
        self.assertFalse(req("all(not(test), unix)"))

    def test_rust_test_ranges(self):
        from pqready import engine
        arm = "match x {\n    #[cfg(test)]\n    A => a(),\n    B => {\n        prod();\n    }\n}\n"
        self.assertEqual(engine.rust_test_ranges(arm), [])
        fn = "#[cfg(test)]\nfn f(x: [u8; 4]) {\n    a();\n    b();\n}\nfn g() {}\n"
        self.assertEqual(engine.rust_test_ranges(fn), [(1, 5)])
        use = "#[cfg(test)]\nuse std::fmt;\nfn prod() {}\n"
        self.assertEqual(engine.rust_test_ranges(use), [(1, 2)])

    def test_in_string(self):
        st = source.strip('a = "xyz" + b\n', "python")
        self.assertFalse(st.in_string(4))  # the opening quote
        self.assertTrue(st.in_string(5))
        self.assertFalse(st.in_string(10))


if __name__ == "__main__":
    unittest.main()
