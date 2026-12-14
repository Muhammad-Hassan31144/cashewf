import io
import json
import sqlite3
import unittest
from contextlib import redirect_stdout, redirect_stderr
from unittest.mock import patch
from cashewf.cli.main import main
from cashewf.diagnostics import doctor
from cashewf.logging import debug_event

class FoundationTests(unittest.TestCase):
    def invoke(self, args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = main(args)
        return status, out.getvalue(), err.getvalue()
    def test_doctor(self):
        status, out, err = self.invoke(["doctor", "--json"])
        self.assertEqual(status, 0)
        self.assertTrue(json.loads(out)["ok"])
        self.assertEqual(err, "")
    def test_os(self):
        with patch("cashewf.diagnostics.platform.system", return_value="Windows"):
            self.assertFalse(doctor()["ok"])
    def test_python(self):
        with patch("cashewf.diagnostics.sys.version_info", (3, 11)):
            self.assertFalse(doctor()["ok"])
    def test_sqlite(self):
        with patch("cashewf.diagnostics.sqlite3.connect", side_effect=sqlite3.Error("secret")):
            status, out, err = self.invoke(["doctor", "--json"])
            self.assertEqual(status, 1)
            self.assertNotIn("secret", out+err)
    def test_invalid(self):
        status, out, err = self.invoke(["secret"])
        self.assertEqual(status, 2)
        self.assertNotIn("secret", out+err)
    def test_interrupt(self):
        with patch("cashewf.cli.main.doctor", side_effect=KeyboardInterrupt):
            self.assertEqual(self.invoke(["doctor"])[0], 130)
    def test_unexpected(self):
        with patch("cashewf.cli.main.doctor", side_effect=RuntimeError("secret")):
            status, out, err = self.invoke(["--debug", "doctor"])
            self.assertEqual(status, 1)
            self.assertIn("DEBUG CSH-CORE-001", err)
            self.assertNotIn("secret", out+err)
    def test_allowlist(self):
        with self.assertRaises(TypeError):
            debug_event("secret", io.StringIO())
