import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import leakguard as lg

# Fake values, built from parts so that scanners do not flag this file.
AWS = "AKIA" + "Q7X2M5N3P6R4T2V7"
GITHUB = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
RANDOM = "k9$Lm2" + "vQx7!Rt4Wz"


class LineTests(unittest.TestCase):
    def rules(self, text):
        return [f.rule for f in lg.scan_line(text, "f", 1)]

    def test_known_formats(self):
        self.assertEqual(self.rules(f"key = {AWS}"), ["aws-access-key"])
        self.assertEqual(self.rules(f'token = "{GITHUB}"'), ["github-token"])
        self.assertEqual(self.rules("-----BEGIN RSA " + "PRIVATE KEY-----"), ["private-key"])
        self.assertEqual(self.rules("postgres://app:" + "s3cretpw@db/x"), ["url-password"])

    def test_generic_assignment(self):
        self.assertEqual(self.rules(f'password = "{RANDOM}"'), ["generic-secret"])

    def test_placeholders_and_words_are_quiet(self):
        for value in ("your_password_here", "${DB_PASSWORD_VALUE}", "aaaaaaaaaaaaaaaa", "changeme-changeme"):
            self.assertEqual(self.rules(f'password = "{value}"'), [], value)

    def test_inline_ignore(self):
        self.assertEqual(self.rules(f"{AWS}  # leakguard:ignore"), [])

    def test_mask_hides_secret(self):
        self.assertNotIn(AWS, lg.scan_line(AWS, "f", 1)[0].masked)


class RepoTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.git("init", "-q")

    def git(self, *args):
        subprocess.run(["git", "-C", self.root, "-c", "user.name=t", "-c", "user.email=t@example.test",
                        "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)

    def write(self, name, text):
        (self.root / name).write_text(text)

    def run_tool(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = lg.main([str(self.root), *args])
        return code, out.getvalue()

    def test_deleted_secret_is_found_in_history(self):
        self.write("app.py", f"one\nkey = '{AWS}'\n")
        self.git("add", "."), self.git("commit", "-qm", "add")
        self.write("app.py", "one\n")
        self.git("add", "."), self.git("commit", "-qm", "remove")
        self.assertEqual(self.run_tool()[0], 0)
        code, text = self.run_tool("--history")
        self.assertEqual(code, 1)
        self.assertIn("app.py:2 in commit", text)
        self.assertNotIn(AWS, text)

    def test_staged_only(self):
        self.write("a.txt", AWS)
        self.assertEqual(self.run_tool("--staged")[0], 0)
        self.git("add", ".")
        self.assertEqual(self.run_tool("--staged")[0], 1)

    def test_content_that_looks_like_a_diff_header(self):
        self.write("real.txt", f"++ b/fake.txt\n{AWS}\n")
        self.git("add", ".")
        self.assertIn("real.txt:2", self.run_tool("--staged")[1])

    def test_gitignore_and_binary_files_are_skipped(self):
        self.write(".gitignore", "local.env\n")
        self.write("local.env", AWS)
        (self.root / "data.bin").write_bytes(b"\0" + AWS.encode())
        self.assertEqual(self.run_tool()[0], 0)

    def test_baseline_hides_old_but_not_new(self):
        self.write("a.txt", AWS)
        self.run_tool("--write-baseline")
        self.write("a.txt", f"moved down\n{AWS}")
        self.assertEqual(self.run_tool()[0], 0)
        self.assertNotIn(AWS, (self.root / lg.BASELINE).read_text())
        self.write("b.txt", GITHUB)
        self.assertEqual(self.run_tool()[0], 1)

    def test_sarif(self):
        self.write("a.txt", AWS)
        result = json.loads(self.run_tool("--format", "sarif")[1])["runs"][0]["results"][0]
        self.assertEqual(result["ruleId"], "aws-access-key")
        self.assertNotIn(AWS, json.dumps(result))


if __name__ == "__main__":
    unittest.main()
