"""Tests de bout en bout : labs d'exemple et ligne de commande."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from helpers import EXAMPLES

from ptlint.checks import run_checks
from ptlint.cli import load_devices, main
from ptlint.network import Network


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(args))
    return code, out.getvalue(), err.getvalue()


def analyse(folder):
    devices, _ = load_devices(sorted((EXAMPLES / folder).glob("*.txt")))
    found, crashes = run_checks(Network(devices), debug=True)
    return found, crashes


class ExampleLabsTest(unittest.TestCase):
    def test_lab_with_errors(self):
        found, crashes = analyse("lab-erreurs")
        self.assertEqual(crashes, [])
        self.assertEqual(
            {item.rule for item in found},
            {
                "ACL002", "ACL003", "ACL006", "DHCP001", "DHCP004", "DHCP005", "GW002", "IF001",
                "IGP002", "IP001", "NAT005", "OSPF001", "SEC001", "SEC002", "SEC004", "SEC005",
                "SW002", "SW003", "SW005", "SW010", "WC001",
            },
        )

    def test_corrected_lab_is_clean(self):
        found, crashes = analyse("lab-corrige")
        self.assertEqual(crashes, [])
        self.assertEqual([item.message for item in found], [])


class CliTest(unittest.TestCase):
    def test_exit_codes(self):
        self.assertEqual(run(str(EXAMPLES / "lab-erreurs"), "--no-color")[0], 1)
        self.assertEqual(run(str(EXAMPLES / "lab-corrige"), "--no-color")[0], 0)
        self.assertEqual(run("dossier-qui-n-existe-pas")[0], 2)
        self.assertEqual(run()[0], 2)

    def test_text_report(self):
        _, out, _ = run(str(EXAMPLES / "lab-erreurs"), "--no-color")
        self.assertIn("Entre équipements", out)
        self.assertIn("SW003", out)
        self.assertIn("Résultat : 9 erreurs", out)
        self.assertNotIn("\033[", out)

    def test_json_report(self):
        _, out, _ = run(str(EXAMPLES / "lab-erreurs"), "-f", "json")
        data = json.loads(out)
        self.assertEqual(data["summary"]["error"], 9)
        self.assertEqual(len(data["devices"]), 4)

    def test_markdown_report_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "rapport.md"
            code, out, _ = run(str(EXAMPLES / "lab-erreurs"), "-f", "markdown", "-o", str(target))
            self.assertEqual(code, 1)
            text = target.read_text(encoding="utf-8")
            self.assertIn("```mermaid", text)
            self.assertIn("## Plan d'adressage", text)
            self.assertIn("Rapport écrit", out)

    def test_ignore_and_min_severity(self):
        _, out, _ = run(str(EXAMPLES / "lab-erreurs"), "-f", "json", "--ignore", "SW,SEC002")
        rules = {item["rule"] for item in json.loads(out)["findings"]}
        self.assertFalse(any(rule.startswith("SW") for rule in rules))
        self.assertNotIn("SEC002", rules)
        _, out, _ = run(str(EXAMPLES / "lab-erreurs"), "-f", "json", "--min-severity", "erreur")
        self.assertEqual({item["severity"] for item in json.loads(out)["findings"]}, {"error"})

    def test_list_rules(self):
        code, out, _ = run("--list-rules")
        self.assertEqual(code, 0)
        self.assertIn("SW003", out)

    def test_non_config_file_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "notes.txt").write_text("liste de courses\n", encoding="utf-8")
            Path(tmp, "R1.txt").write_text("hostname R1\ninterface Gi0/0\n no ip address\n", encoding="utf-8")
            code, out, _ = run(tmp, "--no-color")
            self.assertEqual(code, 0)
            self.assertIn("notes.txt ignoré", out)


if __name__ == "__main__":
    unittest.main()
