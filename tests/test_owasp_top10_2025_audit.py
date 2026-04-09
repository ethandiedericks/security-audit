import json
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills" / "owasp-top10-2025-audit" / "scripts" / "audit_owasp_2025.py"
FIXTURES = ROOT / "tests" / "fixtures"


def run_scan(target: Path, *extra_args: str) -> dict:
    completed = subprocess.run(
        [sys.executable, str(SCRIPT), str(target), "--format", "json", *extra_args],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(completed.stdout)


class OwaspTop102025AuditTests(unittest.TestCase):
    def test_discover_repos_scans_each_fixture_repo(self) -> None:
        report = run_scan(FIXTURES, "--discover-repos")
        repo_names = {Path(target["repo_path"]).name for target in report["targets"]}
        self.assertEqual(repo_names, {"unsafe-node", "unsafe-python", "safe-minimal"})

    def test_all_2025_categories_are_present_in_discovery_scan(self) -> None:
        report = run_scan(FIXTURES, "--discover-repos")
        categories = {finding["category"] for target in report["targets"] for finding in target["findings"]}
        self.assertEqual(categories, {f"A{index:02d}" for index in range(1, 11)})

    def test_safe_fixture_only_emits_manual_review_prompts(self) -> None:
        report = run_scan(FIXTURES / "safe-minimal")
        findings = report["targets"][0]["findings"]
        self.assertEqual(len(findings), 3)
        self.assertEqual({finding["category"] for finding in findings}, {"A06", "A09", "A10"})
        self.assertTrue(all(finding["manual_review_required"] for finding in findings))

    def test_markdown_uses_2025_category_names(self) -> None:
        completed = subprocess.run(
            [sys.executable, str(SCRIPT), str(FIXTURES), "--discover-repos"],
            capture_output=True,
            text=True,
            check=True,
        )
        output = completed.stdout
        self.assertIn("A03 Software Supply Chain Failures", output)
        self.assertIn("A10 Mishandling of Exceptional Conditions", output)
        self.assertNotIn("Vulnerable and Outdated Components", output)


if __name__ == "__main__":
    unittest.main()
