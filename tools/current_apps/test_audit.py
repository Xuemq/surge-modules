import copy
import hashlib
import json
import unittest
from pathlib import Path
from audit import ALLOWED, audit, digest, inspect, markdown, validate

FIXTURE=b"#!name=Test\n[Rule]\nDOMAIN,example.com,REJECT\n"

class AuditTests(unittest.TestCase):
    def setUp(self):
        self.manifest=json.loads(Path(__file__).with_name("sources.json").read_text())
    def test_real_manifest_all_sources_locked(self):
        self.assertEqual(set(x["id"] for x in validate(self.manifest)),set(ALLOWED))
    def test_changed_rejected_for_publication(self):
        report=audit(self.manifest,lambda _:FIXTURE)
        self.assertFalse(report["all_baselines_unchanged"])
        self.assertEqual(report["publication"],"blocked")
        self.assertTrue(all(x["status"]=="changed_review_required" for x in report["sources"]))
        self.assertNotIn("example.com",markdown(report))
    def test_exact_baseline_still_cannot_publish(self):
        for item in self.manifest["sources"]:
            item.update(sha256=digest(FIXTURE),blob_sha=inspect(FIXTURE)["blob_sha"])
        report=audit(self.manifest,lambda _:FIXTURE)
        self.assertTrue(report["all_baselines_unchanged"])
        self.assertEqual(report["publication"],"blocked")
    def test_bad_source_and_missing_source_rejected(self):
        for value in ["https://raw.githubusercontent.com@bad.test/a","https://raw.githubusercontent.com/x/y/main/f.sgmodule","https://raw.githubusercontent.com/xingjiu29/Taobao/main/Taobao.sgmodule?token=x"]:
            m=copy.deepcopy(self.manifest);m["sources"][0]["url"]=value
            with self.assertRaises(ValueError):validate(m)
        self.manifest["sources"].pop()
        with self.assertRaises(ValueError):validate(self.manifest)
    def test_html_and_fetch_error_do_not_leak(self):
        report=audit(self.manifest,lambda _:b"<html>secret</html>")
        self.assertTrue(all(x["status"]=="fetch_or_validation_failed" for x in report["sources"]))
        self.assertNotIn("secret",str(report))
        def fail(_): raise RuntimeError("secret-input")
        self.assertNotIn("secret-input",str(audit(self.manifest,fail)))
    def test_workflow_is_read_only_and_test_environment_isolated(self):
        workflow=Path(__file__).resolve().parents[2]/".github/workflows/current-apps-source-audit.yml"
        text=workflow.read_text()
        self.assertIn("contents: read",text)
        self.assertNotIn("contents: write",text)
        self.assertIn("env -u GITHUB_STEP_SUMMARY -u GITHUB_OUTPUT python3 tools/current_apps/test_audit.py -v",text)
        self.assertNotIn("upload-artifact",text)
        self.assertNotIn("GITHUB_TOKEN",text)
    def test_cannot_change_gate(self):
        self.manifest["sources"][0]["redistribution_status"]="approved"
        with self.assertRaises(ValueError):validate(self.manifest)

if __name__=="__main__":unittest.main()
