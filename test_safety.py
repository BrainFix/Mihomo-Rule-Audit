#!/usr/bin/env python3
"""Regression tests: failure must stop the validation path."""
import argparse
import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import URLError
import subprocess
import audit
import compare
import review
import notify

CORE=None

class Safety(unittest.TestCase):
    def test_failed_download(self):
        with tempfile.TemporaryDirectory() as d:
            target=pathlib.Path(d)/"source.mrs"
            with patch("audit.urllib.request.urlopen",side_effect=URLError("offline")) as req, patch("audit.time.sleep"):
                with self.assertRaises(URLError):
                    audit.download("https://example.invalid/list",target)
                self.assertEqual(req.call_count,3)
                self.assertFalse(target.exists())

    def test_corrupt_mrs(self):
        with tempfile.TemporaryDirectory() as d:
            src=pathlib.Path(d)/"bad.mrs"
            src.write_bytes(b"not an MRS file")
            with self.assertRaises((subprocess.CalledProcessError,ValueError)):
                audit.convert(CORE,"domain","mrs",src,pathlib.Path(d)/"out.txt")

    def test_shrink_and_missing_source(self):
        for entries in ({"test":{"entries":69}},{}):
            with tempfile.TemporaryDirectory() as d:
                old=pathlib.Path(d)/"old"; new=pathlib.Path(d)/"new"
                old.mkdir();new.mkdir()
                (old/"manifest.json").write_text(json.dumps({"test":{"entries":100}}))
                (new/"manifest.json").write_text(json.dumps(entries))
                for filename in ("domain-overlaps.tsv","ip-overlaps.tsv"):
                    for folder in (old,new):
                        (folder/filename).write_text("a\tb\n")
                with self.assertRaises(SystemExit):
                    compare.compare(new,old)
                self.assertIn("Safety warnings",(new/"changes.md").read_text())

    def test_review_ranking_and_rejection(self):
        r={"earlier_source":"adlist@domain","earlier_group":"REJECT",
           "later_group":"Google","earlier_rule":"api.example.com",
           "later_rule":"+.example.com","status":"review-adlist"}
        self.assertEqual(review.classify(r,[])["severity"],"high")
        self.assertIsNone(review.classify(r,[{"type":"DOMAIN","value":"api.example.com"}]))
        r["earlier_rule"]="telemetry.example.com"
        self.assertEqual(review.classify(r,[])["severity"],"low")
        r["status"]="approved-exception"
        self.assertIsNone(review.classify(r,[]))

    def test_issue_dedup_and_noop(self):
        i={"kind":"adlist","pattern":"api.example.com","group":"Google","severity":"high"}
        j={**i,"pattern":"login.example.com"}
        self.assertEqual(notify.batch_id([i,j]),notify.batch_id([j,i]))
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d)/"review.json"
            path.write_text('{"alerts":[]}')
            with patch("notify.subprocess.run") as run:
                notify.run(path)
                run.assert_not_called()
            path.write_text(json.dumps({"alerts":[i]}))
            with patch("notify.subprocess.check_output",return_value=json.dumps([[{"title":"[Audit] ["+notify.batch_id([i])+"]"}]])), patch("notify.subprocess.run") as run:
                notify.run(path)
                run.assert_not_called()
            with patch("notify.subprocess.check_output",return_value="[[]]"),patch("notify.subprocess.run") as run:
                notify.run(path)
                run.assert_called_once()

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--mihomo",type=pathlib.Path,required=True)
    a=p.parse_args()
    CORE=a.mihomo.resolve()
    unittest.main(argv=["test_safety"],verbosity=2)
