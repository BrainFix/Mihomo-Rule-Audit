#!/usr/bin/env python3
"""Regression tests: failure must stop the validation path."""
import argparse
import csv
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
import issue_decision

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

    def test_brainfix_priority(self):
        r={"earlier_source":"adlist@domain","earlier_group":"REJECT",
           "later_source":"brainfix@domain","later_group":"BrainFix",
           "earlier_rule":"+.logs.example.com","later_rule":"+.example.com",
           "status":"review-adlist"}
        self.assertEqual(review.classify(r,[])["severity"],"medium")
        self.assertEqual(review.classify({**r,"earlier_rule":"+.example.com"},[])["severity"],"high")
        self.assertEqual(review.classify({**r,"earlier_rule":"+.com"},[])["severity"],"high")
        self.assertEqual(review.classify({**r,"earlier_rule":"api.example.com"},[])["severity"],"high")
        self.assertIsNone(review.classify(r,[{"type":"DOMAIN-SUFFIX","value":"logs.example.com"}]))
        self.assertIsNone(review.classify({**r,"status":"approved-exception"},[]))
        self.assertEqual(review.classify({**r,"later_source":"google@domain","later_group":"Google"},[])["severity"],"low")

    def test_brainfix_policy_migration_once(self):
        r={"earlier_source":"adlist@domain","earlier_group":"REJECT",
           "later_source":"brainfix@domain","later_group":"BrainFix",
           "earlier_rule":"+.logs.example.com","later_rule":"+.example.com",
           "status":"review-adlist"}
        other={**r,"later_source":"google@domain","later_group":"Google"}
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d)
            old=root/"old"; current=root/"current"; old.mkdir(); current.mkdir()
            (root/"config.json").write_text(json.dumps({"allowlist":[]}))
            (root/"decisions.json").write_text(json.dumps({"rejected":[]}))
            def write_rows(folder, items):
                with (folder/"domain-overlaps.tsv").open("w",encoding="utf-8",newline="") as f:
                    writer=csv.DictWriter(f,fieldnames=list(r),delimiter="\t")
                    writer.writeheader(); writer.writerows(items)
                (folder/"ip-overlaps.tsv").write_text("a\tb\n")
            write_rows(old,[r,other]); write_rows(current,[r,other])
            with patch("review.ROOT",root):
                review.run(current,old)
                result=json.loads((current/"review.json").read_text())
                self.assertEqual([(i["group"],i["severity"]) for i in result["alerts"]],[("BrainFix","medium")])
                self.assertEqual((current/review.POLICY_MARKER).read_text().strip(),review.REVIEW_POLICY_VERSION)
                (old/review.POLICY_MARKER).write_text(review.REVIEW_POLICY_VERSION+"\n")
                review.run(current,old)
                self.assertEqual(json.loads((current/"review.json").read_text())["alerts"],[])
                write_rows(current,[r,other,{**r,"earlier_rule":"+.metrics.example.com"}])
                review.run(current,old)
                self.assertEqual([i["pattern"] for i in json.loads((current/"review.json").read_text())["alerts"]],["+.metrics.example.com"])

    def test_issue_commands_and_authorization(self):
        event={"action":"created","repository":{"full_name":"a/b","owner":{"id":10}},
               "issue":{"number":1,"state":"open","user":{"id":issue_decision.BOT_ID}},
               "sender":{"id":10},"comment":{"id":20,"user":{"id":10}}}
        self.assertTrue(issue_decision.trusted_event(event,"a/b"))
        for bad in ({**event,"action":"edited"},{**event,"sender":{"id":11}},
                    {**event,"comment":{"id":20,"user":{"id":11}}},
                    {**event,"issue":{**event["issue"],"pull_request":{}}},
                    {**event,"issue":{**event["issue"],"user":{"id":11}}}):
            self.assertFalse(issue_decision.trusted_event(bad,"a/b"))
        self.assertEqual(issue_decision.parse_command("/разрешить-зону Example.com"),("разрешить-зону","example.com"))
        for bad in ("/разрешить *.com","/разрешить https://example.com","/разрешить example.com;id",
                    "/разрешить example.com\n/отклонить other.com","/разрешить com","/allow example.com"):
            with self.assertRaises(issue_decision.DecisionError):
                issue_decision.parse_command(bad)

    def test_issue_decision_scope_and_idempotence(self):
        r={"earlier_source":"adlist@domain","earlier_group":"REJECT",
           "later_source":"brainfix@domain","later_group":"BrainFix",
           "earlier_rule":"+.logs.example.com","later_rule":"+.example.com",
           "status":"review-adlist"}
        item=review.classify(r,[])
        title,body=notify.compose([item],"https://example.invalid")
        issue={"title":title,"body":body,"user":{"id":issue_decision.BOT_ID}}
        items,count=issue_decision.issue_rows(issue)
        self.assertIn("/разрешить-зону",body)
        self.assertEqual(items[0]["pattern"],"+.logs.example.com")
        cfg={"allowlist":[]}; log={"rejected":[]}
        def decide(cmd,name):
            return issue_decision.plan(cmd,name,items,count,[r],cfg,log,1,20)
        with self.assertRaises(issue_decision.DecisionError):
            decide("разрешить-зону","unrelated.com")
        with self.assertRaises(issue_decision.DecisionError):
            decide("разрешить","example.com")
        self.assertFalse(decide("разрешить","logs.example.com")["close"])
        self.assertTrue(decide("разрешить","logs.example.com")["already"])
        self.assertTrue(decide("разрешить-зону","example.com")["close"])
        self.assertEqual(len(cfg["allowlist"]),2)
        with self.assertRaises(issue_decision.DecisionError):
            decide("отклонить","logs.example.com")
        cfg={"allowlist":[]}
        result=decide("отклонить","logs.example.com")
        self.assertEqual(result["type"],"DOMAIN-SUFFIX")
        self.assertTrue(result["close"])
        self.assertTrue(decide("отклонить","logs.example.com")["already"])
        self.assertFalse(issue_decision.plan("отклонить","logs.example.com",items,51,[r],cfg,log,1,20)["close"])
        routing={"kind":"routing","pattern":"other.example.com","group":"A → B","severity":"medium"}
        self.assertFalse(issue_decision.plan("отклонить","logs.example.com",items+[routing],2,[r],cfg,log,1,20)["close"])
        with self.assertRaises(issue_decision.DecisionError):
            issue_decision.issue_rows({**issue,"body":body.replace("logs.example.com","other.example.com")})

    def test_full_exception_after_partial(self):
        allow=[{"type":"DOMAIN","value":"logs.example.com"},
               {"type":"DOMAIN-SUFFIX","value":"example.com"}]
        self.assertEqual(audit.approved_status("adlist@domain","+.logs.example.com","brainfix@domain",
                         "+.example.com",allow,{}),"approved-exception")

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
