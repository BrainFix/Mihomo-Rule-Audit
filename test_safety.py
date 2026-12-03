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
    def test_decision_lifecycle(self):
        def decision(name, suffix=False):
            return {"type":"DOMAIN-SUFFIX" if suffix else "DOMAIN", "value":name, "reason":"test"}
        approved = [decision("api.example.com"), decision("zone.example.net", True)]
        rejected = [decision("deny.example.org", True)]
        active = audit.decision_lifecycle(
            ["+.example.com", "child.zone.example.net", "deny.example.org"], approved, rejected)
        self.assertEqual(active["approved"]["active"], approved)
        self.assertEqual(active["rejected"]["active"], rejected)
        self.assertEqual(audit.publication_values(active), {"api.example.com", "+.zone.example.net"})
        # A child alone cannot activate an exact-domain exception.
        # Similar textual suffixes are not DNS subdomains.
        inactive = audit.decision_lifecycle(
            ["child.api.example.com", "notzone.example.net", "notdeny.example.org"], approved, rejected)
        self.assertEqual(inactive["approved"]["archived"], approved)
        self.assertEqual(inactive["rejected"]["archived"], rejected)
        self.assertTrue(inactive["technical_fallback"])
        self.assertEqual(audit.publication_values(inactive), {"www.ru"})
        restored = audit.decision_lifecycle(
            ["api.example.com", "+.child.deny.example.org"], approved, rejected)
        self.assertEqual(restored["approved"]["active"], approved[:1])
        self.assertEqual(restored["rejected"]["active"], rejected)
        self.assertEqual(audit.publication_values(restored), {"api.example.com"})
        self.assertFalse(restored["technical_fallback"])
        row = {"earlier_source":"adlist@domain", "earlier_group":"REJECT",
               "later_group":"Google", "later_rule":"+.example.com",
               "earlier_rule":"api.example.com", "status":"approved-exception"}
        self.assertIsNone(review.classify(row, rejected))
        row.update(earlier_rule="+.child.deny.example.org", later_rule="+.example.org", status="review-adlist")
        self.assertIsNone(review.classify(row, rejected))
        row.update(earlier_rule="api.other.example.org", later_rule="+.example.org")
        self.assertEqual(review.classify(row, rejected)["severity"], "high")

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
                (old/review.POLICY_MARKER).write_text("3\n")
                review.run(current,old)
                self.assertEqual(json.loads((current/"review.json").read_text())["alerts"],[])
                (old/review.POLICY_MARKER).write_text(review.REVIEW_POLICY_VERSION+"\n")
                review.run(current,old)
                self.assertEqual(json.loads((current/"review.json").read_text())["alerts"],[])
                write_rows(current,[r,other,{**r,"earlier_rule":"+.metrics.example.com"}])
                review.run(current,old)
                self.assertEqual([i["pattern"] for i in json.loads((current/"review.json").read_text())["alerts"]],["+.metrics.example.com"])

    def test_simplified_ranking(self):
        def rank(name, group="Google", later=None):
            rule = "+." + name
            row = {"earlier_source":"adlist@domain","earlier_group":"REJECT",
                   "later_source":"google@domain","later_group":group,
                   "earlier_rule":rule,"later_rule":later or rule,"status":"review-adlist"}
            return review.classify(row,[])["severity"]
        for name in ("api.example.run.app","adsense.com","google-analytics.com",
                     "firebaseapp.com","log16.example.com","analytics16-normal.example.com"):
            self.assertEqual(rank(name),"low",name)
        self.assertEqual(rank("login.example.com"),"high")
        self.assertEqual(rank("api.example.com"),"high")
        self.assertEqual(rank("notrun.app"),"medium")
        self.assertEqual(rank("unknown.example.com"),"medium")
        self.assertEqual(rank("tnc16-normal-ie.tiktokv.eu","TikTok"),"high")
        self.assertEqual(rank("tnc-boot.tiktokv.com","TikTok"),"high")
        self.assertEqual(rank("tnc-boot.example.com","TikTok"),"medium")
        # Former explicitly selected names now use the same criteria as any other name.
        self.assertEqual(rank("androidtvchannels-pa.googleapis.com"),"medium")
        self.assertEqual(rank("frontier.musical.ly","TikTok"),"medium")
        self.assertEqual(rank("kaggle.io","AI"),"medium")
        self.assertEqual(rank("update.fbsbx.com","Meta"),"high")
        # A mere coincident suffix does not make an ambiguous address functional.
        self.assertEqual(rank("unknown.example.com"),"medium")

    def test_simplified_notifications_and_migration(self):
        def row(name, group="Google", source="google@domain"):
            return {"earlier_source":"adlist@domain","earlier_group":"REJECT",
                    "later_source":source,"later_group":group,"earlier_rule":"+."+name,
                    "later_rule":"+."+name,"status":"review-adlist"}
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d); old=root/"old"; current=root/"current"
            old.mkdir(); current.mkdir()
            (root/"config.json").write_text(json.dumps({"allowlist":[]}))
            (root/"decisions.json").write_text(json.dumps({"rejected":[]}))
            historical=[row("tnc-boot.tiktokv.com","TikTok","tiktok@domain"),
                        row("api.historical.example.com"), row("unknown.example.com")]
            added=[row("api.new.example.com"),row("new.example.com"),
                   row("log16.new.example.com"),row("api.new.run.app")]
            def write(folder, data):
                with (folder/"domain-overlaps.tsv").open("w",encoding="utf-8",newline="") as f:
                    writer=csv.DictWriter(f,fieldnames=list(data[0]),delimiter="\t")
                    writer.writeheader(); writer.writerows(data)
                (folder/"ip-overlaps.tsv").write_text("a\tb\n")
            write(old,historical); write(current,historical+added)
            (old/review.POLICY_MARKER).write_text("2\n")
            with patch("review.ROOT",root):
                review.run(current,old)
                result=json.loads((current/"review.json").read_text())
                self.assertEqual({i["pattern"] for i in result["alerts"]},
                                 {"+.api.new.example.com"})
                # A genuinely new TNC-family endpoint is still significant.
                write(current,historical+added+[row("tnc-new.tiktokv.com","TikTok","tiktok@domain")])
                review.run(current,old)
                self.assertEqual({i["pattern"] for i in json.loads(
                    (current/"review.json").read_text())["alerts"]},
                    {"+.api.new.example.com","+.tnc-new.tiktokv.com"})
                write(current,historical+added)
                self.assertEqual(len(result["all"]),7)
                (old/review.POLICY_MARKER).write_text(review.REVIEW_POLICY_VERSION+"\n")
                review.run(current,old)
                self.assertEqual([i["pattern"] for i in json.loads(
                    (current/"review.json").read_text())["alerts"]],["+.api.new.example.com"])
                # Explicit reset reports old significant candidates once.
                (old/review.POLICY_MARKER).write_text("reset-notifications\n")
                review.run(current,old)
                self.assertEqual({i["pattern"] for i in json.loads(
                    (current/"review.json").read_text())["alerts"]},
                    {"+.tnc-boot.tiktokv.com","+.api.historical.example.com","+.api.new.example.com"})
                (current/review.POLICY_MARKER).write_text(review.REVIEW_POLICY_VERSION+"\n")
                review.run(current,current)
                self.assertEqual(json.loads((current/"review.json").read_text())["alerts"],[])
            # Collect must preserve maximum risk, independent of input order.
            hi={"kind":"adlist","pattern":"+.example.com","group":"Google","severity":"high"}
            lo={**hi,"severity":"medium"}
            with patch("review.rows",side_effect=[[{},{}],[]]), patch("review.classify",side_effect=[hi,lo]):
                self.assertEqual(review.collect(current,[])[review.key(hi)]["severity"],"high")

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
        self.assertIn(notify.CHECKLIST_HEADER,body)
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
        self.assertEqual([(i["type"],i["value"]) for i in cfg["allowlist"]],
                         [("DOMAIN-SUFFIX","example.com")])
        self.assertTrue(decide("разрешить","logs.example.com")["already"])
        self.assertEqual(len(cfg["allowlist"]),1)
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

    def test_broader_decisions_remove_only_covered_entries(self):
        def row(pattern):
            return {"earlier_source":"adlist@domain","earlier_group":"REJECT",
                    "later_source":"google@domain","later_group":"Google",
                    "earlier_rule":pattern,"later_rule":pattern,"status":"review-adlist"}
        rows=[row(p) for p in ("example.com","+.example.com","api.example.com",
                               "+.child.example.com","notexample.com","+.other.com")]
        items=[review.classify(r,[]) for r in rows]
        for reject in (False,True):
            cfg={"allowlist":[]}; log={"rejected":[]}
            dest=log["rejected"] if reject else cfg["allowlist"]
            def decide(index,cmd=None):
                item=items[index]
                return issue_decision.plan(cmd or ("отклонить" if reject else
                    ("разрешить-зону" if item["pattern"].startswith("+.") else "разрешить")),
                    audit.parse_domain(item["pattern"])[0],[item],1,rows,cfg,log,1,20)
            for index in (0,2,3,4,5):
                decide(index)
            self.assertEqual(len(dest),5)
            decide(1)
            self.assertEqual({(i["type"],i["value"]) for i in dest},
                {("DOMAIN-SUFFIX","example.com"),("DOMAIN","notexample.com"),
                 ("DOMAIN-SUFFIX","other.com")})
            before=list(dest)
            for index in (0,1,2,3):
                self.assertTrue(decide(index)["already"])
            self.assertEqual(dest,before)
            # Opposite decisions must not be deleted or superseded.
            other=cfg["allowlist"] if reject else log["rejected"]
            other.append({"type":"DOMAIN","value":"safe.test.net","reason":"test"})
            conflict=row("+.test.net")
            with self.assertRaises(issue_decision.DecisionError):
                issue_decision.plan("отклонить" if reject else "разрешить-зону",
                    "test.net",[review.classify(conflict,[])],1,[conflict],cfg,log,1,20)
            self.assertEqual(dest,before)
            self.assertEqual(other[0]["value"],"safe.test.net")

    def test_checkbox_batch_and_authorization(self):
        item={"kind":"adlist","pattern":"+.api.example.com","group":"Google","severity":"high"}
        other={**item,"pattern":"+.login.example.com"}
        title,body=notify.compose([item,other],"https://example.invalid")
        body=body.replace("- [ ] Разрешить домен и поддомены","- [x] Разрешить домен и поддомены",1)
        pos=body.rfind("- [ ] Оставить блокировку")
        body=body[:pos]+body[pos:].replace("- [ ] Оставить блокировку","- [x] Оставить блокировку",1)
        confirmed=body.replace("- [ ] "+notify.CONFIRM,"- [x] "+notify.CONFIRM)
        issue={"title":title,"body":confirmed,"number":1,"state":"open","user":{"id":issue_decision.BOT_ID}}
        event={"action":"edited","repository":{"full_name":"a/b","owner":{"id":10}},
               "issue":issue,"sender":{"id":10},"changes":{"body":{"from":body}}}
        self.assertTrue(issue_decision.checkbox_event(event,"a/b"))
        self.assertFalse(issue_decision.checkbox_event({**event,"sender":{"id":11}},"a/b"))
        self.assertFalse(issue_decision.checkbox_event({**event,"changes":{"body":{"from":confirmed}}},"a/b"))
        items,count=issue_decision.issue_rows(issue)
        selected=issue_decision.checklist_choices(confirmed,items)
        self.assertEqual([cmd for cmd,_ in selected],["разрешить-зону","отклонить"])
        for bad in (body,confirmed.replace("- [ ] Разрешить точный домен","- [x] Разрешить точный домен",1),
                    confirmed.replace("Разрешить точный домен","Изменённая команда",1)):
            with self.assertRaises(issue_decision.DecisionError):
                issue_decision.checklist_choices(bad,items)
        rows=[{"earlier_source":"adlist@domain","earlier_group":"REJECT","later_source":"google@domain",
               "later_group":"Google","earlier_rule":i["pattern"],"later_rule":i["pattern"],
               "status":"review-adlist"} for i in items]
        cfg={"allowlist":[]}; log={"rejected":[]}
        result=issue_decision.plan_checklist(selected,items,count,rows,cfg,log,1,"42")
        self.assertTrue(result["close"])
        self.assertEqual(cfg["allowlist"][0]["value"],"api.example.com")
        self.assertEqual(log["rejected"][0]["value"],"login.example.com")
        with patch("issue_decision.api",side_effect=[issue,{}]) as api:
            self.assertTrue(issue_decision.reset_checklist(event,"a/b",clear_choices=True))
            self.assertNotIn("- [x] ",api.call_args.args[-1])
        with patch("issue_decision.api",return_value={**issue,"body":"newer"}) as api:
            self.assertFalse(issue_decision.reset_checklist(event,"a/b",clear_choices=True))
            api.assert_called_once()


    def test_checklist_progress_and_partial_scope(self):
        items=[{"kind":"adlist","pattern":"+.api.example.com","group":"Google","severity":"high"},
               {"kind":"adlist","pattern":"+.login.example.com","group":"Google","severity":"high"},
               {"kind":"adlist","pattern":"+.other.example.com","group":"Google","severity":"high"}]
        cfg={"allowlist":[{"type":"DOMAIN","value":"api.example.com"}]}
        log={"rejected":[{"type":"DOMAIN-SUFFIX","value":"login.example.com"}]}
        states=notify.decision_states(items,cfg,log)
        self.assertEqual(states,["partial-exact","rejected","pending"])
        title,body=notify.compose(items,"https://example.invalid",cfg,log)
        self.assertIn("Рассмотрено: 1 из 3 · Осталось: 2",body)
        self.assertEqual(body.count("- [ ] Разрешить точный домен"),1)
        self.assertEqual(body.count("- [ ] Оставить блокировку"),1)
        confirmed=body.replace("- [ ] Разрешить домен и поддомены","- [x] Разрешить домен и поддомены",1)
        confirmed=confirmed.replace("- [ ] "+notify.CONFIRM,"- [x] "+notify.CONFIRM)
        self.assertEqual(issue_decision.checklist_choices(confirmed,items,cfg,log,3),
                         [("разрешить-зону",items[0])])
        cfg["allowlist"].append({"type":"DOMAIN-SUFFIX","value":"api.example.com"})
        updated=notify.checklist(items,notify.decision_states(items,cfg,log),3)
        self.assertIn("Рассмотрено: 2 из 3",updated)
        self.assertIn("✅ Разрешён домен и поддомены",updated)
        event={"issue":{"number":1,"body":confirmed}}
        with patch("issue_decision.api",side_effect=[{"state":"open","body":confirmed},{}]) as api:
            self.assertTrue(issue_decision.reset_checklist(event,"a/b",replacement=updated))
            sent=api.call_args.args[-1]
            self.assertIn("Рассмотрено: 2 из 3",sent)
            self.assertNotIn("- [x] ",sent)
        legacy=notify.legacy_checklist(items).replace("- [ ] Разрешить домен и поддомены","- [x] Разрешить домен и поддомены",1)
        legacy=legacy.replace("- [ ] "+notify.CONFIRM,"- [x] "+notify.CONFIRM)
        self.assertEqual(issue_decision.checklist_choices(legacy,items)[0][0],"разрешить-зону")

    def test_registrable_zone_checkbox_and_scope(self):
        for name,expected in (
            ("+.logs.v2.homeconnectegw.com","homeconnectegw.com"),
            ("api.example.co.uk","example.co.uk"),
            ("api.example.co.jp","example.co.jp"),
            ("api.tenant.github.io","tenant.github.io"),
            ("api.tenant.appspot.com","tenant.appspot.com"),
            ("example.com",None),("co.uk",None),("github.io",None),
            ("tenant.github.io",None),("api.example.invalid",None)):
            self.assertEqual(notify.registrable_parent(name),expected,name)
        with patch("notify.psl_library",return_value=None):
            self.assertIsNone(notify.registrable_parent("new.unavailable.example.net"))
        row={"earlier_source":"adlist@domain","earlier_group":"REJECT",
             "later_source":"brainfix@domain","later_group":"BrainFix",
             "earlier_rule":"+.logs.v2.homeconnectegw.com",
             "later_rule":"+.logs.v2.homeconnectegw.com","status":"review-adlist"}
        item=review.classify(row,[])
        cfg={"allowlist":[{"type":"DOMAIN","value":"logs.v2.homeconnectegw.com","reason":"test"}]}
        log={"rejected":[]}
        title,body=notify.compose([item],"https://example.invalid",cfg,log)
        label="- [ ] Разрешить всю зону homeconnectegw.com"
        self.assertIn(label,body)
        self.assertNotIn("- [ ] Разрешить всю зону com",body)
        confirmed=body.replace(label,label.replace("[ ]","[x]")).replace("- [ ] "+notify.CONFIRM,"- [x] "+notify.CONFIRM)
        selected=issue_decision.checklist_choices(confirmed,[item],cfg,log,1)
        self.assertEqual(selected,[(notify.ROOT_COMMAND,item)])
        with self.assertRaises(issue_decision.DecisionError):
            issue_decision.checklist_choices(confirmed.replace("всю зону homeconnectegw.com","всю зону com"),[item],cfg,log,1)
        with self.assertRaises(issue_decision.DecisionError):
            issue_decision.plan(notify.ROOT_COMMAND,"com",[item],1,[row],cfg,log,1,20)
        with self.assertRaises(issue_decision.DecisionError):
            issue_decision.plan(notify.ROOT_COMMAND,"homeconnectegw.com",[item],1,[],cfg,log,1,20)
        with self.assertRaises(issue_decision.DecisionError):
            issue_decision.parse_command("/разрешить-корень homeconnectegw.com")
        old=notify.checklist([item],notify.decision_states([item],cfg,log),1,include_roots=False)
        old=old.replace("- [ ] Разрешить домен и поддомены","- [x] Разрешить домен и поддомены").replace("- [ ] "+notify.CONFIRM,"- [x] "+notify.CONFIRM)
        self.assertEqual(issue_decision.checklist_choices(old,[item],cfg,log,1),[("разрешить-зону",item)])
        log["rejected"].append({"type":"DOMAIN","value":"blocked.homeconnectegw.com","reason":"test"})
        with self.assertRaises(issue_decision.DecisionError):
            issue_decision.plan_checklist(selected,[item],1,[row],cfg,log,1,"42")
        self.assertEqual(cfg["allowlist"][0]["value"],"logs.v2.homeconnectegw.com")
        log["rejected"].clear()
        result=issue_decision.plan_checklist(selected,[item],1,[row],cfg,log,1,"42")
        self.assertTrue(result["close"])
        self.assertEqual([(i["type"],i["value"]) for i in cfg["allowlist"]],
                         [("DOMAIN-SUFFIX","homeconnectegw.com")])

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
            legacy_keys = [(i["kind"], i["pattern"], i["group"], i["severity"])]
            legacy_id = notify.hashlib.sha256(json.dumps(legacy_keys,ensure_ascii=False).encode()).hexdigest()[:16]
            self.assertNotEqual(legacy_id,notify.batch_id([i]))
            with patch("notify.subprocess.check_output",return_value=json.dumps([[{"title":"[Audit] ["+legacy_id+"]"}]])), patch("notify.subprocess.run") as run:
                notify.run(path)
                run.assert_called_once()
            with patch("notify.subprocess.check_output",return_value="[[]]"),patch("notify.subprocess.run") as run:
                notify.run(path)
                run.assert_called_once()

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--mihomo",type=pathlib.Path,required=True)
    a=p.parse_args()
    CORE=a.mihomo.resolve()
    unittest.main(argv=["test_safety"],verbosity=2)
