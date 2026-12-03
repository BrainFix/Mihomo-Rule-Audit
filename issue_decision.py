#!/usr/bin/env python3
"""Apply one explicit repository-owner decision to a local audit checkout."""
import argparse
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

import notify
import review
from audit import parse_domain, intersection

ROOT = Path(__file__).resolve().parent
BOT_ID = 41898282
COMMANDS = {"разрешить", "разрешить-зону", "отклонить"}
TITLE = re.compile(r"\[Audit\] Новые потенциальные конфликты: ([1-9]\d*) \[([0-9a-f]{16})\]")
ROW = re.compile(r"\| (high|medium|low) \| (adlist|routing) \| "+chr(96)+r"([^"+chr(96)+r"\r\n]+)"+chr(96)+r" \| ([^|\r\n]+) \|")
DOMAIN_LABEL = re.compile(r"[\w-]+", re.UNICODE)

class DecisionError(ValueError):
    pass

def domain(value):
    name = value.lower()
    labels = name.split(".")
    if len(labels) < 2 or len(name) > 253 or not all(
        DOMAIN_LABEL.fullmatch(label) and len(label) <= 63
        and not label.startswith("-") and not label.endswith("-") for label in labels
    ):
        raise DecisionError("Укажи корректный домен из таблицы, без маски, URL и префикса +.")
    return name

def parse_command(body):
    parts = body.strip().split()
    if len(parts) != 2 or "\n" in body.strip() or "\r" in body.strip():
        raise DecisionError("Нужна одна команда и один домен. Смотри инструкцию в Issue.")
    command, value = parts
    if not command.startswith("/") or command[1:] not in COMMANDS:
        raise DecisionError("Неизвестная команда. Смотри инструкцию в Issue.")
    return command[1:], domain(value)

def checkbox_event(event, repo):
    owner_id = event.get("repository", {}).get("owner", {}).get("id")
    issue = event.get("issue", {})
    old = event.get("changes", {}).get("body", {}).get("from")
    body = issue.get("body")
    off, on = "- [ ] " + notify.CONFIRM, "- [x] " + notify.CONFIRM
    return (event.get("action") == "edited"
            and event.get("repository", {}).get("full_name") == repo
            and owner_id is not None and event.get("sender", {}).get("id") == owner_id
            and issue.get("user", {}).get("id") == BOT_ID
            and issue.get("state") == "open" and "pull_request" not in issue
            and isinstance(issue.get("number"), int)
            and isinstance(old, str) and isinstance(body, str)
            and old.splitlines().count(off) == 1
            and body.splitlines().count(on) == 1
            and old.replace(off, on, 1) == body)

def checklist_choices(body, items, cfg=None, log=None, count=None):
    """Match the generated UI exactly; only checkbox states may change."""
    start = body.find(notify.CHECKLIST_HEADER + "\n")
    if start < 0:
        raise DecisionError("В Issue нет списка выбора.")
    section = body[start:].split("\n\n@BrainFix — требуется проверка.", 1)[0]
    states_now = notify.decision_states(items,cfg,log) if cfg is not None and log is not None else [
        "pending" if i["kind"] == "adlist" else "routing" for i in items]
    actual = section.splitlines()
    # Existing Issues remain usable; their first publication upgrades the UI.
    if section.startswith(notify.CHECKLIST_HEADER + "\n\n**Рассмотрено:"):
        canonical = notify.checklist(items,states_now,count)
        option_sets = [notify.options(s,i) for i,s in zip(items,states_now)]
        # Accept the previous progress layout only if it matches exactly,
        # without interpreting any new root option from untrusted text.
        unchecked = "\n".join(line.replace("- [x] ", "- [ ] ", 1)
                              if line.startswith("- [x] ") else line for line in actual)
        old = notify.checklist(items,states_now,count,include_roots=False)
        if unchecked == old:
            canonical = old
            option_sets = [notify.options(s,i,False) for i,s in zip(items,states_now)]
    else:
        canonical = notify.legacy_checklist(items)
        option_sets = [notify.CHOICES if i["kind"] == "adlist" else () for i in items]
    expected = canonical.splitlines()
    if len(actual) != len(expected):
        raise DecisionError("Список выбора изменён. Никаких решений не принято.")
    states = []
    for line, template in zip(actual, expected):
        if template.startswith("- [ ] "):
            if line not in (template, template.replace("- [ ] ", "- [x] ", 1)):
                raise DecisionError("Строка выбора изменена.")
            states.append(line.startswith("- [x] "))
        elif line != template:
            raise DecisionError("Список выбора изменён.")
    if not states or not states[-1]:
        raise DecisionError("Не отмечено подтверждение.")
    selected = []
    offset = 0
    for item, options in zip(items, option_sets):
        flags = states[offset:offset+len(options)]
        offset += len(options)
        if sum(flags) > 1:
            raise DecisionError("Выбери только одно действие для " + item["pattern"])
        if any(flags):
            selected.append((options[flags.index(True)][0], item))
    if not selected:
        raise DecisionError("Не выбрано ни одного решения.")
    return selected

def all_resolved(items, count, cfg, log):
    return count == len(items) and all(
        i["kind"] == "adlist" and (
            review.covered(parse_domain(i["pattern"]), cfg["allowlist"]) or
            review.covered(parse_domain(i["pattern"]), log["rejected"]))
        for i in items)

def plan_checklist(selected, items, count, rows, cfg, log, number, run_id):
    results = []
    for command, item in selected:
        name = domain(parse_domain(item["pattern"])[0])
        if command == notify.ROOT_COMMAND:
            name = notify.registrable_parent(item["pattern"])
            if not name:
                raise DecisionError("Невозможно безопасно определить регистрируемую зону.")
        result = plan(command,name,[item],1,rows,cfg,log,number,run_id)
        if not result["already"]:
            destination = log["rejected"] if command == "отклонить" else cfg["allowlist"]
            destination[-1]["reason"] = f"Решение владельца: Issue #{number}, запуск {run_id} (флажки)."
        results.append(result)
    return {"issue":number,"run":run_id,"results":results,
            "close":all_resolved(items,count,cfg,log),
            "checklist":notify.checklist(items,notify.decision_states(items,cfg,log),count)}

def reset_checklist(event, repo, clear_choices=False, replacement=None):
    """Do not overwrite a newer issue body."""
    number = event["issue"]["number"]
    original = event["issue"]["body"]
    live = api(f"repos/{repo}/issues/{number}")
    if live.get("state") != "open" or live.get("body") != original:
        return False
    if replacement is not None:
        start = original.find(notify.CHECKLIST_HEADER + "\n")
        end = original.find("\n\n@BrainFix — требуется проверка.",start)
        if start < 0 or end < 0:
            return False
        updated = original[:start] + replacement + original[end:]
    elif clear_choices:
        updated = "\n".join(line.replace("- [x] ", "- [ ] ", 1) if line.startswith("- [x] ") else line
                            for line in original.split("\n"))
    else:
        updated = original.replace("- [x] " + notify.CONFIRM, "- [ ] " + notify.CONFIRM, 1)
    api("-X","PATCH",f"repos/{repo}/issues/{number}","-f","body="+updated)
    return True

def trusted_event(event, repo):
    """Use GitHub-supplied immutable account IDs, never author display text."""
    owner = event.get("repository", {}).get("owner", {})
    issue = event.get("issue", {})
    comment = event.get("comment", {})
    owner_id = owner.get("id")
    return (event.get("action") == "created"
            and event.get("repository", {}).get("full_name") == repo
            and owner_id is not None
            and comment.get("user", {}).get("id") == owner_id
            and event.get("sender", {}).get("id") == owner_id
            and issue.get("user", {}).get("id") == BOT_ID
            and issue.get("state") == "open" and "pull_request" not in issue
            and isinstance(issue.get("number"), int) and isinstance(comment.get("id"), int))

def issue_rows(issue):
    match = TITLE.fullmatch(issue.get("title", ""))
    if issue.get("user", {}).get("id") != BOT_ID or "pull_request" in issue or not match:
        raise DecisionError("Команды работают только в автоматически созданных Audit Issues.")
    count = int(match[1])
    items = [{"severity":m[1], "kind":m[2], "pattern":m[3], "group":m[4]}
             for line in (issue.get("body") or "").splitlines()
             if (m := ROW.fullmatch(line))]
    if len(items) != min(50, count) or (count <= 50 and notify.batch_id(items) != match[2]):
        raise DecisionError("Таблица Issue не соответствует исходной партии аудита.")
    return items, count

def matching_rows(items, rows):
    visible = {(parse_domain(i["pattern"]), i["group"])
               for i in items if i["kind"] == "adlist"}
    matches = []
    for r in rows:
        if r["earlier_source"] != "adlist@domain":
            continue
        overlap = intersection(parse_domain(r["earlier_rule"]), parse_domain(r["later_rule"]))
        if (overlap, r["later_group"]) in visible:
            matches.append((overlap, parse_domain(r["later_rule"])))
    return matches

def plan(command, name, items, count, rows, cfg, log, issue_number, comment_id):
    """Only listed current overlaps, or their explicitly selected source zone."""
    matches = matching_rows(items, rows)
    direct = [overlap for overlap, _ in matches if overlap[0] == name]
    parent = command == "разрешить-зону" and any(
        later == (name, True) for _, later in matches)
    root = command == notify.ROOT_COMMAND and any(
        notify.registrable_parent(("+." if overlap[1] else "") + overlap[0]) == name
        for overlap, _ in matches)
    if command == notify.ROOT_COMMAND and not root:
        raise DecisionError("Недопустимая регистрируемая зона: она должна соответствовать актуальному конфликту.")
    if not direct and not parent and not root:
        raise DecisionError("Домен не относится к показанному пересечению Adlist в текущем снимке. Проверь адрес и актуальность конфликта.")
    reject = command == "отклонить"
    suffix = command in {"разрешить-зону",notify.ROOT_COMMAND} or (reject and any(p[1] for p in direct))
    pattern = (name, suffix)
    destination = log["rejected"] if reject else cfg["allowlist"]
    opposite = cfg["allowlist"] if reject else log["rejected"]
    if any(intersection(pattern, (i["value"].lower(), i["type"] == "DOMAIN-SUFFIX"))
           for i in opposite):
        raise DecisionError("Команда пересекается с противоположным ранее принятым решением. Нужна ручная проверка.")
    already = review.covered(pattern, destination)
    if not already:
        # A broader decision replaces only rules fully contained in its scope.
        # Never change the opposite list or widen the explicitly selected zone.
        destination[:] = [i for i in destination if
                          intersection((i["value"].lower(), i["type"] == "DOMAIN-SUFFIX"), pattern)
                          != (i["value"].lower(), i["type"] == "DOMAIN-SUFFIX")]
        destination.append({"type":"DOMAIN-SUFFIX" if suffix else "DOMAIN", "value":name,
                            "reason":f"Решение владельца: Issue #{issue_number}, комментарий {comment_id}."})
    review.validate_decisions(cfg, log)
    all_resolved = count == len(items) and all(
        i["kind"] == "adlist" and (
            review.covered(parse_domain(i["pattern"]), cfg["allowlist"]) or
            review.covered(parse_domain(i["pattern"]), log["rejected"]))
        for i in items)
    return {"issue":issue_number,"comment":comment_id,"command":command,"domain":name,
            "type":"DOMAIN-SUFFIX" if suffix else "DOMAIN","already":already,
            "close":all_resolved}

def api(*args):
    return json.loads(subprocess.check_output(["gh","api",*args], text=True))

def post(repo, number, message):
    subprocess.run(["gh","issue","comment",str(number),"--repo",repo,"--body",message],check=True)

def write_json(path, value):
    path.write_text(json.dumps(value,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")

def prepare(event, repo, output):
    if checkbox_event(event, repo):
        return prepare_checklist(event, repo, output)
    if not trusted_event(event, repo):
        raise SystemExit("Untrusted issue comment; no decision applied.")
    number, comment_id = event["issue"]["number"], event["comment"]["id"]
    try:
        # Re-read live objects to reject edited/deleted comments and closed issues.
        issue = api(f"repos/{repo}/issues/{number}")
        comment = api(f"repos/{repo}/issues/comments/{comment_id}")
        if issue.get("state") != "open" or comment.get("body") != event["comment"]["body"] or comment.get("user",{}).get("id") != event["comment"]["user"]["id"]:
            raise DecisionError("Issue закрыт либо комментарий изменён. Отправь новую команду в открытом Issue.")
        items, count = issue_rows(issue)
        command, name = parse_command(comment["body"])
        cfg = json.loads((ROOT/"config.json").read_text(encoding="utf-8"))
        log = json.loads((ROOT/"decisions.json").read_text(encoding="utf-8"))
        review.validate_decisions(cfg, log)
        result = plan(command,name,items,count,review.rows(ROOT/"state","domain-overlaps.tsv"),
                      cfg,log,number,comment_id)
    except DecisionError as exc:
        post(repo,number,f"Команда не принята: {exc} Никаких изменений не опубликовано.")
        raise SystemExit(str(exc))
    # Do not reformat the untouched JSON or rewrite an already recorded decision.
    if not result["already"]:
        if command == "отклонить":
            write_json(ROOT/"decisions.json",log)
        else:
            write_json(ROOT/"config.json",cfg)
    output.mkdir(parents=True,exist_ok=False)
    write_json(output/"result.json",result)
    with open(os.environ["GITHUB_OUTPUT"],"a",encoding="utf-8") as f:
        f.write("accepted=true\n")
    print("Explicit owner decision staged locally; publication requires successful audit.")

def prepare_checklist(event, repo, output):
    number = event["issue"]["number"]
    run_id = os.environ["GITHUB_RUN_ID"]
    try:
        issue = api(f"repos/{repo}/issues/{number}")
        if issue.get("state") != "open" or issue.get("body") != event["issue"]["body"] or issue.get("title") != event["issue"]["title"]:
            raise DecisionError("Issue изменился после подтверждения. Сними подтверждение и выбери его снова.")
        items,count = issue_rows(issue)
        cfg = json.loads((ROOT/"config.json").read_text(encoding="utf-8"))
        log = json.loads((ROOT/"decisions.json").read_text(encoding="utf-8"))
        review.validate_decisions(cfg, log)
        try:
            selected = checklist_choices(issue["body"],items,cfg,log,count)
        except DecisionError as exc:
            # If another issue or a command changed the published decisions, refresh
            # this stale UI from the persisted lists, without applying any selection.
            current_section = notify.checklist(items,notify.decision_states(items,cfg,log),count)
            if "**Рассмотрено:" in issue["body"] and str(exc) in {"Список выбора изменён. Никаких решений не принято.","Список выбора изменён.","Строка выбора изменена."}:
                reset_checklist(event,repo,replacement=current_section)
            raise
        result = plan_checklist(selected,items,count,review.rows(ROOT/"state","domain-overlaps.tsv"),cfg,log,number,run_id)
        result["body_sha"] = hashlib.sha256(issue["body"].encode()).hexdigest()
    except DecisionError as exc:
        reset_checklist(event,repo)
        post(repo,number,f"Выбор не принят: {exc} Никаких изменений не опубликовано.")
        raise SystemExit(str(exc))
    # The entire batch must validate before writing either decision file.
    if any(not i["already"] and i["command"] != "отклонить" for i in result["results"]):
        write_json(ROOT/"config.json",cfg)
    if any(not i["already"] and i["command"] == "отклонить" for i in result["results"]):
        write_json(ROOT/"decisions.json",log)
    output.mkdir(parents=True,exist_ok=False)
    write_json(output/"result.json",result)
    with open(os.environ["GITHUB_OUTPUT"],"a",encoding="utf-8") as f:
        f.write("accepted=true\n")

def finish_checklist(event,repo,status,output):
    number = event["issue"]["number"]
    run_id = os.environ["GITHUB_RUN_ID"]
    run = f"https://github.com/{repo}/actions/runs/{run_id}"
    if status != "success":
        reset_checklist(event,repo)
        post(repo,number,f"Публикация решений не подтверждена. [Проверить запуск]({run}). Повтори подтверждение после проверки.")
        return
    result = json.loads((output/"result.json").read_text(encoding="utf-8"))
    if (result["issue"] != number or result["run"] != run_id or
        result["body_sha"] != hashlib.sha256(event["issue"]["body"].encode()).hexdigest()):
        raise ValueError("Decision artifact does not match the event")
    lines = ["**Решения опубликованы:**", ""]
    for item in result["results"]:
        scope = "домен и поддомены" if item["type"] == "DOMAIN-SUFFIX" else "точный домен"
        action = "Блокировка оставлена" if item["command"] == "отклонить" else "Исключение разрешено"
        lines.append(f"- `{item['domain']}` ({scope}): {action}.")
    lines += ["",f"[Аудит и публикация]({run}).",
              "Все конфликты рассмотрены." if result["close"] else "Остались нерассмотренные или частично разрешённые конфликты."]
    reset = reset_checklist(event,repo,clear_choices=True,replacement=result["checklist"])
    if not reset:
        lines.append("Описание изменилось во время проверки; статусы не обновлены. Сними подтверждение вручную; при необходимости требуется обновление Issue.")
    post(repo,number,"\n".join(lines))
    if result["close"] and reset:
        subprocess.run(["gh","issue","close",str(number),"--repo",repo],check=True)

def finish(event, repo, status, output):
    if checkbox_event(event,repo):
        return finish_checklist(event,repo,status,output)
    if not trusted_event(event,repo):
        raise SystemExit("Untrusted event")
    number = event["issue"]["number"]
    run = f"https://github.com/{repo}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
    if status != "success":
        post(repo,number,f"Публикация решения не подтверждена. [Проверить запуск]({run}). При необходимости повтори команду.")
        return
    result = json.loads((output/"result.json").read_text(encoding="utf-8"))
    if result["issue"] != number or result["comment"] != event["comment"]["id"]:
        raise ValueError("Decision artifact does not match the event")
    action = "Блокировка оставлена; отклонение записано." if result["command"] == "отклонить" else "Исключение включено в проверенный Allowlist."
    scope = "домен и поддомены" if result["type"] == "DOMAIN-SUFFIX" else "только точный домен"
    suffix = " Уже принятое решение подтверждено повторно." if result["already"] else ""
    close = result["close"]
    post(repo,number,f"Решение опубликовано: {result['domain']} ({scope}). {action}{suffix} "
         f"[Аудит и публикация]({run}). "+("Все конфликты Issue рассмотрены." if close else "Issue остаётся открытым: есть нерассмотренные или частично разрешённые конфликты."))
    if close:
        subprocess.run(["gh","issue","close",str(number),"--repo",repo],check=True)

if __name__ == "__main__":
    p=argparse.ArgumentParser()
    p.add_argument("action",choices=("prepare","finish"))
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--status",default="failure")
    a=p.parse_args()
    event=json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    repo=os.environ["GITHUB_REPOSITORY"]
    if a.action == "prepare":
        prepare(event,repo,a.output)
    else:
        finish(event,repo,a.status,a.output)
