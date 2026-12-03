#!/usr/bin/env python3
"""Create at most one issue per identical batch of new significant candidates."""
import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path

COMMAND_HELP = "### Как принять решение\n\nОтправьте **одну команду отдельным новым комментарием** (без кавычек, Markdown и дополнительных слов):\n\n| Команда | Действие |\n|---|---|\n| `/разрешить домен` | Исключить из Adlist только точный домен (DOMAIN). |\n| `/разрешить-зону домен` | Исключить домен и все поддомены (DOMAIN-SUFFIX). |\n| `/отклонить домен` | Оставить блокировку и зафиксировать отклонение в объёме показанного конфликта (включая поддомены, если указано `+.`). |\n\nВместо слова «домен» укажите адрес из строки Adlist без префикса `+.`. Для команды «разрешить-зону» также допустима родительская зона, непосредственно указанная в пересекающемся правиле источника. Команда не меняет маршрут. Команды для конфликтов маршрутизации и строк вне показанной таблицы не поддерживаются.\n\nПринимаются только новые комментарии владельца репозитория. Дождитесь ответа автоматики перед следующей командой. При успехе решение и проверенный Allowlist публикуются вместе; Issue закрывается, когда все показанные конфликты разрешены или отклонены и в нём нет скрытых строк или конфликтов маршрутизации. При ошибке публикация не подтверждена; проверьте Actions и при необходимости повторите команду. Просто закрытие Issue или обычный комментарий решения не фиксируют."

CHECKLIST_HEADER = "### Выбор решений"
CONFIRM = "Применить выбранные решения"
CHOICES = (
    ("разрешить", "Разрешить точный домен"),
    ("разрешить-зону", "Разрешить домен и поддомены"),
    ("отклонить", "Оставить блокировку"),
)

def checklist(items):
    lines = [CHECKLIST_HEADER, "",
             "Отметь одно действие для каждого нужного адреса. Остальные можно оставить без выбора.",
             "Точное исключение не снимает блокировку поддоменов. Отклонение сохраняет блокировку в объёме показанного правила (+. означает домен и поддомены).",
             "После выбора отметь подтверждение внизу. Пока проверка выполняется, не меняй флажки.", ""]
    for i, item in enumerate(items, 1):
        if item["kind"] != "adlist":
            continue
        lines += [f"**{i}. `{item['pattern']}` — {item['group']} ({item['severity']})**", ""]
        lines += ["- [ ] " + label for _, label in CHOICES]
        lines += [""]
    lines += ["- [ ] " + CONFIRM, "",
              "Решения применяются только после подтверждения владельцем и успешного аудита. После обработки флажки сбрасываются; результат публикуется в комментарии.",
              "Маршрутизационные конфликты и скрытые строки требуют отдельной проверки."]
    return "\n".join(lines)

NOTIFICATION_EPOCH = "reset-2026-12-03"

def batch_id(alerts):
    keys = sorted((i["kind"],i["pattern"],i["group"],i["severity"]) for i in alerts)
    return hashlib.sha256(json.dumps([NOTIFICATION_EPOCH, keys],ensure_ascii=False).encode()).hexdigest()[:16]

def compose(alerts, url):
    title = f"[Audit] Новые потенциальные конфликты: {len(alerts)} [{batch_id(alerts)}]"
    lines = ["Обнаружены новые потенциальные конфликты. Это эвристическая оценка, а не доказанная неисправность.",
             "",f"Всего: {len(alerts)}. [Отчёт запуска]({url}).", "",
             "| Риск | Тип | Домен / сеть | Группа |","|---|---|---|---|"]
    for i in alerts[:50]:
        pattern = i["pattern"].replace("|",r"\|").replace(chr(96),"'")
        group = i["group"].replace("|",r"\|")
        lines.append(f"| {i['severity']} | {i['kind']} | {chr(96)}{pattern}{chr(96)} | {group} |")
    if len(alerts)>50:
        lines += ["", "Остальные кандидаты — в review.json артефакта Actions."]
    lines += ["", "Никакие новые исключения автоматически не добавлены. Решение фиксируется в config.json (разрешено) или decisions.json (отклонено).",
              "", checklist(alerts[:50]), "", "@BrainFix — требуется проверка."]
    return title,"\n".join(lines)

def run(path, dry_run=False):
    alerts=json.loads(path.read_text(encoding="utf-8"))["alerts"]
    if not alerts:
        print("No new significant conflicts; no issue created.")
        return
    repo=os.environ.get("GITHUB_REPOSITORY","BrainFix/Mihomo-Rule-Audit")
    url=f"https://github.com/{repo}/actions/runs/{os.environ.get('GITHUB_RUN_ID','test')}"
    title,body=compose(alerts,url)
    if dry_run:
        print(title+"\n"+body)
        return
    # Paginate all issue states; a failed publish/retry must not duplicate a batch.
    pages=json.loads(subprocess.check_output(["gh","api","--paginate","--slurp",f"repos/{repo}/issues?state=all&per_page=100"],text=True))
    marker="["+batch_id(alerts)+"]"
    if any(marker in issue.get("title","") for page in pages for issue in page if "pull_request" not in issue):
        print("Batch already reported; no duplicate issue.")
        return
    subprocess.run(["gh","issue","create","--repo",repo,"--title",title,"--body",body],check=True)

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--report",type=Path,required=True)
    p.add_argument("--dry-run",action="store_true")
    a=p.parse_args()
    run(a.report,a.dry_run)
