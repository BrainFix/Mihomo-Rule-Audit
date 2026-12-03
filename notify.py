#!/usr/bin/env python3
"""Create at most one issue per identical batch of new significant candidates."""
import argparse
import ctypes
import ctypes.util
from functools import lru_cache
import re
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

def legacy_checklist(items):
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

def decision_states(items, cfg, log):
    from audit import parse_domain, intersection
    from review import covered
    allowed, rejected = cfg["allowlist"], log["rejected"]
    def overlaps(pattern, entries):
        return any(intersection(pattern, (i["value"].lower(), i["type"] == "DOMAIN-SUFFIX"))
                   for i in entries)
    result = []
    for item in items:
        if item["kind"] != "adlist":
            result.append("routing")
            continue
        pattern = parse_domain(item["pattern"])
        if covered(pattern, allowed):
            zone = any(i["type"] == "DOMAIN-SUFFIX" and
                       intersection(pattern, (i["value"].lower(), True)) == pattern for i in allowed)
            state = "allowed-zone" if zone else "allowed-exact"
        elif covered(pattern, rejected):
            state = "rejected"
        elif covered((pattern[0], False), allowed):
            state = "partial-exact"
        elif overlaps(pattern, allowed):
            state = "partial"
        elif overlaps(pattern, rejected):
            state = "partial-rejected"
        else:
            state = "pending"
        result.append(state)
    return result

RESOLVED = {"allowed-zone", "allowed-exact", "rejected"}
STATUS = {
    "allowed-zone": "✅ Разрешён домен и поддомены",
    "allowed-exact": "✅ Разрешён точный домен",
    "rejected": "🚫 Блокировка сохранена",
    "partial-exact": "🟡 Точный домен разрешён, поддомены — без полного исключения",
    "partial": "🟡 Частичное исключение; конфликт зоны не закрыт",
    "partial-rejected": "🟡 Частичное отклонение; конфликт зоны не закрыт",
    "routing": "⚠️ Конфликт маршрутизации — отдельная проверка",
    "pending": "⏳ Ожидает решения",
}

ROOT_COMMAND = "разрешить-корень"

@lru_cache(maxsize=1)
def psl_library():
    name = ctypes.util.find_library("psl")
    if not name:
        return None
    try:
        lib = ctypes.CDLL(name)
        lib.psl_builtin.restype = ctypes.c_void_p
        lib.psl_registrable_domain.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        lib.psl_registrable_domain.restype = ctypes.c_char_p
        lib.psl_is_public_suffix2.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
        lib.psl_is_public_suffix2.restype = ctypes.c_int
        ctx = lib.psl_builtin()
        return (lib, ctx) if ctx else None
    except (OSError, AttributeError):
        return None

@lru_cache(maxsize=8192)
def registrable_parent(pattern):
    """Strict registrable ancestor using ICANN + private PSL, never a public suffix."""
    from audit import parse_domain
    name, _ = parse_domain(pattern)
    if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", name):
        return None
    context = psl_library()
    if context is None:
        return None
    lib, ctx = context
    value = lib.psl_registrable_domain(ctx, name.encode("ascii"))
    if not value:
        return None
    root = value.decode("ascii")
    # ANY | NO_STAR_RULE: unknown TLDs cannot authorize wider exceptions.
    if not lib.psl_is_public_suffix2(ctx, value.split(b".", 1)[1], 7):
        return None
    if lib.psl_is_public_suffix2(ctx, value, 3):
        return None
    return root if name.endswith("." + root) else None

def base_options(state):
    if state in RESOLVED or state == "routing":
        return ()
    if state == "partial-exact":
        return (CHOICES[1],)
    if state == "partial":
        return CHOICES[:2]
    if state == "partial-rejected":
        return (CHOICES[2],)
    return CHOICES

def options(state, item=None, include_roots=True):
    choices = base_options(state)
    if (include_roots and item is not None and item["kind"] == "adlist"
            and state in {"pending", "partial", "partial-exact"}):
        root = registrable_parent(item["pattern"])
        if root:
            extra = (ROOT_COMMAND, "Разрешить всю зону " + root)
            if CHOICES[2] in choices:
                return choices[:-1] + (extra,) + choices[-1:]
            return choices + (extra,)
    return choices

def checklist(items, states=None, count=None, include_roots=True):
    if states is None:
        states = ["pending" if i["kind"] == "adlist" else "routing" for i in items]
    count = len(items) if count is None else count
    resolved = sum(s in RESOLVED for s in states)
    lines = [CHECKLIST_HEADER, "",
             f"**Рассмотрено: {resolved} из {count} · Осталось: {count-resolved}**",
             "", "Отметь одно действие для каждого нужного адреса. Остальные можно оставить без выбора.",
             "Точное исключение не снимает блокировку поддоменов. Отклонение сохраняет блокировку в объёме показанного правила (+. означает домен и поддомены).",
             "После выбора отметь подтверждение внизу. Пока проверка выполняется, не меняй флажки.", ""]
    for i, (item, state) in enumerate(zip(items, states), 1):
        lines += [f"**{i}. `{item['pattern']}` — {item['group']} ({item['severity']})**", "", STATUS[state]]
        choices = options(state,item,include_roots)
        if choices:
            lines += [""] + ["- [ ] " + label for _, label in choices]
        lines += [""]
    if any(options(state,item,include_roots) for item,state in zip(items,states)):
        lines += ["- [ ] " + CONFIRM, "",
                  "Решения применяются только после подтверждения владельцем и успешного аудита. После обработки статусы обновляются; результат публикуется в комментарии."]
    lines += ["", "Маршрутизационные конфликты и скрытые строки требуют отдельной проверки."]
    return "\n".join(lines)

NOTIFICATION_EPOCH = "reset-2026-12-03"

def batch_id(alerts):
    keys = sorted((i["kind"],i["pattern"],i["group"],i["severity"]) for i in alerts)
    return hashlib.sha256(json.dumps([NOTIFICATION_EPOCH, keys],ensure_ascii=False).encode()).hexdigest()[:16]

def compose(alerts, url, cfg=None, log=None):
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
              "", checklist(alerts[:50], decision_states(alerts[:50], cfg, log) if cfg is not None and log is not None else None, len(alerts)), "", "@BrainFix — требуется проверка."]
    return title,"\n".join(lines)

def run(path, dry_run=False):
    alerts=json.loads(path.read_text(encoding="utf-8"))["alerts"]
    if not alerts:
        print("No new significant conflicts; no issue created.")
        return
    repo=os.environ.get("GITHUB_REPOSITORY","BrainFix/Mihomo-Rule-Audit")
    url=f"https://github.com/{repo}/actions/runs/{os.environ.get('GITHUB_RUN_ID','test')}"
    root = Path(__file__).resolve().parent
    cfg = json.loads((root/"config.json").read_text(encoding="utf-8"))
    log = json.loads((root/"decisions.json").read_text(encoding="utf-8"))
    title,body=compose(alerts,url,cfg,log)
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
