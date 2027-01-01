#!/usr/bin/env python3
"""Turn an SSH log into a plain-language HTML report (in Portuguese).

    python3 scripts/report.py                      # invented example log -> report.html
    python3 scripts/report.py LOG [--known IP,IP] [-o OUT]
    python3 scripts/report.py --site               # rebuild docs/index.html

Parsing and triage are the ones in demo.py; this file only explains them.
Stdlib only. Exit code 0: report written. 1: report written, but no SSH login
line was understood. 2: nothing written (bad input or output).

Everything read from the log is attacker-controlled: it is stripped of control
characters and HTML-escaped, and the page runs no JavaScript.
"""

import argparse
import base64
import hashlib
import ipaddress
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from html import escape
from pathlib import Path

import demo

ROOT = Path(__file__).resolve().parent.parent
REPO_URL = "https://github.com/natannn14/blue-team-soc-lab"
SAMPLE = ROOT / "evidence" / "scenario-compromise-auth.log"
# (file in evidence/, known sources, title) shown on the public page.
EXAMPLES = (
    ("scenario-compromise-auth.log", (), "Senhas erradas e depois um login"),
    ("sample-auth.log", (), "Muitas senhas erradas seguidas"),
    ("scenario-typo-auth.log", (), "Usuário que errou a senha"),
    ("scenario-known-scanner-auth.log", ("198.51.100.20",), "Scanner conhecido da própria rede"),
)
MAX_SOURCES = 50
MAX_NAMES = 20
ORDINALS = {5: "quinta", 6: "sexta", 7: "sétima", 8: "oitava"}
MINUTES = int(demo.WINDOW.total_seconds() // 60)
# sshd lines about a refused attempt that are not "Failed password". A key-only
# server logs only these. One attempt writes several, so they are never summed
# into the threshold, but many of them must not look like a quiet log.
REFUSED = re.compile(r"Invalid user |Failed |(?:Connection (?:closed|reset) by|Disconnected from) (?:invalid|authenticating) user ")

COMPROMISED, ATTEMPTED, BELOW, UNREADABLE = "compromise", "attempt", "below", "unreadable"
LABELS = {
    COMPROMISED: "Possível invasão",
    ATTEMPTED: "Tentativa de invasão",
    BELOW: "Nada acima do limite",
    UNREADABLE: "Não foi possível avaliar",
}

LIMITS = (
    "Lê só o arquivo que você passar, uma vez. Não monitora em tempo real, não bloqueia nada e não é um SIEM.",
    f"Conta só senhas erradas (“Failed password”): {demo.THRESHOLD} do mesmo endereço em 5 minutos. "
    "Não vê ataques lentos nem ataques divididos entre muitos endereços.",
    "Um login só é ligado às falhas quando vem do mesmo endereço. Uma senha roubada e usada de outro lugar não aparece como invasão.",
    "Linhas como “Invalid user”, falhas de chave pública e conexões encerradas são contadas, mas não avaliadas.",
    "Só o que está no arquivo: um invasor com acesso de administrador pode apagar ou alterar logs.",
    "O log tradicional não tem ano nem fuso: a ordem é deduzida das datas. "
    "Em linhas “message repeated”, todas as repetições recebem o horário da linha de resumo.",
)

ACTIONS = {
    COMPROMISED: (
        "Pergunte agora à pessoa dona da conta se foi ela quem fez esse login, nesse horário, desse endereço.",
        "Guarde uma cópia do log antes de mexer no servidor.",
        "Se ninguém reconhecer o login, peça ajuda a quem administra o servidor, se não for você: tire o servidor da rede (mantendo um acesso por console), "
        "encerre as sessões, troque as senhas e revogue as chaves SSH.",
        "Procure o que o invasor pode ter deixado: chaves de acesso novas (arquivo ~/.ssh/authorized_keys de cada usuário), "
        "usuários novos, tarefas agendadas.",
    ),
    ATTEMPTED: (
        "Bloqueie o endereço no firewall, ou use uma ferramenta como o fail2ban.",
        "Passe a entrar por chave SSH e desative o login por senha (teste a chave em outra janela antes de fechar a atual).",
        "Volte a conferir o log: um login aceito desse endereço muda o resultado.",
    ),
    BELOW: (
        "Confira se os logins aceitos listados abaixo são de pessoas que você conhece.",
        "Se desconfiar de algo, analise um período maior do log.",
    ),
    UNREADABLE: (
        "Confira se o arquivo é o log do SSH (/var/log/auth.log, /var/log/secure ou a saída do journalctl em inglês).",
        "No Linux: sudo journalctl -t sshd -t sshd-session -o short-iso > ssh.log",
        "Não tire conclusão deste resultado, nem para um lado nem para o outro.",
    ),
}


@dataclass
class Source:
    ip: str
    verdict: str  # a demo.py verdict
    events: list
    reason: str
    login: tuple = None  # (time, ip, user) accepted after failures
    typo: bool = False  # few failures, then the same user got in

    @property
    def rank(self):
        order = (demo.COMPROMISE, demo.ATTEMPT, demo.KNOWN_SOURCE, demo.NO_ALERT)
        return order.index(self.verdict), self.login is None, -len(self.events), self.ip


@dataclass
class Result:
    log: demo.Log
    kind: str
    headline: str
    sources: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    known_only: bool = False  # only sources the user marked as known passed the limit

    @property
    def label(self):
        return "Limite atingido por endereço conhecido" if self.known_only else LABELS[self.kind]


def name(text):
    text = demo.clean(text)
    return text if len(text) <= 64 else text[:64] + "…"


def when(log, stamp):
    if not log.has_year:
        return f"{stamp:%d/%m %H:%M:%S}"
    return f"{stamp:%d/%m/%Y %H:%M:%S}" + (" UTC" if log.utc else "")


def plural(count, one, many):
    return f"{count} {one if count == 1 else many}"


def _source(log, ip, events, known):
    verdict, _, reason_en, _ = demo.classify(events, log.accepted, known, ip)
    hit = demo.first_alert(events)
    since = hit[0] if hit else events[0][0]
    typo = False
    later = [a for a in log.accepted if a[1] == ip and a[0] >= since]
    login = min(later, key=lambda a: a[0]) if later else None
    failures = plural(len(events), "senha errada", "senhas erradas")
    if login:
        accepted = f"um login foi aceito para o usuário “{name(login[2])}” em {when(log, login[0])}"

    if verdict == demo.COMPROMISE:
        timing = "depois" if login[0] >= hit[1] else "durante as falhas, antes"
        reason = f"{failures}. {accepted[0].upper()}{accepted[1:]}, {timing} de o limite ser atingido."
    elif verdict == demo.KNOWN_SOURCE:
        reason = (f"{failures}: passou do limite, mas você marcou este endereço como conhecido. "
                  "Confirme com o responsável; não bloqueie sem falar com ele.")
    elif verdict == demo.ATTEMPT:
        reason = f"{failures}: passou do limite. Nas linhas lidas não há login aceito deste endereço depois disso."
        earlier = [a for a in log.accepted if a[1] == ip and a[0] < since]
        if earlier:
            last = max(earlier, key=lambda a: a[0])
            reason += (f" Houve um login anterior, de “{name(last[2])}” em {when(log, last[0])}; "
                       "confirme que foi legítimo.")
    elif not login:
        reason = f"{failures}, abaixo do limite."
    elif "looks like a typo" in reason_en:
        reason = f"{failures} e depois {accepted}. Abaixo do limite; parece erro de digitação."
        typo = True
        login = None  # not something the headline should ask to review
    else:
        reason = f"{failures} e {accepted}. Abaixo do limite, mas confirme esse login com a pessoa dona da conta."
    return Source(ip, verdict, events, reason, login, typo)


def analyze(lines, known=()):
    log = demo.scan(lines)
    sources = sorted(
        (_source(log, ip, sorted(events), known) for ip, events in log.failures.items()),
        key=lambda s: s.rank,
    )
    compromised = [s for s in sources if s.verdict == demo.COMPROMISE]
    attempts = [s for s in sources if s.verdict == demo.ATTEMPT]
    known_hits = [s for s in sources if s.verdict == demo.KNOWN_SOURCE]
    review = [s for s in sources if s.verdict == demo.NO_ALERT and s.login]

    if not log.understood:
        kind = UNREADABLE
        headline = ("Nenhuma linha de login SSH deste arquivo foi entendida. "
                    "Isso não diz se houve ou não uma tentativa.")
    elif compromised:
        kind = COMPROMISED
        first = compromised[0]
        headline = (f"Há sinal de que alguém pode ter entrado: junto de várias senhas erradas, um login foi aceito "
                    f"do endereço {name(first.ip)}, usuário “{name(first.login[2])}”.")
        if len(compromised) > 1:
            headline += f" O mesmo aconteceu com {len(compromised)} endereços no total."
    elif attempts:
        kind = ATTEMPTED
        headline = (f"Alguém tentou adivinhar senhas ({plural(len(attempts), 'endereço passou', 'endereços passaram')} "
                    f"do limite de {demo.THRESHOLD} senhas erradas em 5 minutos), e nas linhas lidas não aparece login aceito "
                    "desses endereços depois disso.")
        ips = {s.ip for s in attempts}
        if any(ip in ips for _, ip, _ in log.accepted):
            headline += " Atenção: antes disso houve login aceito de um deles; confirme com a pessoa dona da conta."
    elif known_hits:
        kind = ATTEMPTED
        headline = ("Um endereço que você marcou como conhecido passou do limite de senhas erradas; "
                    "confirme com o responsável.")
    else:
        kind = BELOW
        headline = f"Nas linhas entendidas, nenhum endereço chegou a {demo.THRESHOLD} senhas erradas em 5 minutos."
    if review and kind in (ATTEMPTED, BELOW):
        headline += (f" Atenção: houve login depois de falhas, abaixo do limite, em "
                     f"{plural(len(review), 'endereço', 'endereços')}; confira.")

    result = Result(log, kind, headline, sources, known_only=bool(known_hits) and not (compromised or attempts))
    unread_logins = sum(m.startswith("Accepted ") for m in log.unread)
    if unread_logins:
        result.warnings.append(
            f"{plural(unread_logins, 'linha', 'linhas')} de login aceito (“Accepted”) não foram entendidas. "
            "Confira-as à mão antes de confiar neste resultado."
        )
    refused = sum(bool(REFUSED.match(m)) for m in log.unread)
    if refused >= demo.THRESHOLD and kind in (BELOW, UNREADABLE):
        result.warnings.append(
            f"Há {refused} linhas de tentativas recusadas (como “Invalid user” ou chave recusada) que não entram na conta de senhas erradas. "
            "Isso pode ser um ataque, comum em servidor que só aceita chave. Não trate este resultado como tranquilo."
        )
    wrong = sum(len(s.events) for s in sources)
    if kind == BELOW and wrong >= demo.THRESHOLD:
        result.warnings.append(
            f"No total foram {wrong} senhas erradas, de {plural(len(sources), 'endereço', 'endereços')}, sem nenhum passar do limite sozinho. "
            "Pode ser erro comum ou um ataque lento ou dividido: confira a lista abaixo."
        )
    return result


def _items(texts, tag="ul"):
    return f"<{tag}>" + "".join(f"<li>{escape(t)}</li>" for t in texts) + f"</{tag}>"


def _id(text):
    """An address or user name from the log, in the code font."""
    return f'<span class="id">{escape(name(text))}</span>'


def _time(log, stamp, date=False):
    machine = f"{stamp:%H:%M:%S}"
    if log.has_year:
        machine = f"{stamp:%Y-%m-%d}T{machine}" + ("Z" if log.utc else "")
    day = f"<small>{stamp:%d/%m}</small> " if date else ""
    return f'<time datetime="{machine}">{day}{stamp:%H:%M:%S}</time>'


def timeline_html(log, source, day=True):
    """Only the key events of a source that passed the limit, however long the log is."""
    events = source.events
    hit = demo.first_alert(events)
    if not hit:
        return ""
    # The alert window starts at the first failure with that time.
    fired = next(i for i, event in enumerate(events) if event[0] == hit[0]) + demo.THRESHOLD - 1
    last = len(events) - 1

    def nth(index):
        return ORDINALS.get(index + 1, f"{index + 1}ª senha errada")

    limit = f"limite atingido ({demo.THRESHOLD} senhas erradas em {MINUTES} minutos)"
    steps = {0: ("fail", "primeira senha errada"), last: ("fail", f"{nth(last)} e última")}
    steps[fired] = ("limit", f"{nth(fired)}{' e última' if fired == last else ''}: {limit}")
    rows = [(events[i][0], kind, escape(text)) for i, (kind, text) in sorted(steps.items())]
    if source.login:
        rows.append((source.login[0], "login", f"login aceito: {_id(source.login[2])}"))
        rows.sort(key=lambda row: (row[0], row[1] == "login"))
    dates = sorted({row[0].date() for row in rows})
    caption = ""
    if day and len(dates) == 1:
        caption = f'<p class="soft">Dia {dates[0]:%d/%m}{" (UTC)" if log.utc else ""}</p>'
    items = "".join(f'<li class="{kind}">{_time(log, stamp, len(dates) > 1)}<span>{text}</span></li>'
                    for stamp, kind, text in rows)
    return f'{caption}<ol class="timeline">{items}</ol>'


def _source_html(log, source, level, timeline):
    users = Counter(user for _, user in source.events)
    shown = ", ".join(_id(user) for user, _ in users.most_common(MAX_NAMES))
    if len(users) > MAX_NAMES:
        shown += f" e mais {len(users) - MAX_NAMES}"
    line = timeline_html(log, source) if timeline else ""
    rows = [("Senhas erradas", str(len(source.events))), ("Usuários tentados", shown)]
    if not line:
        rows += [("Primeira", escape(when(log, source.events[0][0]))),
                 ("Última", escape(when(log, source.events[-1][0])))]
    facts = "".join(f"<dt>{label}</dt><dd>{value}</dd>" for label, value in rows)
    return (f'<section class="source"><h{level}>{_id(source.ip)}</h{level}>'
            f"<p>{escape(source.reason)}</p>{line}<dl>{facts}</dl></section>")


def next_steps(result):
    if result.known_only:
        return ("Confirme com o responsável pelo endereço conhecido que a atividade era dele.",
                "Ajuste a credencial ou o agendamento que está errando a senha.")
    return ACTIONS[result.kind]


def card_html(result, sentence, eyebrow="", extra=""):
    """The verdict card of the report and of the page's main example."""
    warnings = "".join(f'<p class="warning">{escape(w)}</p>' for w in result.warnings)
    return (f'<section class="card {result.kind}" aria-labelledby="veredito">{eyebrow}'
            f'<h2 id="veredito" class="verdict-title">{result.label}</h2>'
            f'<p class="sentence">{escape(sentence)}</p>{warnings}{extra}</section>')


def evidence_html(result, level, timelines=True):
    """What was seen and how much of the file was understood. `level` is the heading level."""
    log = result.log
    out = []
    if result.sources:
        out.append(f"<h{level}>O que foi visto, por endereço de origem</h{level}>")
        out += [_source_html(log, s, level + 1, timelines) for s in result.sources[:MAX_SOURCES]]
        if len(result.sources) > MAX_SOURCES:
            out.append(f"<p>Mais {len(result.sources) - MAX_SOURCES} endereços não listados, "
                       "todos de prioridade igual ou menor que os acima.</p>")

    if log.accepted:
        logins = Counter((ip, user) for _, ip, user in log.accepted)
        # Addresses that also failed come first: they are the ones to check.
        order = sorted(logins, key=lambda k: (k[0] not in log.failures, k))
        items = [f"<li>{_id(user)}, de {_id(ip)}: {plural(logins[ip, user], 'login', 'logins')}</li>"
                 for ip, user in order[:MAX_NAMES]]
        if len(order) > MAX_NAMES:
            items.append(f"<li>e mais {len(order) - MAX_NAMES} combinações de usuário e endereço</li>")
        out.append(f"<h{level}>Logins aceitos</h{level}><p>Confira se você reconhece cada um. "
                   f"Aparecer aqui não quer dizer que há problema.</p><ul>{''.join(items)}</ul>")

    not_sshd = log.lines - log.understood - len(log.unread)
    out.append(f"<h{level}>Quanto do arquivo foi entendido</h{level}>" + _items((
        f"Linhas lidas: {log.lines}",
        f"Linhas de login SSH entendidas: {log.understood}",
        f"Linhas do sshd vistas, mas não avaliadas: {len(log.unread)}",
        f"Outras linhas (não são do sshd ou têm formato desconhecido): {not_sshd}",
    )))
    if log.unread:
        invalid = sum(m.startswith("Invalid user ") for m in log.unread)
        out.append(f"<details><summary>Exemplos de linhas não avaliadas ({invalid} são “Invalid user”)</summary>"
                   + _items(name(m) for m in log.unread[:5]) + "</details>")
    return "\n".join(out)


# Colours and type scale shared by the report and the public page. The code font
# is only for times, commands, addresses and user names.
BASE_CSS = """
:root { color-scheme: light dark;
  --bg: #FFFFFF; --box: #F0F3F5; --text: #16202A; --soft: #4A5763; --border: #74818D;
  --action: #0B5A7A; --bad: #A61B1B; --try: #7A4B00; --on-action: #FFFFFF; --hover: #08445D; --active: #062F40;
  --sans: system-ui, sans-serif; --mono: ui-monospace, monospace; }
@media screen and (prefers-color-scheme: dark) { :root {
  --bg: #14191E; --box: #1E252C; --text: #E6EAED; --soft: #AAB4BD; --border: #75828E;
  --action: #7CC4E0; --bad: #FF9C92; --try: #EDB95E; --on-action: #14191E; --hover: #A5D8EC; --active: #C5E7F4; } }
* { box-sizing: border-box; margin: 0; padding: 0; }
html { -webkit-text-size-adjust: 100%; text-size-adjust: 100%; }
body { background: var(--bg); color: var(--text); font: 1rem/1.5 var(--sans); overflow-wrap: break-word; }
h1, h2, h3, h4, h5 { font-weight: 700; text-wrap: balance; }
h1 { font-size: 1.75rem; line-height: 1.2; letter-spacing: -.02em; }
h2 { font-size: 1.25rem; line-height: 1.3; }
h3, h4, h5 { font-size: 1rem; line-height: 1.4; }
p, li, dd { text-wrap: pretty; }
time, code, .id { font-family: var(--mono); font-weight: 600; font-variant-ligatures: none; }
.id { overflow-wrap: anywhere; }
a { color: var(--action); text-underline-offset: .2em; }
:focus-visible { outline: 3px solid var(--action); outline-offset: 2px; }
ul, ol { padding-left: 1.5rem; }
.soft { color: var(--soft); font-size: .875rem; }
.warning { color: var(--bad); font-weight: 700; }

.compromise { --tone: var(--bad); }
.attempt { --tone: var(--try); }
.below, .unreadable { --tone: var(--soft); }
.card { --mark-bg: var(--box); background: var(--box); border-radius: 8px; border-top: 4px solid var(--tone);
  padding: 1.5rem .75rem 1rem; display: flex; flex-direction: column; gap: 1rem; min-width: 0; }
.verdict-title { color: var(--tone); text-transform: uppercase; font-size: 1.75rem; line-height: 1.2; letter-spacing: 0; }
.sentence { font-size: 1.25rem; line-height: 1.4; }
.todo { border-top: 1px solid var(--border); padding-top: 1rem; display: flex; flex-direction: column; gap: .5rem; }

/* Timeline: time, rail, what happened. The rail and the marks are borders. */
.timeline { list-style: none; padding-left: 0; font-variant-numeric: tabular-nums; }
.timeline li { display: grid; grid-template-columns: 5.25rem minmax(0, 1fr); column-gap: 1.5rem; position: relative; margin: 0; padding-block: .5rem; align-items: baseline; }
.timeline li::before { content: ""; position: absolute; left: 5.875rem; top: 0; bottom: 0; border-left: 2px solid var(--border); }
.timeline li:first-child::before { top: 1.25rem; }
.timeline li:last-child::before { bottom: auto; height: 1.25rem; }
.timeline li::after { content: ""; position: absolute; left: calc(5.875rem - 5px); top: 1rem; width: 12px; height: 12px; box-sizing: border-box;
  border: 2px solid var(--soft); border-radius: 50%; background: var(--mark-bg, var(--bg)); }
.timeline li.limit::after { border: 6px solid var(--try); }
.timeline li.login::after { left: calc(5.875rem - 6px); top: .95rem; width: 14px; height: 14px; border-radius: 0; border: 7px solid var(--bad); }
.timeline small { display: block; font-size: .875rem; }
.timeline .limit { color: var(--try); }
.timeline .login { color: var(--bad); }
.timeline .login span { font-weight: 700; }

.source { border-top: 1px solid var(--border); padding-top: 1rem; display: flex; flex-direction: column; gap: .5rem; }
dl { display: grid; grid-template-columns: minmax(0, 8rem) minmax(0, 1fr); gap: .25rem .5rem; }
dt { color: var(--soft); }
summary { min-height: 2.75rem; padding-block: .625rem; color: var(--action); cursor: pointer; }
summary:hover { color: var(--hover); }
"""

REPORT_CSS = BASE_CSS + """
main { max-width: 46rem; margin: 0 auto; padding: 1.5rem 1rem 3rem; display: flex; flex-direction: column; gap: 1rem; }
main > h1 { font-size: 1.25rem; }
main > h2 { margin-top: 1.5rem; }
li { margin-bottom: .25rem; }
.example { border: 1px dashed var(--border); padding: .5rem .75rem; }
footer { border-top: 1px solid var(--border); padding-top: 1rem; margin-top: 1.5rem; }
@media (min-width: 40rem) { .card { padding-inline: 1.5rem; } main { padding-inline: 3rem; } }
@media print {
  body { font-size: 11pt; }
  li, .todo { break-inside: avoid; }
  h2, h3 { break-after: avoid; }
  details::details-content { content-visibility: visible; display: block; }
}
"""

FONTS = (("Public Sans", 400, "public-sans-400"), ("Public Sans", 700, "public-sans-700"),
         ("JB Mono", 600, "jetbrains-mono-600"))

SITE_CSS = "".join(
    f'@font-face {{ font-family: "{family}"; font-weight: {weight}; font-display: swap; '
    f'src: url(fonts/{file}.woff2) format("woff2"); }}\n' for family, weight, file in FONTS
) + BASE_CSS + """
:root { --sans: "Public Sans", system-ui, sans-serif; --mono: "JB Mono", ui-monospace, monospace; }
body { font-synthesis: none; }
.wrap { max-width: 70rem; margin: 0 auto; padding-inline: 1rem; }
main.wrap { padding-block: 1.5rem 3rem; display: flex; flex-direction: column; gap: 3rem; }
h1 span { display: block; }
p, .detail li { max-width: 36rem; }
.first { display: flex; flex-direction: column; gap: 3rem; }
.hero, .actions { display: flex; flex-direction: column; gap: 1rem; align-items: flex-start; }
.lead { font-size: 1.25rem; line-height: 1.45; color: var(--soft); max-width: 32rem; }
.actions { gap: .5rem; margin-top: .5rem; }
.button { display: inline-flex; align-items: center; min-height: 3rem; padding: .5rem 1.5rem; border-radius: 4px;
  background: var(--action); color: var(--on-action); text-decoration: none; font-weight: 700; }
.button:hover { background: var(--hover); }
.button:active { background: var(--active); }
.aside { display: flex; flex-wrap: wrap; align-items: center; column-gap: 1rem; }
.quiet { display: inline-flex; align-items: center; min-height: 2.75rem; font-size: 1rem; }
.quiet:hover { color: var(--hover); }
.who { display: flex; flex-wrap: wrap; column-gap: 1.5rem; row-gap: .25rem; font-size: .875rem; }
.who div { display: flex; gap: .5rem; min-width: 0; }
.card > .soft { margin-bottom: -.75rem; }
.card > details { margin-block: -.5rem; }

.others { display: flex; flex-direction: column; gap: 1rem; }
.rows { list-style: none; padding-left: 0; }
.row { border-top: 1px solid var(--border); padding-block: 1rem .5rem; display: grid; grid-template-columns: minmax(0, 1fr); gap: .5rem; }
.row-head { border-left: 4px solid var(--tone); padding-left: .5rem; align-self: start; }
.label { color: var(--tone); font-size: .875rem; font-weight: 700; }
.detail { display: flex; flex-direction: column; gap: .5rem; padding-block: .5rem 1rem; font-size: .875rem; overflow-wrap: anywhere; }
.detail h3, .detail h4, .detail h5 { font-size: .875rem; margin-top: .5rem; }
pre { background: var(--box); border-radius: 8px; padding: 1rem; font: inherit; font-size: .875rem; line-height: 1.7;
  white-space: pre-wrap; overflow-wrap: anywhere; }
.card pre { background: var(--bg); }
code { font-size: .875em; }
pre code { display: block; font-size: 1em; padding-left: 2ch; text-indent: -2ch; }
.run, .limits { display: flex; flex-direction: column; gap: 1rem; min-width: 0; }
.limits { border-top: 1px solid var(--border); padding-top: 1.5rem; gap: .5rem; }
footer.wrap { padding-bottom: 3rem; color: var(--soft); font-size: .875rem; }
footer p { border-top: 1px solid var(--border); padding-top: 1rem; max-width: none; }

@media (min-width: 40rem) {
  .wrap { padding-inline: 3rem; }
  .card { padding-inline: 1.5rem; }
  .row { grid-template-columns: 22rem minmax(0, 1fr); column-gap: 3rem; }
}
@media (min-width: 60rem) {
  main.wrap { padding-block: 3rem 4.5rem; gap: 4.5rem; }
  h1 { font-size: 2.5rem; line-height: 1.15; }
  /* The text column is centred on the card, so the space is shared above and below. */
  .first { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 30rem); column-gap: 4.5rem; align-items: center; }
  .first:has(details[open]) { align-items: start; }
  .hero { gap: 1.5rem; }
  .run, .limits { display: grid; grid-template-columns: 22rem minmax(0, 1fr); column-gap: 3rem; align-items: start; }
  .run > *, .limits > * { grid-column: 2; }
  .run > h2 { grid-column: 1; grid-row: 1 / span 4; }
  .limits > h2 { grid-column: 1; grid-row: 1 / span 2; }
}
@media print {
  body { font-size: 11pt; }
  .button { display: none; }
  main.wrap, .first, .run, .limits { display: block; }
  main.wrap > *, .first > * { margin-bottom: 24px; }
  details::details-content { content-visibility: visible; display: block; }
  li, .todo, pre { break-inside: avoid; }
  h2, h3 { break-after: avoid; }
}
"""


def page(title, body, css=REPORT_CSS, font_src="", description=""):
    digest = base64.b64encode(hashlib.sha256(css.encode("utf-8")).digest()).decode("ascii")
    policy = f"default-src 'none'; style-src 'sha256-{digest}'; {font_src}base-uri 'none'; form-action 'none'"
    if description:
        description = f'\n<meta name="description" content="{escape(description)}">'
    return f"""<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{policy}">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">{description}
<title>{escape(title)}</title>
<style>{css}</style>
</head>
<body>
{body}
</body>
</html>
"""


def report_page(result, source_name, example=False):
    banner = ('<p class="example">Este relatório usa <strong>dados de exemplo inventados</strong> '
              "(endereços reservados para documentação). Não descreve o seu servidor.</p>") if example else ""
    todo = f'<div class="todo"><h3>O que fazer agora</h3>{_items(next_steps(result), "ol")}</div>'
    return page("Relatório de triagem do SSH", "\n".join((
        "<main>",
        "<h1>Relatório de triagem do SSH</h1>",
        f'<p class="soft">Arquivo: {escape(name(source_name))}</p>',
        banner,
        card_html(result, result.headline, extra=todo),
        evidence_html(result, 2),
        "<h2>Limites desta análise</h2>",
        _items(LIMITS),
        f'<footer class="soft"><p>Gerado por <a href="{REPO_URL}">blue-team-soc-lab</a>. '
        "Este relatório contém endereços e nomes de usuário: cuide para quem o envia.</p></footer>",
        "</main>",
    )))


def read_log(path):
    """Return the lines of a text log, or raise ValueError with a message for the user."""
    try:
        data = Path(path).read_bytes()
    except FileNotFoundError:
        raise ValueError(f"arquivo não encontrado: {path}") from None
    except OSError as error:
        raise ValueError(f"não foi possível ler {path}: {error.strerror}") from None
    if not data.strip():
        raise ValueError(f"o arquivo está vazio: {path}")
    if data.startswith(b"\x1f\x8b"):
        raise ValueError("o arquivo está compactado (gzip). Descompacte antes, por exemplo com zcat.")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):  # Windows PowerShell redirection
        text = data.decode("utf-16", errors="replace")
    else:
        text = data.decode("utf-8-sig", errors="replace")
    if "\x00" in text:
        raise ValueError("o arquivo é binário, não um log de texto.")
    return demo.split_lines(text)


def main_sentence(result):
    source = result.sources[0]
    if result.kind == COMPROMISED:
        gap = int((source.login[0] - source.events[-1][0]).total_seconds())
        if gap > 0:
            return (f"Um login foi aceito {plural(gap, 'segundo', 'segundos')} após a última senha errada. "
                    "O log não prova quem entrou.")
    return result.headline


def case_sentence(result):
    """A shorter sentence for the page. Anything it does not cover keeps the report's headline."""
    if len(result.sources) != 1:
        return result.headline
    source = result.sources[0]
    failures = plural(len(source.events), "senha errada", "senhas erradas")
    if source.verdict == demo.KNOWN_SOURCE:
        return f"{failures} de um endereço marcado como conhecido. Passou do limite: confirme com o responsável."
    if source.verdict == demo.ATTEMPT and not any(ip == source.ip for _, ip, _ in result.log.accepted):
        return f"{failures} de um só endereço. O log não mostra login aceito dele."
    if source.typo:
        return f"{failures}, abaixo do limite, e depois um login. Provável erro de digitação."
    return result.headline


def _command(file_name, known):
    command = f"python3 scripts/report.py evidence/{file_name}"
    if known:
        command += f" --known {','.join(known)}"
    return f"<pre><code>{escape(command)}</code></pre>"


def _main_case(file_name, known):
    result = analyze(read_log(ROOT / "evidence" / file_name), known)
    source = result.sources[0]
    first, *others = next_steps(result)
    rest = "".join(f"<li>{escape(t)}</li>" for t in others)
    extra = (
        f'<dl class="who"><div><dt>Endereço</dt><dd>{_id(source.ip)}</dd></div>'
        f'<div><dt>Usuário</dt><dd>{_id(source.login[2])}</dd></div></dl>\n'
        f"{timeline_html(result.log, source, day=False)}\n"
        f'<div class="todo"><h3>O que fazer agora</h3><p>{escape(first)}</p></div>\n'
        "<details><summary>Ver os outros passos e o relatório</summary>\n"
        f'<div class="detail"><h3>Depois disso</h3><ol start="2">{rest}</ol>\n'
        f"{evidence_html(result, 3, timelines=False)}\n"
        f"<p>Comando que gera este relatório:</p>{_command(file_name, known)}</div></details>"
    )
    return card_html(result, main_sentence(result), '<p class="soft">Exemplo inventado</p>', extra)


def _case_row(file_name, known, title):
    result = analyze(read_log(ROOT / "evidence" / file_name), known)
    warnings = "".join(f'<p class="warning">{escape(w)}</p>' for w in result.warnings)
    # Each label must make sense alone: a screen reader can list them out of context.
    which = "do scanner" if result.known_only else {ATTEMPTED: "da tentativa", BELOW: "do erro"}.get(result.kind, "do caso")
    return (f'<li class="row {result.kind}">\n'
            f'<div class="row-head"><h3>{escape(title)}</h3><p class="label">{result.label}</p></div>\n'
            f"<div><p>{escape(case_sentence(result))}</p>{warnings}\n"
            f"<details><summary>Ver detalhes {which}</summary>\n"
            f'<div class="detail">{_command(file_name, known)}\n'
            f"<h4>O que fazer agora</h4>{_items(next_steps(result), 'ol')}\n"
            f"{evidence_html(result, 4)}</div></details></div>\n</li>")


def site():
    """The public page. Built only from the repo's example logs, with no date."""
    (main_file, main_known, _), *others = EXAMPLES
    body = f"""<main class="wrap">
<div class="first">
<div class="hero">
<h1>Alguém tentou entrar no seu servidor? <span>E conseguiu?</span></h1>
<p class="lead">Entregue o log de SSH (registro de acessos). Receba em português o que aconteceu e o que fazer agora.</p>
<div class="actions">
<a class="button" href="#rodar">Rodar no meu computador</a>
<p class="aside"><a class="quiet" href="{REPO_URL}">Ver o código</a>
<span class="soft">A ferramenta roda no seu computador e não envia o log.</span></p>
</div>
</div>
{_main_case(main_file, main_known)}
</div>
<section class="run" id="rodar" aria-labelledby="rodar-t">
<h2 id="rodar-t">Rode com três comandos</h2>
<p>Precisa de Git e Python 3.10 ou mais novo. No Windows, use <code>py</code> no lugar de <code>python3</code>.</p>
<pre><code>git clone {REPO_URL}.git</code><code>cd blue-team-soc-lab</code><code>python3 scripts/report.py</code></pre>
<p>Abra report.html no navegador.</p>
<details><summary>Usar meu próprio log</summary>
<div class="detail">
<p>No servidor Linux:</p>
<pre><code>sudo journalctl -t sshd -t sshd-session -o short-iso &gt; ssh.log</code><code>python3 scripts/report.py ssh.log</code></pre>
<p>Se o servidor grava em arquivo, use uma cópia de /var/log/auth.log (Debian, Ubuntu) ou
/var/log/secure (Fedora, RHEL). O log tem endereços e nomes de usuário: analise no seu computador
e não o envie a ninguém sem autorização.</p>
</div></details>
</section>
<section class="others" aria-labelledby="outros-t">
<h2 id="outros-t">Outros três casos, também inventados</h2>
<ul class="rows">
{chr(10).join(_case_row(*example) for example in others)}
</ul>
</section>
<section class="limits" aria-labelledby="limites-t">
<h2 id="limites-t">Limites</h2>
<p>Não é um SIEM e não bloqueia nada; Wazuh e fail2ban já detectam e bloqueiam. Um ataque lento, ou um login
vindo de outro endereço, pode passar sem alerta.</p>
<details><summary>Ver todos os limites</summary>
<div class="detail">{_items(LIMITS)}</div></details>
</section>
</main>
<footer class="wrap">
<p>Projeto de estudo de um estudante de Engenharia de Computação. O relatório e esta página foram feitos com ajuda de IA.</p>
</footer>"""
    return page("Alguém entrou no seu servidor? Triagem de log SSH", body, SITE_CSS, "font-src 'self'; ",
                "Analise o log de SSH no seu computador e receba, em português, o que aconteceu e o que fazer agora.")


def write(path, text):
    Path(path).write_text(text, encoding="utf-8", newline="\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Relatório em português a partir de um log de SSH.")
    parser.add_argument("log", nargs="?", help="arquivo de log (sem ele, usa um exemplo inventado)")
    parser.add_argument("--known", default="", metavar="IP,IP", help="endereços já confirmados com o dono")
    parser.add_argument("-o", "--output", help="arquivo HTML de saída (padrão: report.html)")
    parser.add_argument("--site", action="store_true", help="recria docs/index.html")
    args = parser.parse_args(argv)
    if args.site and (args.log or args.known):
        parser.error("--site não aceita log nem --known")

    source = Path(args.log) if args.log else SAMPLE
    output = Path(args.output) if args.output else (ROOT / "docs" / "index.html" if args.site else Path("report.html"))
    try:
        known = tuple(ip.strip() for ip in args.known.split(",") if ip.strip())
        for ip in known:
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                raise ValueError(f"--known tem um endereço inválido: {ip}") from None
        if args.site:
            text, result = site(), None
        else:
            result = analyze(read_log(source), known)
            if output.exists() and output.samefile(source):
                raise ValueError("a saída é o próprio log; escolha outro nome em -o.")
            text = report_page(result, source.name, example=not args.log)
        try:
            write(output, text)
        except OSError as error:
            raise ValueError(f"não foi possível gravar {output}: {error.strerror}") from None
    except ValueError as error:
        print(f"Erro: {demo.clean(str(error))}", file=sys.stderr)
        return 2

    if result:
        if not args.log:
            print("Usando um log de EXEMPLO com dados inventados.")
        print(f"{result.label}: {result.headline}")
        for warning in result.warnings:
            print(f"Aviso: {warning}")
    print(f"Arquivo gravado: {output.resolve()}")
    return 1 if result and result.kind == UNREADABLE else 0


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="replace")  # names a Windows console cannot encode
    sys.exit(main())
