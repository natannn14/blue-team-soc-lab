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
        login = None  # not something the headline should ask to review
    else:
        reason = f"{failures} e {accepted}. Abaixo do limite, mas confirme esse login com a pessoa dona da conta."
    return Source(ip, verdict, events, reason, login)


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


def _source_html(log, source):
    users = Counter(user for _, user in source.events)
    shown = ", ".join(name(user) for user, _ in users.most_common(MAX_NAMES))
    if len(users) > MAX_NAMES:
        shown += f" e mais {len(users) - MAX_NAMES}"
    rows = (
        ("Senhas erradas", str(len(source.events))),
        ("Usuários tentados", shown),
        ("Primeira", when(log, source.events[0][0])),
        ("Última", when(log, source.events[-1][0])),
    )
    facts = "".join(f"<dt>{label}</dt><dd>{escape(value)}</dd>" for label, value in rows)
    return (f'<section class="source"><h4>{escape(name(source.ip))}</h4>'
            f"<p>{escape(source.reason)}</p><dl>{facts}</dl></section>")


def verdict_html(result):
    out = [f'<div class="verdict {result.kind}"><p class="label">{result.label}</p>'
           f'<p class="answer">{escape(result.headline)}</p></div>']
    out += [f'<p class="warning">{escape(w)}</p>' for w in result.warnings]
    return "\n".join(out)


def details_html(result):
    """Everything below the verdict. Used by the report and the page."""
    log, kind = result.log, result.kind
    out = []

    actions = ACTIONS[kind]
    if result.known_only:
        actions = ("Confirme com o responsável pelo endereço conhecido que a atividade era dele.",
                   "Ajuste a credencial ou o agendamento que está errando a senha.")
    out.append("<h3>O que fazer agora</h3>" + _items(actions, "ol"))

    if result.sources:
        out.append("<h3>O que foi visto, por endereço de origem</h3>")
        out += [_source_html(log, s) for s in result.sources[:MAX_SOURCES]]
        if len(result.sources) > MAX_SOURCES:
            out.append(f"<p>Mais {len(result.sources) - MAX_SOURCES} endereços não listados, "
                       "todos de prioridade igual ou menor que os acima.</p>")

    if log.accepted:
        logins = Counter((ip, user) for _, ip, user in log.accepted)
        # Addresses that also failed come first: they are the ones to check.
        order = sorted(logins, key=lambda k: (k[0] not in log.failures, k))
        texts = [f"{name(user)}, de {name(ip)}: {plural(logins[ip, user], 'login', 'logins')}"
                 for ip, user in order[:MAX_NAMES]]
        if len(order) > MAX_NAMES:
            texts.append(f"e mais {len(order) - MAX_NAMES} combinações de usuário e endereço")
        out.append("<h3>Logins aceitos</h3><p>Confira se você reconhece cada um. Aparecer aqui não quer dizer que há problema.</p>"
                   + _items(texts))

    not_sshd = log.lines - log.understood - len(log.unread)
    out.append("<h3>Quanto do arquivo foi entendido</h3>" + _items((
        f"Linhas lidas: {log.lines}",
        f"Linhas de login SSH entendidas: {log.understood}",
        f"Linhas do sshd vistas, mas não avaliadas: {len(log.unread)}",
        f"Outras linhas (não são do sshd ou têm formato desconhecido): {not_sshd}",
    )))
    if log.unread:
        invalid = sum(m.startswith("Invalid user ") for m in log.unread)
        out.append(f"<details><summary>Exemplos de linhas não avaliadas ({invalid} são “Invalid user”)</summary>"
                   + _items(name(m) for m in log.unread[:5]) + "</details>")
    out.append("<h3>Limites desta análise</h3>" + _items(LIMITS))
    return "\n".join(out)


CSS = """
:root { color-scheme: light dark; --bg: #fbfaf7; --fg: #1d1d1b; --soft: #55534d; --line: #d5d2c8;
  --box: #f1efe8; --link: #1f4e79; --bad: #a3231b; --warn: #855400; --calm: #1f4e79; --none: #55534d; }
@media (prefers-color-scheme: dark) { :root { --bg: #17181a; --fg: #e8e6e1; --soft: #b4b1a9; --line: #3d3e41;
  --box: #212326; --link: #9cc7f0; --bad: #ff9d94; --warn: #f0bd66; --calm: #9cc7f0; --none: #b4b1a9; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--fg); font: 1rem/1.55 system-ui, sans-serif;
  overflow-wrap: anywhere; }
main { max-width: 44rem; margin: 0 auto; padding: 1.25rem 1rem 3rem; }
h1, h2 { font-family: Georgia, "Times New Roman", serif; line-height: 1.25; }
h1 { font-size: 1.7rem; }
h2 { font-size: 1.35rem; margin-top: 2.5rem; border-bottom: 1px solid var(--line); }
h3 { font-size: 1.1rem; margin-top: 1.75rem; }
h4, h5 { font-size: 1rem; margin: 1.25rem 0 0; }
.source > h4, .source > h5 { margin: 0; font-family: ui-monospace, monospace; }
a { color: var(--link); }
ul, ol { padding-left: 1.25rem; }
li { margin-bottom: .35rem; }
pre { background: var(--box); padding: .75rem; white-space: pre-wrap; }
.note { color: var(--soft); }
.example { border: 1px dashed var(--line); padding: .5rem .75rem; }
.verdict { border-left: .4rem solid var(--none); background: var(--box); padding: .75rem 1rem; }
.verdict p { margin: .25rem 0; }
.label { font-weight: 700; color: var(--none); }
.answer { font-size: 1.15rem; }
.compromise { border-color: var(--bad); } .compromise .label { color: var(--bad); }
.attempt { border-color: var(--warn); } .attempt .label { color: var(--warn); }
.below { border-color: var(--calm); } .below .label { color: var(--calm); }
.warning { color: var(--bad); font-weight: 700; }
.source { border-top: 1px solid var(--line); padding: .75rem 0; }
.source p { margin: .35rem 0; }
dl { display: grid; grid-template-columns: minmax(6rem, 10rem) 1fr; gap: .15rem .75rem; margin: 0; }
dt { color: var(--soft); } dd { margin: 0; }
details { margin: .75rem 0; }
summary { cursor: pointer; padding: .35rem 0; }
"""


def page(title, body):
    digest = base64.b64encode(hashlib.sha256(CSS.encode("utf-8")).digest()).decode("ascii")
    policy = f"default-src 'none'; style-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'"
    return f"""<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{policy}">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)}</title>
<style>{CSS}</style>
</head>
<body>
<main>
{body}
</main>
</body>
</html>
"""


def report_page(result, source_name, example=False):
    banner = ('<p class="example">Este relatório usa <strong>dados de exemplo inventados</strong> '
              "(endereços reservados para documentação). Não descreve o seu servidor.</p>") if example else ""
    return page("Relatório de triagem do SSH", "\n".join((
        "<h1>Relatório de triagem do SSH</h1>",
        f'<p class="note">Arquivo: {escape(name(source_name))}</p>',
        banner,
        verdict_html(result),
        details_html(result),
        f'<p class="note">Gerado por <a href="{REPO_URL}">blue-team-soc-lab</a>. '
        "Este relatório contém endereços e nomes de usuário: cuide para quem o envia.</p>",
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


def example_html(file_name, known, title):
    result = analyze(read_log(ROOT / "evidence" / file_name), known)
    command = f"python3 scripts/report.py evidence/{file_name}"
    if known:
        command += f" --known {','.join(known)}"
    return (f"<h3>{escape(title)}</h3>\n{verdict_html(result)}\n"
            f'<details><summary>Ver o relatório completo (dados inventados)</summary>\n'
            f"<pre>{escape(command)}</pre>\n{details_html(result).replace('h4>', 'h5>').replace('h3>', 'h4>')}\n</details>")


def site():
    """The public page. Built only from the repo's example logs, with no date."""
    body = f"""<h1>Relatório de triagem do SSH: alguém tentou entrar no seu servidor, e conseguiu?</h1>
<p>Você entrega um log de SSH e recebe, em português simples, o que foi visto, o veredito e o que fazer agora.</p>
<p><a href="{REPO_URL}">Código no GitHub</a></p>
<h2>Exemplos</h2>
<p>Os quatro relatórios abaixo vêm de logs de exemplo <strong>inventados</strong>, com endereços reservados
para documentação. Nenhum é de um cliente ou de um incidente real.</p>
{chr(10).join(example_html(*example) for example in EXAMPLES)}
<h2>Para quem é</h2>
<ul>
<li>Quem cuida de poucos servidores Linux e não tem uma equipe de segurança.</li>
<li>Analista júnior aprendendo triagem de alertas.</li>
</ul>
<p>Wazuh e fail2ban já detectam e bloqueiam força bruta, e fazem isso em tempo real. Esta ferramenta não
os substitui: ela só explica a triagem, em especial a pergunta “o invasor entrou?”. Não é um SIEM.</p>
<h2>Como rodar em 5 minutos</h2>
<p>Precisa de Git e Python 3.10 ou mais novo. Nada para instalar além disso. No Windows, use <code>py</code>
no lugar de <code>python3</code>.</p>
<pre>git clone {REPO_URL}.git
cd blue-team-soc-lab
python3 scripts/report.py</pre>
<p>Abra o arquivo <code>report.html</code> no navegador. Para usar o seu log, no servidor Linux:</p>
<pre>sudo journalctl -t sshd -t sshd-session -o short-iso &gt; ssh.log
python3 scripts/report.py ssh.log</pre>
<p>Se o servidor grava em arquivo, use uma cópia de <code>/var/log/auth.log</code> (Debian, Ubuntu) ou
<code>/var/log/secure</code> (Fedora, RHEL). O log tem endereços e nomes de usuário: analise no seu computador
e não o envie a ninguém sem autorização.</p>
<h2>Limites</h2>
{_items(LIMITS)}
<p class="note">Esta página não recebe arquivos: tudo roda no seu computador. Projeto de estudo de um estudante
de Engenharia de Computação; o relatório e esta página foram escritos com ajuda de IA.</p>"""
    return page("Relatório de triagem do SSH", body)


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
