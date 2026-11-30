"""Gera logs SIMULADOS de uma rede pequena, para estudo e testes.

Cenário: 14 dias de uma empresa com ~25 pessoas acessando servidores por SSH
e um site público. Por cima do uso normal, o gerador planta ataques
conhecidos na segunda semana (a primeira serve de período de aprendizado):

    dia 23/11 04:10  patricia entra de madrugada pelo IP de sempre  -> horário incomum
    dia 24/11 02:14  203.0.113.45 tenta senha 60 vezes em root/admin -> força bruta
    dia 25/11 14:00  198.51.100.23 testa 12 usuários, 1 senha cada  -> password spraying
    dia 26/11 03:40  203.0.113.77 erra 25 vezes e ENTRA como bruno  -> sucesso após falhas
                                                                      + horário incomum (IP novo)
    dia 27/11        192.0.2.66, que está na lista de IPs suspeitos -> IP suspeito
    dia 28/11 01:30  198.51.100.200 varre o site atrás de /.env etc. -> varredura web

Todos os IPs de ataque são de faixas reservadas para documentação
(RFC 5737), então nunca apontam para alguém real.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path

from sentinela.config import PASTA_EXEMPLO

INICIO = date(2026, 11, 16)  # segunda-feira
DIAS = 14
HOST_SSH = "srv-app01"

USUARIOS = [
    "ana", "bruno", "carla", "diego", "eduarda", "felipe", "gabriela", "henrique", "isabela",
    "joao", "karina", "lucas", "mariana", "nicolas", "otavio", "patricia", "rafael", "sofia",
    "thiago", "vanessa", "william", "yara", "deploy", "backup", "noc",
]
CAMINHOS_SITE = ["/", "/", "/", "/produtos", "/produtos/123", "/sobre", "/contato", "/blog", "/blog/post-1",
                 "/static/app.js", "/static/estilo.css", "/favicon.ico", "/api/vitrine"]
AGENTES = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Version/18.0 Safari/605.1.15",
]
WORDLIST = [
    "/.env", "/.git/config", "/wp-login.php", "/wp-admin/", "/phpmyadmin/", "/admin", "/admin.php",
    "/backup.zip", "/backup.sql", "/config.php", "/.aws/credentials", "/server-status", "/xmlrpc.php",
    "/shell.php", "/test.php", "/old", "/dev", "/api/v1/users", "/console", "/actuator/health",
    "/.DS_Store", "/db.sql", "/info.php", "/login", "/user", "/cgi-bin/", "/vendor/phpunit", "/.svn",
]


@dataclass
class Perfil:
    usuario: str
    entrada: int  # hora de começo do expediente
    saida: int
    ips: list[str]
    fins_de_semana: bool = False
    noturno: bool = False


def _perfis(r: random.Random) -> list[Perfil]:
    perfis = []
    for i, u in enumerate(USUARIOS):
        ips = [f"10.0.{1 + i % 3}.{20 + i}"]
        if r.random() < 0.3:
            ips.append(f"10.0.9.{100 + i}")  # VPN
        if u == "noc":  # plantão noturno legítimo: o modelo deve aprender e NÃO alertar
            perfis.append(Perfil(u, 22, 6, ips, fins_de_semana=True, noturno=True))
        elif u in ("deploy", "backup"):  # contas de serviço com horário fixo
            hora = 3 if u == "backup" else 12
            perfis.append(Perfil(u, hora, hora + 1, ips, fins_de_semana=True))
        else:
            entrada = r.choice([7, 8, 8, 9, 9, 10])
            perfis.append(Perfil(u, entrada, entrada + 9, ips))
    return perfis


def _syslog(momento: datetime, msg: str, r: random.Random) -> tuple[datetime, str]:
    meses = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    cab = f"{meses[momento.month - 1]} {momento.day:>2} {momento:%H:%M:%S} {HOST_SSH} sshd[{r.randint(1000, 65000)}]:"
    return momento, f"{cab} {msg}"


def _falha(m: datetime, usuario: str, ip: str, r: random.Random, existe: bool = True):
    alvo = usuario if existe else f"invalid user {usuario}"
    return _syslog(m, f"Failed password for {alvo} from {ip} port {r.randint(30000, 65000)} ssh2", r)


def _sucesso(m: datetime, usuario: str, ip: str, r: random.Random, metodo: str = "password"):
    sufixo = " ssh2: ED25519 SHA256:exemplo" if metodo == "publickey" else " ssh2"
    return _syslog(m, f"Accepted {metodo} for {usuario} from {ip} port {r.randint(30000, 65000)}{sufixo}", r)


def _sessao(m: datetime, usuario: str, r: random.Random):
    return _syslog(m + timedelta(seconds=1), f"pam_unix(sshd:session): session opened for user {usuario}(uid=1001) by (uid=0)", r)


def _web(m: datetime, ip: str, metodo: str, caminho: str, status: int, agente: str, r: random.Random):
    tamanho = r.randint(200, 48000) if status == 200 else r.randint(100, 600)
    return m, f'{ip} - - [{m:%d/%b/%Y:%H:%M:%S} -0300] "{metodo} {caminho} HTTP/1.1" {status} {tamanho} "-" "{agente}"'


def gerar(semente: int = 42) -> tuple[list[str], list[str]]:
    """Devolve (linhas do auth.log, linhas do access.log), em ordem cronológica."""
    r = random.Random(semente)
    auth: list[tuple[datetime, str]] = []
    web: list[tuple[datetime, str]] = []
    perfis = _perfis(r)

    # ---------- uso normal ----------
    for d in range(DIAS):
        dia = INICIO + timedelta(days=d)
        fim_de_semana = dia.weekday() >= 5
        for p in perfis:
            if fim_de_semana and not p.fins_de_semana:
                continue
            if r.random() < 0.08:  # férias, folga
                continue
            for _ in range(r.choice([1, 1, 2, 3])):
                if p.noturno:
                    hora = r.choice([22, 23, 0, 1, 2, 3, 4, 5])
                else:
                    hora = r.randint(p.entrada, max(p.entrada, p.saida - 1))
                m = datetime(dia.year, dia.month, dia.day, hora % 24, r.randint(0, 59), r.randint(0, 59))
                ip = r.choice(p.ips)
                if r.random() < 0.1:  # errou a senha uma ou duas vezes
                    for k in range(r.choice([1, 2])):
                        auth.append(_falha(m - timedelta(seconds=20 * (k + 1)), p.usuario, ip, r))
                metodo = "publickey" if p.usuario in ("deploy", "backup") else "password"
                auth.append(_sucesso(m, p.usuario, ip, r, metodo))
                auth.append(_sessao(m, p.usuario, r))

        # ruído de internet: robôs testando root/admin poucas vezes (abaixo dos limites)
        for _ in range(r.randint(15, 30)):
            ip = f"100.{r.randint(64, 127)}.{r.randint(0, 255)}.{r.randint(1, 254)}"
            m = datetime(dia.year, dia.month, dia.day, r.randint(0, 23), r.randint(0, 59), r.randint(0, 59))
            for k in range(r.randint(1, 3)):
                usuario = r.choice(["root", "admin", "test", "ubuntu", "oracle"])
                auth.append(_falha(m + timedelta(seconds=7 * k), usuario, ip, r, existe=usuario == "root"))

        # visitantes do site
        for _ in range(r.randint(300, 450)):
            hora = min(23, max(0, int(r.gauss(15, 4.5))))
            m = datetime(dia.year, dia.month, dia.day, hora, r.randint(0, 59), r.randint(0, 59))
            ip = f"100.{r.randint(64, 127)}.{r.randint(0, 255)}.{r.randint(1, 254)}"
            caminho = r.choice(CAMINHOS_SITE)
            status = 200 if r.random() > 0.03 else 404
            web.append(_web(m, ip, "GET", caminho, status, r.choice(AGENTES), r))

    # ---------- ataques plantados ----------
    def dia_h(d: int, h: int, mi: int, s: int = 0) -> datetime:
        return datetime(2026, 11, d, h, mi, s)

    patricia = next(p for p in perfis if p.usuario == "patricia")
    m = dia_h(23, 4, 10, 33)
    auth += [_sucesso(m, "patricia", patricia.ips[0], r), _sessao(m, "patricia", r)]

    m = dia_h(24, 2, 14, 2)
    for k in range(60):
        usuario = ["root", "admin"][k % 2]
        auth.append(_falha(m + timedelta(seconds=3 * k), usuario, "203.0.113.45", r, existe=usuario == "root"))

    m = dia_h(25, 14, 0, 5)
    alvos = [u for u in USUARIOS if u not in ("noc", "deploy", "backup")][:12]
    for k, usuario in enumerate(alvos):
        auth.append(_falha(m + timedelta(seconds=20 * k), usuario, "198.51.100.23", r))

    m = dia_h(26, 3, 40, 11)
    for k in range(25):
        auth.append(_falha(m + timedelta(seconds=4 * k), "bruno", "203.0.113.77", r))
    m_entrou = m + timedelta(seconds=4 * 25 + 2)
    auth += [_sucesso(m_entrou, "bruno", "203.0.113.77", r), _sessao(m_entrou, "bruno", r)]

    m = dia_h(27, 10, 5, 40)
    for k, caminho in enumerate(["/", "/sobre", "/contato", "/api/vitrine"]):
        web.append(_web(m + timedelta(seconds=30 * k), "192.0.2.66", "GET", caminho, 200, "python-requests/2.32", r))
    auth += [_falha(dia_h(27, 10, 9, 2), "root", "192.0.2.66", r), _falha(dia_h(27, 10, 9, 9), "admin", "192.0.2.66", r, False)]

    m = dia_h(28, 1, 30, 0)
    for k in range(150):
        caminho = WORDLIST[k % len(WORDLIST)] + ("" if k < len(WORDLIST) else f"?v={k}")
        status = 200 if caminho == "/.git/config" else (403 if caminho in ("/.env", "/server-status") else 404)
        web.append(_web(m + timedelta(seconds=k * 1.5), "198.51.100.200", "GET", caminho, status, "Mozilla/5.0 zgrab/0.x", r))

    auth.sort(key=lambda x: x[0])
    web.sort(key=lambda x: x[0])
    return [linha for _, linha in auth], [linha for _, linha in web]


def salvar(pasta: Path = PASTA_EXEMPLO, semente: int = 42) -> tuple[Path, Path]:
    pasta.mkdir(parents=True, exist_ok=True)
    auth, web = gerar(semente)
    caminho_auth, caminho_web = pasta / "auth.log", pasta / "access.log"
    caminho_auth.write_text("\n".join(auth) + "\n", encoding="utf-8")
    caminho_web.write_text("\n".join(web) + "\n", encoding="utf-8")
    return caminho_auth, caminho_web
