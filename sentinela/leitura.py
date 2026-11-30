"""Etapa 1: lê os logs brutos e transforma em tabelas (DataFrames).

Dois formatos reais são suportados:

auth.log do Linux (SSH), em dois estilos de data:
    Nov 30 03:12:45 srv-web01 sshd[2231]: Failed password for root from 203.0.113.45 port 51234 ssh2
    2026-11-30T03:12:45.123456-03:00 srv-web01 sshd[2231]: Accepted publickey for ana from 10.0.1.12 port 50022 ssh2

access.log do nginx/Apache (formato "combined"):
    203.0.113.9 - - [30/Nov/2026:03:12:45 -0300] "GET /wp-login.php HTTP/1.1" 404 153 "-" "curl/8.0"

Linhas que não interessam (abertura de sessão, desconexão etc.) são
contadas como ignoradas, sem quebrar a leitura.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path

import pandas as pd

MESES = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1
)}

_CABECALHO_SYSLOG = re.compile(
    r"^(?P<mes>[A-Z][a-z]{2})\s+(?P<dia>\d{1,2}) (?P<hora>\d{2}:\d{2}:\d{2}) (?P<host>\S+) sshd\[\d+\]: (?P<msg>.*)$"
)
_CABECALHO_ISO = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:[+-]\d{2}:\d{2}|Z)? (?P<host>\S+) sshd\[\d+\]: (?P<msg>.*)$"
)
_FALHA = re.compile(
    r"^Failed (?P<metodo>password|publickey) for (?P<invalido>invalid user )?(?P<usuario>\S+) "
    r"from (?P<ip>[\da-fA-F.:]+) port \d+"
)
_SUCESSO = re.compile(
    r"^Accepted (?P<metodo>password|publickey|keyboard-interactive/pam) for (?P<usuario>\S+) "
    r"from (?P<ip>[\da-fA-F.:]+) port \d+"
)

_ACCESS = re.compile(
    r'^(?P<ip>[\da-fA-F.:]+) \S+ \S+ \[(?P<data>[^\]]+)\] "(?P<req>[^"]*)" (?P<status>\d{3}) (?P<bytes>\d+|-)'
    r'(?: "(?P<referer>[^"]*)" "(?P<agente>[^"]*)")?'
)

COLUNAS_AUTH = ["momento", "host", "resultado", "usuario", "usuario_existe", "ip", "metodo", "linha"]
COLUNAS_WEB = ["momento", "ip", "metodo", "caminho", "status", "bytes", "agente", "linha"]


def _linhas(fonte: str | Path | Iterable[str]) -> Iterable[str]:
    if isinstance(fonte, Path):
        with fonte.open(encoding="utf-8", errors="replace") as arquivo:
            yield from (linha.rstrip("\n") for linha in arquivo)
    elif isinstance(fonte, str):
        yield from fonte.splitlines()
    else:
        yield from (str(linha).rstrip("\n") for linha in fonte)


def _ip_valido(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def ler_auth(fonte: str | Path | Iterable[str], ano: int | None = None) -> tuple[pd.DataFrame, int]:
    """Lê um auth.log. Devolve (eventos de login, quantidade de linhas ignoradas).

    O formato syslog clássico não tem ano na data; use `ano` para informar
    (padrão: ano atual).
    """
    ano = ano or datetime.now().year
    registros, ignoradas = [], 0

    for linha in _linhas(fonte):
        if not linha.strip():
            continue
        if cab := _CABECALHO_SYSLOG.match(linha):
            mes = MESES.get(cab["mes"])
            if not mes:
                ignoradas += 1
                continue
            momento = datetime.strptime(f"{ano}-{mes:02d}-{int(cab['dia']):02d} {cab['hora']}", "%Y-%m-%d %H:%M:%S")
        elif cab := _CABECALHO_ISO.match(linha):
            momento = datetime.fromisoformat(cab["iso"])
        else:
            ignoradas += 1
            continue

        msg = cab["msg"]
        if m := _FALHA.match(msg):
            resultado, existe = "falha", not m["invalido"]
        elif m := _SUCESSO.match(msg):
            resultado, existe = "sucesso", True
        else:
            ignoradas += 1  # sessão aberta/fechada, desconexão, etc.
            continue

        if not _ip_valido(m["ip"]):
            ignoradas += 1
            continue

        registros.append(
            {
                "momento": momento,
                "host": cab["host"],
                "resultado": resultado,
                "usuario": m["usuario"],
                "usuario_existe": existe,
                "ip": m["ip"],
                "metodo": m["metodo"].split("/")[0],
                "linha": linha,
            }
        )

    eventos = pd.DataFrame(registros, columns=COLUNAS_AUTH)
    eventos["momento"] = pd.to_datetime(eventos["momento"])
    return eventos.sort_values("momento", kind="stable").reset_index(drop=True), ignoradas


def ler_access(fonte: str | Path | Iterable[str]) -> tuple[pd.DataFrame, int]:
    """Lê um access.log no formato combined. Devolve (requisições, linhas ignoradas).

    O horário é convertido para o fuso do próprio log e o fuso é removido,
    para ficar comparável com o auth.log.
    """
    registros, ignoradas = [], 0
    for linha in _linhas(fonte):
        if not linha.strip():
            continue
        m = _ACCESS.match(linha)
        if not m or not _ip_valido(m["ip"]):
            ignoradas += 1
            continue
        try:
            momento = datetime.strptime(m["data"], "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
        except ValueError:
            ignoradas += 1
            continue
        partes = m["req"].split(" ")
        registros.append(
            {
                "momento": momento,
                "ip": m["ip"],
                "metodo": partes[0] if len(partes) == 3 else "",
                "caminho": partes[1] if len(partes) == 3 else m["req"],
                "status": int(m["status"]),
                "bytes": 0 if m["bytes"] == "-" else int(m["bytes"]),
                "agente": m["agente"] or "",
                "linha": linha,
            }
        )

    web = pd.DataFrame(registros, columns=COLUNAS_WEB)
    web["momento"] = pd.to_datetime(web["momento"])
    return web.sort_values("momento", kind="stable").reset_index(drop=True), ignoradas


def ler_lista_ips(fonte: str | Path | Iterable[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Lista de IPs/redes suspeitas, um por linha. Aceita CIDR e comentários com #."""
    redes = []
    for linha in _linhas(fonte):
        texto = linha.split("#", 1)[0].strip()
        if not texto:
            continue
        try:
            redes.append(ipaddress.ip_network(texto, strict=False))
        except ValueError:
            continue
    return redes
