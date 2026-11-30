"""Regras sobre o tráfego: IPs de listas de ameaças e varredura do site."""

from __future__ import annotations

import ipaddress

import pandas as pd

from sentinela.config import Limites
from sentinela.regras.base import Tecnica, alerta, duracao, lista_curta, rajadas

VARREDURA = Tecnica("T1595.003", "Active Scanning: Wordlist Scanning")


def ip_suspeito(auth: pd.DataFrame, web: pd.DataFrame, redes: list) -> list[dict]:
    """Qualquer contato de um IP que está na lista de IPs suspeitos."""
    if not redes:
        return []

    def na_lista(ip: str) -> bool:
        endereco = ipaddress.ip_address(ip)
        return any(endereco in rede for rede in redes)

    ips = set(auth["ip"]) | set(web["ip"])
    alertas = []
    for ip in sorted(ip for ip in ips if na_lista(ip)):
        ssh, http = auth[auth["ip"] == ip], web[web["ip"] == ip]
        momentos = pd.concat([ssh["momento"], http["momento"]])
        entrou = ssh[ssh["resultado"] == "sucesso"]
        partes = []
        if len(http):
            partes.append(f"{len(http)} acessos ao site")
        if len(ssh):
            partes.append(f"{len(ssh) - len(entrou)} tentativas de login SSH")
        if len(entrou):
            partes.append(f"{len(entrou)} login(s) com sucesso como {lista_curta(sorted(entrou['usuario'].unique()))}")
        origem = "ssh" if len(ssh) and not len(http) else ("web" if len(http) and not len(ssh) else "ssh+web")
        alertas.append(alerta(
            "IP suspeito", "alta" if len(entrou) else "média", momentos.min(), momentos.max(), origem, ip,
            ", ".join(sorted(entrou["usuario"].unique())), len(momentos),
            "IP presente na lista de ameaças: " + ", ".join(partes) + ".",
            None,
        ))
    return alertas


def varredura_web(web: pd.DataFrame, lim: Limites) -> list[dict]:
    """Muitas páginas inexistentes (404) ou caminhos sensíveis em sequência.

    É o padrão de ferramentas que testam uma lista de endereços comuns
    (/.env, /wp-admin, /backup.zip...) atrás de algo esquecido no servidor.
    Severidade alta se algum caminho sensível respondeu 200 (foi encontrado).
    """
    if web.empty:
        return []
    prefixos = tuple(c.lower() for c in lim.caminhos_sensiveis)
    caminho = web["caminho"].str.split("?").str[0].str.lower()
    marcado = web.assign(sensivel=caminho.str.startswith(prefixos), nao_encontrado=web["status"].eq(404))

    alertas = []
    for (ip, _), grupo in rajadas(marcado, lim.varredura_pausa_s).groupby(["ip", "rajada"]):
        n404, sensiveis = int(grupo["nao_encontrado"].sum()), int(grupo["sensivel"].sum())
        if n404 < lim.varredura_404 and sensiveis < lim.varredura_sensiveis:
            continue
        expostos = sorted(grupo.loc[grupo["sensivel"] & grupo["status"].eq(200), "caminho"].unique())
        inicio, fim = grupo["momento"].min(), grupo["momento"].max()
        texto = (f"{len(grupo)} requisições em {duracao(inicio, fim)}, {n404} páginas inexistentes e "
                 f"{sensiveis} caminhos sensíveis testados.")
        if expostos:
            texto += f" Respondeu 200 em: {lista_curta(expostos)}. Verifique se o arquivo está exposto."
        alertas.append(alerta(
            "Varredura web", "alta" if expostos else "média", inicio, fim, "web", ip, "", len(grupo), texto,
            VARREDURA,
        ))
    return alertas
