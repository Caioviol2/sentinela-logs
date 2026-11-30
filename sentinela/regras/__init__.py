"""Junta todas as regras e devolve uma tabela única de alertas."""

from __future__ import annotations

import pandas as pd

from sentinela.config import Limites
from sentinela.regras.base import COLUNAS_ALERTA, ORDEM_SEVERIDADE, Tecnica
from sentinela.regras.rede import ip_suspeito, varredura_web
from sentinela.regras.ssh import (
    forca_bruta,
    horario_incomum,
    password_spraying,
    perfis_de_usuario,
    sucesso_apos_falhas,
)

# Descrições usadas no painel, na aba "Como funciona"
DESCRICOES = {
    "Login após falhas": "Login que deu certo logo depois de várias senhas erradas do mesmo IP. "
                         "Pode significar que a senha foi descoberta.",
    "Password spraying": "Um IP testando uma ou poucas senhas em muitos usuários diferentes, "
                         "para não ser bloqueado por errar demais numa conta só.",
    "Força bruta": "Muitas senhas erradas do mesmo IP, em sequência, contra poucos usuários.",
    "Horário incomum": "Login de madrugada fora do horário que aquele usuário costuma usar. "
                       "O horário normal de cada um é aprendido nos primeiros dias dos logs.",
    "IP suspeito": "Qualquer contato de um IP que está na lista de IPs suspeitos.",
    "Varredura web": "Muitas páginas inexistentes ou caminhos sensíveis (/.env, /wp-admin...) "
                     "pedidos em sequência, típico de ferramentas automáticas de ataque.",
}


def detectar(auth: pd.DataFrame, web: pd.DataFrame, redes: list, lim: Limites | None = None) -> pd.DataFrame:
    lim = lim or Limites()
    registros: list[dict] = []
    registros += sucesso_apos_falhas(auth, lim)
    registros += password_spraying(auth, lim)
    registros += forca_bruta(auth, lim)
    registros += horario_incomum(auth, lim)
    registros += ip_suspeito(auth, web, redes)
    registros += varredura_web(web, lim)

    alertas = pd.DataFrame(registros, columns=COLUNAS_ALERTA)
    if alertas.empty:
        return alertas
    alertas = (
        alertas.assign(_ordem=alertas["severidade"].map(ORDEM_SEVERIDADE))
        .sort_values(["_ordem", "inicio"])
        .drop(columns="_ordem")
        .reset_index(drop=True)
    )
    alertas.insert(0, "id", range(1, len(alertas) + 1))
    return alertas


def eventos_do_alerta(alerta: pd.Series, auth: pd.DataFrame, web: pd.DataFrame) -> pd.DataFrame:
    """As linhas originais do log que explicam um alerta."""
    partes = []
    if "ssh" in alerta["origem"]:
        ssh = auth[(auth["ip"] == alerta["ip"]) & auth["momento"].between(alerta["inicio"], alerta["fim"])]
        partes.append(ssh[["momento", "linha"]])
    if "web" in alerta["origem"]:
        http = web[(web["ip"] == alerta["ip"]) & web["momento"].between(alerta["inicio"], alerta["fim"])]
        partes.append(http[["momento", "linha"]])
    if not partes:
        return pd.DataFrame(columns=["momento", "linha"])
    return pd.concat(partes).sort_values("momento").reset_index(drop=True)


__all__ = ["DESCRICOES", "Tecnica", "detectar", "eventos_do_alerta", "perfis_de_usuario"]
