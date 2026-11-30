"""Regras sobre os logins SSH (auth.log)."""

from __future__ import annotations

import numpy as np
import pandas as pd

from sentinela.config import Limites
from sentinela.regras.base import Tecnica, alerta, duracao, lista_curta, rajadas

FORCA_BRUTA = Tecnica("T1110.001", "Brute Force: Password Guessing")
SPRAYING = Tecnica("T1110.003", "Brute Force: Password Spraying")
CONTA_VALIDA = Tecnica("T1078", "Valid Accounts")


def forca_bruta(auth: pd.DataFrame, lim: Limites) -> list[dict]:
    """Muitas senhas erradas do mesmo IP, em sequência, contra poucos usuários."""
    falhas = auth[auth["resultado"] == "falha"]
    alertas = []
    for (ip, _), grupo in rajadas(falhas, lim.forca_bruta_pausa_s).groupby(["ip", "rajada"]):
        usuarios = sorted(grupo["usuario"].unique())
        if len(grupo) < lim.forca_bruta_falhas or len(usuarios) > lim.forca_bruta_max_usuarios:
            continue
        inicio, fim = grupo["momento"].min(), grupo["momento"].max()
        alertas.append(alerta(
            "Força bruta", "média", inicio, fim, "ssh", ip, lista_curta(usuarios), len(grupo),
            f"{len(grupo)} senhas erradas em {duracao(inicio, fim)} contra {lista_curta(usuarios)}.",
            FORCA_BRUTA,
        ))
    return alertas


def password_spraying(auth: pd.DataFrame, lim: Limites) -> list[dict]:
    """Um IP testando poucas senhas em muitos usuários diferentes.

    É o contrário da força bruta: em vez de insistir numa conta (e ser
    bloqueado), o atacante tenta uma senha comum em várias contas.
    Severidade alta quando a maioria dos usuários testados existe de verdade,
    sinal de que o atacante conhece a lista de pessoas da empresa.
    """
    falhas = auth[auth["resultado"] == "falha"]
    alertas = []
    for (ip, _), grupo in rajadas(falhas, lim.spraying_pausa_s).groupby(["ip", "rajada"]):
        usuarios = sorted(grupo["usuario"].unique())
        if len(usuarios) < lim.spraying_usuarios:
            continue
        existentes = grupo.drop_duplicates("usuario")["usuario_existe"].mean()
        inicio, fim = grupo["momento"].min(), grupo["momento"].max()
        alertas.append(alerta(
            "Password spraying", "alta" if existentes >= 0.5 else "média", inicio, fim, "ssh", ip, "",
            len(grupo),
            f"{len(usuarios)} usuários diferentes testados em {duracao(inicio, fim)} "
            f"({existentes:.0%} existem no servidor): {lista_curta(usuarios)}.",
            SPRAYING,
        ))
    return alertas


def sucesso_apos_falhas(auth: pd.DataFrame, lim: Limites) -> list[dict]:
    """Login que DEU CERTO logo depois de várias falhas do mesmo IP.

    É o alerta mais grave: indica que um ataque de senha pode ter funcionado.
    """
    janela = pd.Timedelta(minutes=lim.sucesso_janela_min)
    alertas = []
    for ip, eventos in auth.groupby("ip"):
        falhas = eventos.loc[eventos["resultado"] == "falha", "momento"].to_numpy()
        if len(falhas) < lim.sucesso_falhas_antes:
            continue
        for _, login in eventos[eventos["resultado"] == "sucesso"].iterrows():
            momento = login["momento"].to_datetime64()
            antes = np.searchsorted(falhas, momento, side="left")
            desde = np.searchsorted(falhas, momento - janela.to_timedelta64(), side="left")
            quantidade = int(antes - desde)
            if quantidade < lim.sucesso_falhas_antes:
                continue
            alertas.append(alerta(
                "Login após falhas", "alta", pd.Timestamp(falhas[desde]), login["momento"], "ssh", ip,
                login["usuario"], quantidade + 1,
                f"Entrou como {login['usuario']} depois de {quantidade} senhas erradas do mesmo IP "
                f"nos {lim.sucesso_janela_min} minutos anteriores. A senha pode ter sido descoberta.",
                CONTA_VALIDA,
            ))
    return alertas


def _horas_normais(horas: pd.Series, folga: int) -> set[int]:
    normais = set()
    for h in horas.unique():
        normais.update((int(h) + d) % 24 for d in range(-folga, folga + 1))
    return normais


def perfis_de_usuario(auth: pd.DataFrame, lim: Limites) -> tuple[pd.DataFrame, pd.Timestamp | None]:
    """Aprende o comportamento normal de cada usuário nos primeiros dias dos logs.

    Devolve (tabela de perfis, data de corte). Sem dias suficientes, o corte é None
    e não há perfil para comparar.
    """
    sucessos = auth[auth["resultado"] == "sucesso"]
    if sucessos.empty:
        return pd.DataFrame(columns=["usuario", "logins", "horas_normais", "ips_conhecidos"]), None

    primeiro_dia = sucessos["momento"].min().normalize()
    corte = primeiro_dia + pd.Timedelta(days=lim.aprendizado_dias)
    if sucessos["momento"].max() < corte:
        return pd.DataFrame(columns=["usuario", "logins", "horas_normais", "ips_conhecidos"]), None

    aprendizado = sucessos[sucessos["momento"] < corte]
    linhas = []
    for usuario, grupo in aprendizado.groupby("usuario"):
        linhas.append({
            "usuario": usuario,
            "logins": len(grupo),
            "horas_normais": sorted(_horas_normais(grupo["momento"].dt.hour, lim.folga_horas)),
            "ips_conhecidos": sorted(grupo["ip"].unique()),
        })
    return pd.DataFrame(linhas), corte


def horario_incomum(auth: pd.DataFrame, lim: Limites) -> list[dict]:
    """Login de madrugada fora do horário que aquele usuário costuma usar.

    Quem trabalha de madrugada (plantão, rotinas de backup) aprende esse horário
    no período de aprendizado e não gera alerta. Severidade alta quando, além
    do horário, o IP também é novo para o usuário.
    """
    perfis, corte = perfis_de_usuario(auth, lim)
    madrugada = set(range(lim.madrugada_inicio, lim.madrugada_fim + 1))
    sucessos = auth[auth["resultado"] == "sucesso"]

    alertas = []
    if corte is None:
        # Sem histórico suficiente: só dá para marcar a madrugada em si, com severidade baixa.
        for _, login in sucessos[sucessos["momento"].dt.hour.isin(madrugada)].iterrows():
            alertas.append(alerta(
                "Horário incomum", "baixa", login["momento"], login["momento"], "ssh", login["ip"],
                login["usuario"], 1,
                f"{login['usuario']} entrou às {login['momento']:%H:%M}. Os logs cobrem menos de "
                f"{lim.aprendizado_dias} dias, então não há histórico para saber se isso é normal.",
                CONTA_VALIDA,
            ))
        return alertas

    por_usuario = {p.usuario: p for p in perfis.itertuples()}
    for _, login in sucessos[sucessos["momento"] >= corte].iterrows():
        hora = login["momento"].hour
        if hora not in madrugada:
            continue
        perfil = por_usuario.get(login["usuario"])
        if perfil is not None and hora in perfil.horas_normais:
            continue
        ip_novo = perfil is None or login["ip"] not in perfil.ips_conhecidos
        if perfil is None:
            motivo = "e não tinha nenhum login no período de aprendizado"
        else:
            motivo = "fora do horário em que costuma entrar"
        alertas.append(alerta(
            "Horário incomum", "alta" if ip_novo else "média", login["momento"], login["momento"], "ssh",
            login["ip"], login["usuario"], 1,
            f"{login['usuario']} entrou às {login['momento']:%H:%M}, {motivo}"
            + (", vindo de um IP que nunca tinha usado." if ip_novo else ", pelo IP de sempre."),
            CONTA_VALIDA,
        ))
    return alertas
