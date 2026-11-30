"""Peças comuns às regras: formato do alerta e agrupamento em rajadas."""

from __future__ import annotations

from dataclasses import dataclass

import pandas as pd

COLUNAS_ALERTA = [
    "regra", "severidade", "inicio", "fim", "origem", "ip", "usuario", "eventos",
    "descricao", "mitre", "mitre_nome",
]
ORDEM_SEVERIDADE = {"alta": 0, "média": 1, "baixa": 2}


@dataclass(frozen=True)
class Tecnica:
    """Técnica do MITRE ATT&CK, o catálogo de táticas de ataque usado por times de segurança."""

    id: str
    nome: str

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.id.replace(".", "/") + "/" if self.id else ""


def alerta(regra: str, severidade: str, inicio, fim, origem: str, ip: str, usuario: str | None,
           eventos: int, descricao: str, tecnica: Tecnica | None) -> dict:
    return {
        "regra": regra,
        "severidade": severidade,
        "inicio": pd.Timestamp(inicio),
        "fim": pd.Timestamp(fim),
        "origem": origem,
        "ip": ip,
        "usuario": usuario or "",
        "eventos": int(eventos),
        "descricao": descricao,
        "mitre": tecnica.id if tecnica else "",
        "mitre_nome": tecnica.nome if tecnica else "",
    }


def rajadas(eventos: pd.DataFrame, pausa_s: int, chave: str = "ip") -> pd.DataFrame:
    """Numera "rajadas": sequências de eventos da mesma `chave` (ex.: IP) sem
    pausa maior que `pausa_s` entre um e outro.

    Exemplo com pausa de 60 s: falhas às 10:00:00, 10:00:30 e 10:05:00 do mesmo
    IP viram duas rajadas (as duas primeiras juntas, a terceira sozinha).
    """
    if eventos.empty:
        return eventos.assign(rajada=pd.Series(dtype="int64"))
    ordenado = eventos.sort_values([chave, "momento"], kind="stable")
    mudou_chave = ordenado[chave].ne(ordenado[chave].shift())
    pausa_longa = ordenado["momento"].diff().dt.total_seconds().gt(pausa_s)
    return ordenado.assign(rajada=(mudou_chave | pausa_longa).cumsum())


def duracao(inicio: pd.Timestamp, fim: pd.Timestamp) -> str:
    segundos = int((fim - inicio).total_seconds())
    if segundos < 60:
        return f"{segundos} s"
    if segundos < 3600:
        return f"{segundos // 60} min {segundos % 60:02d} s"
    return f"{segundos // 3600} h {segundos % 3600 // 60:02d} min"


def lista_curta(valores, limite: int = 4) -> str:
    valores = list(valores)
    if len(valores) <= limite:
        return ", ".join(valores)
    return ", ".join(valores[:limite]) + f" e mais {len(valores) - limite}"
