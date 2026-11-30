"""Junta as etapas: leitura dos logs, perfis de usuário e detecção."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pandas as pd

from sentinela.config import LISTA_IPS_PADRAO, PASTA_EXEMPLO, Limites
from sentinela.leitura import COLUNAS_AUTH, COLUNAS_WEB, ler_access, ler_auth, ler_lista_ips
from sentinela.regras import detectar, perfis_de_usuario


@dataclass
class Resultado:
    auth: pd.DataFrame
    web: pd.DataFrame
    alertas: pd.DataFrame
    perfis: pd.DataFrame
    corte_aprendizado: pd.Timestamp | None
    ignoradas_auth: int
    ignoradas_web: int
    ips_na_lista: int

    @property
    def periodo(self) -> tuple[pd.Timestamp, pd.Timestamp] | None:
        momentos = pd.concat([self.auth["momento"], self.web["momento"]])
        return (momentos.min(), momentos.max()) if len(momentos) else None


def analisar(auth_fonte=None, web_fonte=None, lista_fonte=None, ano: int | None = None,
             lim: Limites | None = None) -> Resultado:
    """Cada fonte pode ser um caminho (Path), o texto do arquivo (str) ou None."""
    lim = lim or Limites()
    if auth_fonte is not None:
        auth, ign_auth = ler_auth(auth_fonte, ano)
    else:
        auth, ign_auth = pd.DataFrame(columns=COLUNAS_AUTH).astype({"momento": "datetime64[ns]"}), 0
    if web_fonte is not None:
        web, ign_web = ler_access(web_fonte)
    else:
        web, ign_web = pd.DataFrame(columns=COLUNAS_WEB).astype({"momento": "datetime64[ns]"}), 0
    redes = ler_lista_ips(lista_fonte) if lista_fonte is not None else []

    perfis, corte = perfis_de_usuario(auth, lim)
    return Resultado(
        auth=auth,
        web=web,
        alertas=detectar(auth, web, redes, lim),
        perfis=perfis,
        corte_aprendizado=corte,
        ignoradas_auth=ign_auth,
        ignoradas_web=ign_web,
        ips_na_lista=len(redes),
    )


def analisar_exemplo(lim: Limites | None = None) -> Resultado:
    return analisar(
        Path(PASTA_EXEMPLO / "auth.log"), Path(PASTA_EXEMPLO / "access.log"), Path(LISTA_IPS_PADRAO), 2026, lim
    )
