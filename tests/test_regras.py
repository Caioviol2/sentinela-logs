from datetime import datetime, timedelta

import pandas as pd
import pytest

from sentinela import gerador
from sentinela.analise import analisar, analisar_exemplo
from sentinela.config import Limites
from sentinela.regras import eventos_do_alerta


@pytest.fixture(scope="module")
def exemplo():
    return analisar_exemplo()


def test_encontra_exatamente_os_ataques_plantados(exemplo):
    achados = sorted(zip(exemplo.alertas["regra"], exemplo.alertas["ip"], exemplo.alertas["severidade"], strict=True))
    assert achados == sorted([
        ("Password spraying", "198.51.100.23", "alta"),
        ("Login após falhas", "203.0.113.77", "alta"),
        ("Horário incomum", "203.0.113.77", "alta"),
        ("Varredura web", "198.51.100.200", "alta"),
        ("Horário incomum", "10.0.1.35", "média"),
        ("Força bruta", "203.0.113.45", "média"),
        ("Força bruta", "203.0.113.77", "média"),
        ("IP suspeito", "192.0.2.66", "média"),
    ])


def test_plantao_noturno_aprendido_nao_gera_alerta(exemplo):
    # "noc" e "backup" trabalham de madrugada desde o primeiro dia
    assert not exemplo.alertas["usuario"].isin(["noc", "backup"]).any()


def test_ruido_de_internet_nao_gera_alerta(exemplo):
    # robôs que tentam 1 a 3 senhas (faixa 100.64.0.0/10 no gerador) ficam abaixo dos limites
    assert not exemplo.alertas["ip"].str.startswith("100.").any()


def test_alerta_traz_as_linhas_originais(exemplo):
    alerta = exemplo.alertas[exemplo.alertas["regra"] == "Força bruta"].iloc[0]
    linhas = eventos_do_alerta(alerta, exemplo.auth, exemplo.web)
    assert len(linhas) == alerta["eventos"]
    assert linhas["linha"].str.contains(alerta["ip"]).all()


def test_limites_ajustaveis():
    resultado = analisar_exemplo(Limites(forca_bruta_falhas=100))
    assert "Força bruta" not in set(resultado.alertas["regra"])


def _linha(m: datetime, msg: str) -> str:
    return f"Nov {m.day:>2} {m:%H:%M:%S} srv sshd[1]: {msg}"


def test_logs_curtos_marcam_madrugada_com_severidade_baixa():
    m = datetime(2026, 11, 30, 3, 0, 0)
    texto = "\n".join([
        _linha(m, "Accepted password for ana from 10.0.0.1 port 1 ssh2"),
        _linha(m + timedelta(hours=7), "Accepted password for ana from 10.0.0.1 port 1 ssh2"),
    ])
    alertas = analisar(texto, None, None, 2026).alertas
    assert list(alertas["severidade"]) == ["baixa"]


def test_poucas_falhas_nao_sao_forca_bruta():
    m = datetime(2026, 11, 30, 3, 0, 0)
    texto = "\n".join(_linha(m + timedelta(seconds=i), "Failed password for root from 203.0.113.1 port 1 ssh2")
                      for i in range(9))
    assert analisar(texto, None, None, 2026).alertas.empty


def test_gerador_e_deterministico():
    assert gerador.gerar(7) == gerador.gerar(7)
    assert gerador.gerar(7) != gerador.gerar(8)


def test_sem_logs_nao_quebra():
    resultado = analisar(None, None, None, 2026)
    assert resultado.alertas.empty and resultado.periodo is None
    assert isinstance(resultado.alertas, pd.DataFrame)
