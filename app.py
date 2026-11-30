"""Painel do Sentinela (Streamlit).

Rodar localmente:  streamlit run app.py
"""

from __future__ import annotations

from dataclasses import replace
from datetime import date

import matplotlib.pyplot as plt
import pandas as pd
import streamlit as st

from sentinela import graficos
from sentinela.analise import analisar, analisar_exemplo
from sentinela.config import LISTA_IPS_PADRAO, Limites
from sentinela.regras import DESCRICOES, Tecnica, eventos_do_alerta

st.set_page_config(page_title="Sentinela: anomalias em logs", layout="wide")


# ---------- Dados ----------

@st.cache_data(show_spinner="Analisando os logs...")
def _exemplo(lim: Limites):
    return analisar_exemplo(lim)


@st.cache_data(show_spinner="Analisando os logs...")
def _enviados(auth: str | None, web: str | None, lista: str | None, ano: int, lim: Limites):
    return analisar(auth, web, lista, ano, lim)


def _texto(arquivo) -> str | None:
    return arquivo.getvalue().decode("utf-8", errors="replace") if arquivo is not None else None


def _mostrar(fig):
    st.pyplot(fig, use_container_width=True)
    plt.close(fig)


# ---------- Barra lateral ----------

with st.sidebar:
    st.header("Logs")
    fonte = st.radio("Origem", ["Exemplo simulado", "Enviar meus arquivos"], label_visibility="collapsed")
    if fonte == "Enviar meus arquivos":
        arq_auth = st.file_uploader("auth.log (SSH)", help="Em servidores Linux: /var/log/auth.log ou /var/log/secure")
        arq_web = st.file_uploader("access.log (nginx/Apache)", help="Formato combined, o padrão do nginx")
        arq_lista = st.file_uploader("Lista de IPs suspeitos (opcional)", type=["txt"],
                                     help="Um IP ou rede (CIDR) por linha")
        ano = st.number_input("Ano dos logs", 2000, 2100, date.today().year,
                              help="O auth.log tradicional não grava o ano na data.")
    else:
        st.caption("14 dias de uma rede fictícia com ~25 pessoas. Ataques foram plantados na segunda semana.")

    with st.expander("Ajustar regras"):
        base = Limites()
        lim = replace(
            base,
            forca_bruta_falhas=st.slider("Força bruta: senhas erradas seguidas", 3, 50, base.forca_bruta_falhas),
            spraying_usuarios=st.slider("Spraying: usuários diferentes", 2, 20, base.spraying_usuarios),
            sucesso_falhas_antes=st.slider("Login após falhas: falhas antes", 2, 30, base.sucesso_falhas_antes),
            aprendizado_dias=st.slider("Dias de aprendizado do horário normal", 1, 14, base.aprendizado_dias),
            varredura_404=st.slider("Varredura: páginas 404 seguidas", 5, 100, base.varredura_404),
        )

if fonte == "Exemplo simulado":
    resultado = _exemplo(lim)
else:
    lista = _texto(arq_lista) if arq_lista is not None else LISTA_IPS_PADRAO.read_text(encoding="utf-8")
    if arq_auth is None and arq_web is None:
        st.title("Sentinela")
        st.info("Envie um auth.log, um access.log ou os dois na barra lateral para começar.")
        st.stop()
    resultado = _enviados(_texto(arq_auth), _texto(arq_web), lista, int(ano), lim)

auth, web, alertas = resultado.auth, resultado.web, resultado.alertas


# ---------- Cabeçalho ----------

st.title("Sentinela")
periodo = resultado.periodo
st.caption(
    "Detecção de anomalias em logs de acesso SSH e web."
    + (f" Período analisado: {periodo[0]:%d/%m/%Y} a {periodo[1]:%d/%m/%Y}." if periodo else "")
)
if fonte == "Exemplo simulado":
    st.info("Estes logs são **simulados** para estudo. Os IPs dos ataques são de faixas reservadas para documentação.")

contagem = alertas["severidade"].value_counts() if len(alertas) else pd.Series(dtype=int)
c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Logins SSH", f"{(auth['resultado'] == 'sucesso').sum():,}".replace(",", "."))
c2.metric("Senhas erradas", f"{(auth['resultado'] == 'falha').sum():,}".replace(",", "."))
c3.metric("Requisições web", f"{len(web):,}".replace(",", "."))
c4.metric("Alertas de severidade alta", int(contagem.get("alta", 0)))
c5.metric("Alertas média e baixa", int(contagem.get("média", 0) + contagem.get("baixa", 0)))

aba_alertas, aba_atividade, aba_comportamento, aba_regras = st.tabs(
    ["Alertas", "Atividade", "Comportamento normal", "Como funciona"]
)


# ---------- Alertas ----------

with aba_alertas:
    if alertas.empty:
        st.success("Nenhum alerta com as regras atuais.")
    else:
        f1, f2 = st.columns(2)
        sev = f1.multiselect("Severidade", ["alta", "média", "baixa"], default=["alta", "média", "baixa"])
        regras = f2.multiselect("Regra", sorted(alertas["regra"].unique()), default=sorted(alertas["regra"].unique()))
        filtrado = alertas[alertas["severidade"].isin(sev) & alertas["regra"].isin(regras)]

        st.dataframe(
            filtrado[["id", "severidade", "regra", "inicio", "ip", "usuario", "eventos", "descricao", "mitre"]],
            hide_index=True,
            use_container_width=True,
            column_config={
                "id": st.column_config.NumberColumn("#", width="small"),
                "severidade": "Severidade",
                "regra": "Regra",
                "inicio": st.column_config.DatetimeColumn("Início", format="DD/MM HH:mm:ss"),
                "ip": "IP",
                "usuario": "Usuário",
                "eventos": st.column_config.NumberColumn("Eventos", width="small"),
                "descricao": st.column_config.TextColumn("O que aconteceu", width="large"),
                "mitre": "MITRE ATT&CK",
            },
        )

        st.subheader("Investigar um alerta")
        escolhido = st.selectbox(
            "Alerta",
            filtrado["id"].tolist(),
            format_func=lambda i: (lambda a: f"#{i}  {a['regra']}  {a['ip']}  {a['inicio']:%d/%m %H:%M}")(
                alertas.loc[alertas["id"] == i].iloc[0]
            ),
        ) if len(filtrado) else None
        if escolhido is not None:
            a = alertas.loc[alertas["id"] == escolhido].iloc[0]
            st.markdown(f"**{a['regra']}** · severidade {a['severidade']}")
            st.write(a["descricao"])
            if a["mitre"]:
                tecnica = Tecnica(a["mitre"], a["mitre_nome"])
                st.markdown(f"Técnica MITRE ATT&CK: [{tecnica.id} {tecnica.nome}]({tecnica.url})")
            linhas = eventos_do_alerta(a, auth, web)
            st.caption(f"{len(linhas)} linhas do log original")
            st.code("\n".join(linhas["linha"].head(200)), language="log")
            if len(linhas) > 200:
                st.caption("Mostrando as 200 primeiras.")

        st.download_button(
            "Baixar alertas (CSV)", filtrado.to_csv(index=False).encode("utf-8"), "alertas.csv", "text/csv"
        )


# ---------- Atividade ----------

with aba_atividade:
    st.subheader("Logins SSH por hora")
    st.caption("Barras: senhas erradas. Linha: logins com sucesso. Triângulos: alertas, pela cor da severidade.")
    _mostrar(graficos.linha_do_tempo(auth, alertas))

    e, d = st.columns(2)
    with e:
        st.subheader("IPs com mais senhas erradas")
        _mostrar(graficos.principais_ips(auth))
    with d:
        st.subheader("Quando as pessoas entram")
        st.caption("Logins com sucesso por dia da semana e hora.")
        _mostrar(graficos.mapa_de_calor(auth))

    st.subheader("Site: requisições por hora")
    _mostrar(graficos.requisicoes_web(web, alertas))


# ---------- Comportamento normal ----------

with aba_comportamento:
    if resultado.corte_aprendizado is None:
        st.info(f"Os logs cobrem menos de {lim.aprendizado_dias} dias, então não dá para aprender o horário normal "
                "de cada usuário. Os logins de madrugada aparecem como alerta de severidade baixa.")
    else:
        st.write(
            f"Horários e IPs aprendidos com os logins até {resultado.corte_aprendizado:%d/%m/%Y}. "
            "Depois dessa data, um login de madrugada fora desse padrão vira alerta."
        )

        def faixas(horas: list[int]) -> str:
            if len(horas) == 24:
                return "qualquer hora"
            blocos, inicio = [], None
            for h in range(25):
                dentro = h < 24 and h in horas
                if dentro and inicio is None:
                    inicio = h
                elif not dentro and inicio is not None:
                    blocos.append(f"{inicio}h–{h}h")
                    inicio = None
            return ", ".join(blocos)

        tabela = resultado.perfis.assign(
            horario=resultado.perfis["horas_normais"].map(faixas),
            ips=resultado.perfis["ips_conhecidos"].map(", ".join),
        )[["usuario", "logins", "horario", "ips"]]
        st.dataframe(tabela, hide_index=True, use_container_width=True, column_config={
            "usuario": "Usuário", "logins": "Logins no aprendizado", "horario": "Horário normal",
            "ips": "IPs conhecidos",
        })


# ---------- Como funciona ----------

with aba_regras:
    st.write(
        "O Sentinela lê os logs, transforma cada linha numa tabela com pandas e aplica as regras abaixo. "
        "Cada alerta guarda as linhas originais do log, para o analista conferir."
    )
    for regra, texto in DESCRICOES.items():
        st.markdown(f"**{regra}.** {texto}")
    st.caption(
        f"Linhas ignoradas na leitura (sessões, desconexões e formatos desconhecidos): "
        f"{resultado.ignoradas_auth} do auth.log e {resultado.ignoradas_web} do access.log."
    )
    st.markdown("Código e documentação: [github.com/Caioviol2/sentinela-logs](https://github.com/Caioviol2/sentinela-logs)")
