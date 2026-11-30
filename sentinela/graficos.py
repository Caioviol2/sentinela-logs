"""Gráficos do painel, feitos com Matplotlib."""

from __future__ import annotations

import matplotlib

matplotlib.use("Agg")  # sem janela: o Streamlit só precisa da imagem

import matplotlib.dates as mdates  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402

TINTA = "#1a2330"
TINTA_2 = "#5b6472"
GRADE = "#e3e7e4"
FUNDO = "#ffffff"
AZUL = "#2f45a0"
CINZA = "#9aa3ad"
SEVERIDADE = {"alta": "#b42318", "média": "#b54708", "baixa": "#667085"}
DIAS = ["seg", "ter", "qua", "qui", "sex", "sáb", "dom"]


def _base(largura: float = 10, altura: float = 3.2):
    fig, ax = plt.subplots(figsize=(largura, altura), dpi=150)
    fig.patch.set_facecolor(FUNDO)
    ax.set_facecolor(FUNDO)
    for lado in ("top", "right", "left"):
        ax.spines[lado].set_visible(False)
    ax.spines["bottom"].set_color(GRADE)
    ax.tick_params(colors=TINTA_2, labelsize=8, length=0)
    ax.grid(axis="y", color=GRADE, linewidth=0.8)
    ax.set_axisbelow(True)
    return fig, ax


def linha_do_tempo(auth: pd.DataFrame, alertas: pd.DataFrame):
    """Falhas e sucessos de login por hora, com os alertas marcados no topo."""
    fig, ax = _base()
    if auth.empty:
        ax.text(0.5, 0.5, "Sem logins SSH nos logs", ha="center", va="center", color=TINTA_2, transform=ax.transAxes)
        return fig

    por_hora = (
        auth.set_index("momento").groupby("resultado").resample("1h").size().unstack(0, fill_value=0)
        .reindex(columns=["falha", "sucesso"], fill_value=0)
    )
    largura = 1 / 24 * 0.8
    ax.bar(por_hora.index, por_hora["falha"], width=largura, color=AZUL, label="Senhas erradas")
    ax.plot(por_hora.index, por_hora["sucesso"], color=CINZA, linewidth=1.2, label="Logins com sucesso")

    topo = max(por_hora.to_numpy().max(), 1) * 1.15
    marcas = []
    for sev, cor in SEVERIDADE.items():
        grupo = alertas[(alertas["severidade"] == sev) & alertas["origem"].str.contains("ssh")] if len(alertas) else []
        if len(grupo):
            ax.scatter(grupo["inicio"], [topo] * len(grupo), marker="v", s=46, color=cor, zorder=3,
                       edgecolors=FUNDO, linewidths=1)
            marcas.append(Line2D([], [], marker="v", linestyle="", color=cor, label=f"Alerta {sev}"))

    ax.set_ylim(0, topo * 1.12)
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%d/%m"))
    ax.xaxis.set_major_locator(mdates.DayLocator(interval=max(1, len(por_hora) // 24 // 10)))
    alcas, rotulos = ax.get_legend_handles_labels()
    ax.legend(alcas + marcas, rotulos + [m.get_label() for m in marcas], loc="upper left", ncol=5,
              fontsize=8, frameon=False, labelcolor=TINTA, bbox_to_anchor=(0, 1.16))
    fig.tight_layout()
    return fig


def principais_ips(auth: pd.DataFrame, quantidade: int = 10):
    """IPs com mais senhas erradas."""
    falhas = auth.loc[auth["resultado"] == "falha", "ip"].value_counts().head(quantidade).iloc[::-1]
    fig, ax = _base(5, 0.32 * max(len(falhas), 3) + 0.6)
    ax.grid(axis="y", visible=False)
    ax.grid(axis="x", color=GRADE, linewidth=0.8)
    if falhas.empty:
        ax.text(0.5, 0.5, "Nenhuma senha errada", ha="center", va="center", color=TINTA_2, transform=ax.transAxes)
        return fig
    ax.barh(falhas.index, falhas.values, color=AZUL, height=0.6)
    for y, valor in enumerate(falhas.values):
        ax.text(valor, y, f" {valor}", va="center", fontsize=8, color=TINTA)
    ax.set_xlim(0, falhas.max() * 1.15)
    fig.tight_layout()
    return fig


def mapa_de_calor(auth: pd.DataFrame):
    """Logins com sucesso por dia da semana e hora: mostra o "ritmo normal" da rede."""
    sucessos = auth[auth["resultado"] == "sucesso"]
    matriz = np.zeros((7, 24))
    if not sucessos.empty:
        contagem = sucessos.groupby([sucessos["momento"].dt.weekday, sucessos["momento"].dt.hour]).size()
        for (dia, hora), valor in contagem.items():
            matriz[dia, hora] = valor
    fig, ax = plt.subplots(figsize=(5, 2.6), dpi=150)
    fig.patch.set_facecolor(FUNDO)
    imagem = ax.imshow(matriz, aspect="auto", cmap="Blues", interpolation="nearest")
    ax.set_yticks(range(7), DIAS)
    ax.set_xticks(range(0, 24, 3), [f"{h}h" for h in range(0, 24, 3)])
    ax.tick_params(colors=TINTA_2, labelsize=8, length=0)
    for lado in ax.spines.values():
        lado.set_visible(False)
    barra = fig.colorbar(imagem, ax=ax, fraction=0.04, pad=0.02)
    barra.ax.tick_params(labelsize=7, colors=TINTA_2, length=0)
    barra.outline.set_visible(False)
    fig.tight_layout()
    return fig


def requisicoes_web(web: pd.DataFrame, alertas: pd.DataFrame):
    """Requisições ao site por hora, separando as páginas inexistentes (404)."""
    fig, ax = _base(10, 2.6)
    if web.empty:
        ax.text(0.5, 0.5, "Sem log do site", ha="center", va="center", color=TINTA_2, transform=ax.transAxes)
        return fig
    por_hora = web.set_index("momento").resample("1h").agg(
        total=("status", "size"), nao_encontrado=("status", lambda s: int((s == 404).sum()))
    )
    ax.plot(por_hora.index, por_hora["total"], color=CINZA, linewidth=1.1, label="Requisições")
    ax.bar(por_hora.index, por_hora["nao_encontrado"], width=1 / 24 * 0.8, color=AZUL, label="Páginas inexistentes (404)")
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%d/%m"))
    ax.legend(loc="upper left", ncol=2, fontsize=8, frameon=False, labelcolor=TINTA, bbox_to_anchor=(0, 1.2))
    fig.tight_layout()
    return fig
