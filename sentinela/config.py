"""Limites das regras de detecção. Todos podem ser ajustados no painel."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
PASTA_EXEMPLO = RAIZ / "dados" / "exemplo"
LISTA_IPS_PADRAO = RAIZ / "dados" / "ips_suspeitos.txt"


@dataclass(frozen=True)
class Limites:
    # Força bruta: muitas falhas do mesmo IP, sem pausa longa entre elas
    forca_bruta_falhas: int = 10
    forca_bruta_pausa_s: int = 60
    forca_bruta_max_usuarios: int = 4  # acima disso é "spraying"

    # Password spraying: um IP testando vários usuários diferentes
    spraying_usuarios: int = 5
    spraying_pausa_s: int = 300

    # Login que deu certo logo depois de várias falhas do mesmo IP
    sucesso_falhas_antes: int = 5
    sucesso_janela_min: int = 10

    # Horário incomum: aprende o horário de cada usuário nos primeiros dias
    aprendizado_dias: int = 7
    madrugada_inicio: int = 0  # hora inclusiva
    madrugada_fim: int = 5  # hora inclusiva
    folga_horas: int = 1  # tolerância em volta do horário aprendido

    # Varredura web: muitos 404 ou caminhos sensíveis em sequência
    varredura_404: int = 20
    varredura_sensiveis: int = 3
    varredura_pausa_s: int = 60

    caminhos_sensiveis: tuple[str, ...] = field(
        default=(
            "/.env", "/.git", "/wp-admin", "/wp-login.php", "/phpmyadmin", "/admin",
            "/config", "/backup", "/.aws", "/server-status", "/xmlrpc.php", "/shell",
        )
    )
