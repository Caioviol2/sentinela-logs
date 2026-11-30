"""Linha de comando, para usar sem o painel.

    python -m sentinela gerar
        recria os logs de exemplo em dados/exemplo/

    python -m sentinela analisar --auth /var/log/auth.log --web access.log --lista dados/ips_suspeitos.txt
        analisa logs e mostra os alertas no terminal (use --saida alertas.csv para salvar)

Sem --auth/--web, analisa os logs de exemplo.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from sentinela import gerador
from sentinela.analise import analisar, analisar_exemplo


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sentinela", description="Detecção de anomalias em logs")
    sub = parser.add_subparsers(dest="comando", required=True)

    p_gerar = sub.add_parser("gerar", help="recria os logs de exemplo")
    p_gerar.add_argument("--semente", type=int, default=42)

    p_analisar = sub.add_parser("analisar", help="analisa logs e lista os alertas")
    p_analisar.add_argument("--auth", type=Path, help="auth.log do SSH")
    p_analisar.add_argument("--web", type=Path, help="access.log do nginx/Apache")
    p_analisar.add_argument("--lista", type=Path, help="arquivo com IPs suspeitos")
    p_analisar.add_argument("--ano", type=int, help="ano dos logs (o auth.log clássico não traz o ano)")
    p_analisar.add_argument("--saida", type=Path, help="salva os alertas em CSV")

    args = parser.parse_args(argv)

    if args.comando == "gerar":
        auth, web = gerador.salvar(semente=args.semente)
        print(f"Gerados: {auth} e {web}")
        return 0

    if args.auth or args.web:
        resultado = analisar(args.auth, args.web, args.lista, args.ano)
    else:
        resultado = analisar_exemplo()

    alertas = resultado.alertas
    print(f"{len(resultado.auth)} eventos de login, {len(resultado.web)} requisições web, {len(alertas)} alertas.\n")
    for a in alertas.itertuples():
        quem = f" ({a.usuario})" if a.usuario else ""
        print(f"[{a.severidade.upper():5}] {a.inicio:%d/%m %H:%M}  {a.regra:<18} {a.ip}{quem}")
        print(f"        {a.descricao}")
    if args.saida:
        alertas.to_csv(args.saida, index=False)
        print(f"\nAlertas salvos em {args.saida}")
    return 1 if (alertas["severidade"] == "alta").any() else 0


if __name__ == "__main__":
    sys.exit(main())
