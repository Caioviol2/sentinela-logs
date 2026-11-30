from pathlib import Path

from sentinela.leitura import ler_access, ler_auth, ler_lista_ips

AUTH = """\
Nov 30 03:12:45 srv sshd[1]: Failed password for root from 203.0.113.45 port 51234 ssh2
Nov  3 03:12:46 srv sshd[2]: Failed password for invalid user admin from 203.0.113.45 port 51235 ssh2
2026-11-30T09:01:02.123456-03:00 srv sshd[3]: Accepted publickey for ana from 10.0.1.12 port 50022 ssh2: ED25519 SHA256:x
Nov 30 09:01:03 srv sshd[3]: pam_unix(sshd:session): session opened for user ana(uid=1001) by (uid=0)
linha que não é de log nenhum
Nov 30 09:05:00 srv sshd[4]: Accepted password for joao from 2001:db8::1 port 4000 ssh2
"""

WEB = """\
203.0.113.9 - - [30/Nov/2026:03:12:45 -0300] "GET /wp-login.php HTTP/1.1" 404 153 "-" "curl/8.0"
100.64.0.1 - - [30/Nov/2026:10:00:00 -0300] "GET /?q=a%20b HTTP/2.0" 200 - "-" "Mozilla/5.0"
lixo
"""


def test_le_auth_nos_dois_formatos_de_data():
    eventos, ignoradas = ler_auth(AUTH, ano=2026)
    assert list(eventos["resultado"]) == ["falha", "falha", "sucesso", "sucesso"]
    assert eventos.iloc[0]["momento"].strftime("%d/%m %H:%M") == "03/11 03:12"  # "Nov  3" com dois espaços
    assert eventos.iloc[2]["usuario"] == "ana" and eventos.iloc[2]["metodo"] == "publickey"
    assert eventos.iloc[3]["ip"] == "2001:db8::1"  # IPv6
    assert ignoradas == 2  # sessão aberta + linha inválida


def test_usuario_inexistente_e_marcado():
    eventos, _ = ler_auth(AUTH, ano=2026)
    admin = eventos[eventos["usuario"] == "admin"].iloc[0]
    assert admin["usuario_existe"] == False  # noqa: E712


def test_le_access_log():
    web, ignoradas = ler_access(WEB)
    assert len(web) == 2 and ignoradas == 1
    linha = web[web["ip"] == "203.0.113.9"].iloc[0]
    assert (linha["caminho"], linha["status"], linha["agente"]) == ("/wp-login.php", 404, "curl/8.0")
    assert web[web["ip"] == "100.64.0.1"].iloc[0]["bytes"] == 0  # "-" vira 0


def test_lista_de_ips_aceita_cidr_e_comentarios(tmp_path: Path):
    arquivo = tmp_path / "lista.txt"
    arquivo.write_text("# comentário\n192.0.2.66\n198.51.100.0/24  # rede\nnão é ip\n", encoding="utf-8")
    redes = ler_lista_ips(arquivo)
    assert [str(r) for r in redes] == ["192.0.2.66/32", "198.51.100.0/24"]
