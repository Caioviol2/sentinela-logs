# Sentinela: detecção de anomalias em logs

[![Testes](https://github.com/Caioviol2/sentinela-logs/actions/workflows/testes.yml/badge.svg)](https://github.com/Caioviol2/sentinela-logs/actions/workflows/testes.yml)

Ferramenta de monitoramento no estilo **SOC / Blue Team**. Ela lê logs brutos de acesso, aprende o comportamento normal da rede e transforma milhares de linhas em poucos alertas claros, cada um com as linhas originais do log como evidência.

**Painel ao vivo:** https://sentinela-logs.streamlit.app

## O problema

Um servidor exposto na internet recebe tentativas de invasão o dia inteiro, misturadas com o uso normal das pessoas. Ler o `auth.log` e o `access.log` linha por linha é inviável, e um ataque que funcionou pode passar despercebido no meio do ruído.

## O que ele detecta

| Regra | O que procura | Severidade | MITRE ATT&CK |
|---|---|---|---|
| **Login após falhas** | Login que **deu certo** depois de várias senhas erradas do mesmo IP | Alta | [T1078](https://attack.mitre.org/techniques/T1078/) |
| **Password spraying** | Um IP testando poucas senhas em muitos usuários diferentes | Alta se os usuários existem | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) |
| **Força bruta** | Muitas senhas erradas em sequência contra poucos usuários | Média | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) |
| **Horário incomum** | Login de madrugada fora do horário que aquele usuário costuma usar | Alta se o IP também é novo | [T1078](https://attack.mitre.org/techniques/T1078/) |
| **IP suspeito** | Qualquer contato de um IP de uma lista de ameaças | Alta se conseguiu entrar | — |
| **Varredura web** | Muitos 404 ou caminhos sensíveis (`/.env`, `/wp-admin`...) em sequência | Alta se algo respondeu 200 | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) |

O **horário normal** é aprendido por usuário nos primeiros dias dos logs. Assim:
- quem trabalha de plantão ou uma rotina de backup das 3h **não gera alerta**;
- um funcionário de horário comercial que entra às 4h da manhã **gera alerta**.

## Como funciona

```mermaid
flowchart LR
    A[auth.log<br/>access.log] --> B[Leitura<br/>regex + pandas]
    B --> C[Perfil normal<br/>por usuário]
    B --> D[Regras de detecção]
    C --> D
    L[Lista de IPs<br/>suspeitos] --> D
    D --> E[Alertas<br/>+ linhas originais]
    E --> F[Painel Streamlit]
    E --> G[CLI / CSV]
```

1. **Leitura:** expressões regulares convertem cada linha em um registro, com data, IP, usuário e resultado. O pandas organiza tudo em tabelas. Os dois formatos de data do `auth.log` (syslog clássico e ISO) e IPv6 são suportados.
2. **Comportamento normal:** para cada usuário, o sistema guarda as horas e os IPs dos logins no período de aprendizado (7 dias, ajustável).
3. **Regras:** agrupam eventos em *rajadas*, que são sequências do mesmo IP sem pausa longa, e comparam com limites ajustáveis.
4. **Painel:** mostra os alertas por severidade, a linha do tempo, os IPs mais agressivos, o mapa de calor de horários e as linhas do log de cada alerta.

## Dados de exemplo

`dados/exemplo/` traz 14 dias de logs **simulados** de uma rede com cerca de 25 pessoas. Na segunda semana, o gerador planta 6 cenários de ataque. Os testes conferem que o Sentinela encontra exatamente os ataques plantados, sem alertas falsos para:
- o plantão noturno;
- a rotina de backup;
- os robôs de internet que tentam 1 a 3 senhas, que são normais em qualquer servidor exposto.

Os IPs de ataque são de faixas reservadas para documentação ([RFC 5737](https://www.rfc-editor.org/rfc/rfc5737)) e não pertencem a ninguém.

## Como rodar

```bash
git clone https://github.com/Caioviol2/sentinela-logs.git
cd sentinela-logs
python -m venv .venv
.venv\Scripts\activate          # Windows (Linux/Mac: source .venv/bin/activate)
pip install -r requirements-dev.txt

streamlit run app.py            # painel em http://localhost:8501
```

Sem painel, pelo terminal:

```bash
python -m sentinela analisar                                   # logs de exemplo
python -m sentinela analisar --auth /var/log/auth.log --ano 2026 --saida alertas.csv
python -m sentinela gerar                                      # recria os logs de exemplo
pytest                                                         # testes
```

No painel, a opção **Enviar meus arquivos** analisa logs seus, por exemplo de uma máquina virtual de estudo. Os arquivos são processados na memória e não ficam salvos.

## Estrutura

```
sentinela-logs/
├── app.py                    # painel Streamlit
├── sentinela/
│   ├── leitura.py            # parsers do auth.log, access.log e lista de IPs
│   ├── regras/ssh.py         # força bruta, spraying, login após falhas, horário incomum
│   ├── regras/rede.py        # IP suspeito, varredura web
│   ├── analise.py            # junta leitura, perfis e regras
│   ├── graficos.py           # gráficos em Matplotlib
│   ├── gerador.py            # logs simulados com ataques plantados
│   └── config.py             # limites das regras
├── dados/exemplo/            # auth.log e access.log simulados
├── dados/ips_suspeitos.txt   # lista de ameaças de exemplo
├── tests/                    # pytest (inclui teste do painel)
└── docs/DOCUMENTACAO.md
```

## Tecnologias

Python · pandas · Matplotlib · Streamlit · pytest · Ruff · GitHub Actions

## Limitações conhecidas

- O horário incomum só olha a madrugada (0h–5h, ajustável). Login às 21h de quem sai às 18h não é marcado.
- A lista de IPs suspeitos é estática. Em produção, ela viria de uma fonte de inteligência de ameaças atualizada.
- Não há geolocalização de IP. Isso fica como próximo passo, junto com novas fontes de log (firewall, Windows Event Log).

Documentação completa em [`docs/DOCUMENTACAO.md`](docs/DOCUMENTACAO.md).
