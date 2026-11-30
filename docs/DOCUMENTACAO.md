# Sentinela — Documentação

Atualizado em 30/11/2026.

## Ficha da ferramenta

| Campo | Preenchimento |
|---|---|
| Nome | Sentinela: detecção de anomalias em logs |
| Responsável | Caio Viol de Moraes — caioviol124@gmail.com |
| Quem usa | Estudo e portfólio (cenário de SOC / Blue Team) |
| Status | Em produção (painel público com dados simulados) |
| Última atualização | 30/11/2026 |
| Link da página | https://sentinela-logs.streamlit.app |
| Automações | GitHub Actions `Testes` (a cada push); painel hospedado no Streamlit Community Cloud |
| Acesso necessário | Nenhum para o painel; permissão no repositório para alterar |

## 1. Visão geral

**O que é.** Uma ferramenta que lê logs de acesso SSH e web, aprende o comportamento normal da rede e aponta atividades suspeitas.

**Para que serve.** Trocar a leitura manual de milhares de linhas por poucos alertas priorizados. Cada alerta explica o que aconteceu, liga o caso à técnica do MITRE ATT&CK e traz as linhas originais como evidência.

**O que entra e o que sai.** Entradas:
- `auth.log` (SSH);
- `access.log` (nginx/Apache);
- uma lista opcional de IPs suspeitos.

Saídas: painel com alertas e gráficos, tabela de alertas em CSV e saída no terminal.

**Fora do escopo.**
- Não bloqueia nada (não é um IPS).
- Não monitora em tempo real: analisa arquivos.
- Não usa geolocalização de IP.

## 2. Como funciona

```mermaid
flowchart LR
    A[1. Arquivos de log] --> B[2. Leitura]
    B --> C[3. Perfil normal]
    B --> D[4. Regras]
    C --> D
    D --> E[5. Alertas]
    E --> F[6. Painel / CSV]
```

1. O usuário escolhe os logs de exemplo ou envia os seus.
2. `leitura.py` aplica expressões regulares em cada linha e monta duas tabelas pandas:
   - logins SSH (data, usuário, IP, falha ou sucesso);
   - requisições web (data, IP, caminho, status).
3. `regras/ssh.py` aprende, para cada usuário, as horas e os IPs dos logins nos primeiros dias.
4. As seis regras rodam sobre as tabelas.
5. Os alertas são ordenados por severidade e data.
6. O painel mostra os alertas e os gráficos; a linha de comando mostra no terminal e salva em CSV.

**Regras de negócio.**

1. **Rajada:** sequência de eventos do mesmo IP sem pausa maior que um limite. Uma pausa longa encerra a rajada.
2. **Força bruta:** rajada (pausa ≤ 60 s) com 10 ou mais senhas erradas contra no máximo 4 usuários. Severidade média.
3. **Password spraying:** rajada (pausa ≤ 5 min) com 5 ou mais usuários diferentes. Alta se metade ou mais dos usuários testados existe; média caso contrário.
4. **Login após falhas:** login com sucesso de um IP que teve 5 ou mais falhas nos 10 minutos anteriores. Sempre alta.
5. **Horário incomum:**
   - Considera os logins com sucesso entre 0h e 5h, depois do período de aprendizado (7 dias).
   - Gera alerta quando a hora está fora das horas aprendidas para o usuário, com folga de 1 h para cada lado.
   - Severidade alta se o IP também é novo para o usuário; média se é o IP de sempre.
   - Com menos de 7 dias de log, todo login de madrugada vira alerta de severidade baixa.
6. **IP suspeito:** um alerta por IP da lista, juntando SSH e web. Alta se houve login com sucesso.
7. **Varredura web:** rajada (pausa ≤ 60 s) com 20 ou mais respostas 404, ou 3 ou mais caminhos sensíveis. Alta se algum caminho sensível respondeu 200.

## 3. Como usar

1. Abra https://sentinela-logs.streamlit.app. Na primeira visita do dia, o app pode levar alguns segundos para "acordar".
2. Veja os alertas na aba **Alertas**, filtrando por severidade ou regra.
3. Em **Investigar um alerta**, escolha um alerta para ler a explicação, abrir a técnica no MITRE e ver as linhas do log.
4. Na aba **Atividade**, confira a linha do tempo, os IPs com mais falhas e o mapa de horários.
5. Na aba **Comportamento normal**, veja o horário e os IPs aprendidos de cada usuário.
6. Para analisar seus próprios logs, escolha **Enviar meus arquivos** na barra lateral.
7. Em **Ajustar regras**, mude os limites e veja o efeito na hora.

**Formato de entrada.**

| Arquivo | Exemplo de linha |
|---|---|
| auth.log | `Nov 30 03:12:45 srv sshd[2231]: Failed password for root from 203.0.113.45 port 51234 ssh2` |
| auth.log (ISO) | `2026-11-30T03:12:45.123-03:00 srv sshd[1]: Accepted publickey for ana from 10.0.1.12 port 50022 ssh2` |
| access.log | `203.0.113.9 - - [30/Nov/2026:03:12:45 -0300] "GET /.env HTTP/1.1" 404 153 "-" "curl/8.0"` |
| Lista de IPs | Um IP ou rede CIDR por linha; `#` inicia comentário |

**Formato de saída** (CSV de alertas): `id, regra, severidade, inicio, fim, origem, ip, usuario, eventos, descricao, mitre, mitre_nome`.

**Quanto tempo leva.** Os logs de exemplo, com cerca de 6 mil linhas, levam menos de 2 segundos. Arquivos de centenas de milhares de linhas levam alguns segundos.

## 4. Componentes

| Componente | Tipo | Onde fica | Função |
|---|---|---|---|
| `app.py` | Streamlit | raiz | Painel |
| Pacote `sentinela` | Python | `sentinela/` | Leitura, regras, gráficos, gerador, CLI |
| Logs de exemplo | Texto | `dados/exemplo/` | Cenário simulado |
| Lista de IPs | Texto | `dados/ips_suspeitos.txt` | Indicadores de ameaça de exemplo |
| Tema | TOML | `.streamlit/config.toml` | Cores do painel |
| `Testes` | GitHub Actions | `.github/workflows/testes.yml` | Lint, pytest e detecção nos exemplos |
| Hospedagem | Streamlit Community Cloud | share.streamlit.io | Painel público, atualizado a cada push |

## 5. Módulos do código

*Este projeto não usa n8n; esta seção descreve os módulos Python na ordem de execução.*

| # | Módulo | O que faz |
|---|---|---|
| 1 | `app.py` / `__main__.py` | Entrada pelo painel ou pelo terminal |
| 2 | `leitura.py` | `ler_auth`, `ler_access` e `ler_lista_ips`, com regex para DataFrame |
| 3 | `regras/base.py` | Formato do alerta, agrupamento em rajadas, técnica MITRE |
| 4 | `regras/ssh.py` | `perfis_de_usuario` e as 4 regras de SSH |
| 5 | `regras/rede.py` | `ip_suspeito` e `varredura_web` |
| 6 | `regras/__init__.py` | `detectar` (junta e ordena) e `eventos_do_alerta` (evidências) |
| 7 | `analise.py` | `analisar` e `analisar_exemplo`, que devolvem um `Resultado` |
| 8 | `graficos.py` | Linha do tempo, ranking de IPs, mapa de calor, requisições web |
| 9 | `gerador.py` | Logs simulados com ataques plantados (semente fixa) |

**Tratamento de erro.**
- Linhas em formato desconhecido são ignoradas e contadas; o total aparece na aba "Como funciona".
- IP inválido é ignorado.
- Sem logs, o painel pede os arquivos em vez de quebrar.
- Na linha de comando, o código de saída é 1 quando há alerta de severidade alta. Isso permite usar o Sentinela em scripts e agendamentos.

## 6. Implantação

1. Envie o código para o repositório público `sentinela-logs`.
2. Acesse https://share.streamlit.io e entre com a conta do GitHub.
3. Clique em **Create app → Deploy a public app from GitHub**.
4. Preencha:
   - repositório: `Caioviol2/sentinela-logs`;
   - branch: `main`;
   - arquivo principal: `app.py`;
   - URL do app: `sentinela-logs`.
5. Em **Advanced settings**, escolha **Python 3.12** e clique em **Deploy**.
6. **Teste:** o painel deve abrir com 8 alertas, 4 deles de severidade alta.

| Variável | Valor em produção |
|---|---|
| Arquivo principal | `app.py` |
| Dependências | `requirements.txt` |
| Python | 3.12 |
| Segredos | Nenhum |

## 7. Manutenção

- **Alterações comuns:**
  - Mudar um limite: `sentinela/config.py` (classe `Limites`).
  - Nova regra: criar a função em `regras/ssh.py` ou `regras/rede.py`, chamar em `detectar` e descrever em `DESCRICOES`.
  - Novo cenário de ataque: adicionar ao `gerador.py`, rodar `python -m sentinela gerar` e atualizar o teste `test_encontra_exatamente_os_ataques_plantados`.
- **Rotina de verificação:** conferir a aba Actions depois de cada push.
- **Antes de alterar:** rode `pytest` e `ruff check .`.
- **Depois de alterar:**
  - O Streamlit Cloud atualiza sozinho a cada push na `main`.
  - Atualize esta documentação e o histórico de versões.

## 8. Solução de problemas

| Sintoma | Causa provável | O que fazer |
|---|---|---|
| Painel diz que o app está dormindo | O Streamlit Cloud desliga apps depois de um período sem acesso | Clicar em "Yes, get this app back up" |
| Nenhum evento lido do meu auth.log | Formato diferente (outro serviço, outro idioma) | Ver as linhas ignoradas na aba "Como funciona" e ajustar a regex em `leitura.py` |
| Datas no ano errado | O auth.log clássico não grava o ano | Informar o ano na barra lateral ou com `--ano` |
| Muitos alertas de horário incomum | Logs com menos de 7 dias | Enviar logs mais longos ou reduzir os dias de aprendizado |
| Deploy falhou no Streamlit Cloud | Dependência ou versão do Python | Abrir "Manage app → Logs"; conferir `requirements.txt` e Python 3.12 |

## 9. Segurança e limites

- **Dados sensíveis:**
  - Logs reais contêm IPs e nomes de usuário. Os arquivos enviados ao painel são processados só na memória da sessão e não são salvos.
  - Mesmo assim, não envie logs de produção da empresa a um app público. Para isso, rode localmente.
- **Dados de exemplo:** são todos simulados. Os IPs de ataque usam faixas da RFC 5737 e os visitantes, a faixa 100.64.0.0/10. Nenhum endereço real é acusado.
- **Credenciais:** o projeto não usa nenhuma.
- **Limites:**
  - O Streamlit Cloud gratuito tem memória limitada. Logs muito grandes devem ser analisados localmente pela linha de comando.
  - O upload no painel tem limite padrão de 200 MB por arquivo.
- **Riscos conhecidos:** regras baseadas em limites geram falsos positivos (ex.: alguém que esqueceu a senha e tentou 10 vezes) e falsos negativos (ataques lentos, abaixo dos limites). Por isso os limites são ajustáveis e cada alerta traz as evidências.

## 10. Referência técnica

**Campos das tabelas.**

| Tabela | Colunas |
|---|---|
| Logins (auth) | momento, host, resultado (falha/sucesso), usuario, usuario_existe, ip, metodo, linha |
| Requisições (web) | momento, ip, metodo, caminho, status, bytes, agente, linha |
| Alertas | id, regra, severidade, inicio, fim, origem, ip, usuario, eventos, descricao, mitre, mitre_nome |

**Constantes e parâmetros** (`config.Limites`).

| Nome | Padrão | Efeito |
|---|---|---|
| `forca_bruta_falhas` / `forca_bruta_pausa_s` | 10 / 60 | Falhas mínimas e pausa máxima da rajada |
| `forca_bruta_max_usuarios` | 4 | Acima disso, conta como spraying |
| `spraying_usuarios` / `spraying_pausa_s` | 5 / 300 | Usuários mínimos e pausa máxima |
| `sucesso_falhas_antes` / `sucesso_janela_min` | 5 / 10 | Falhas antes do login e janela em minutos |
| `aprendizado_dias` | 7 | Dias usados para aprender o horário normal |
| `madrugada_inicio` / `madrugada_fim` | 0 / 5 | Faixa de horário avaliada |
| `folga_horas` | 1 | Tolerância em volta das horas aprendidas |
| `varredura_404` / `varredura_sensiveis` / `varredura_pausa_s` | 20 / 3 / 60 | Gatilhos da varredura web |

**Glossário.**

- **SOC:** Security Operations Center, o time que monitora e responde a incidentes.
- **Blue Team:** o time de defesa.
- **MITRE ATT&CK:** catálogo público de táticas e técnicas de ataque, usado para classificar alertas.
- **Força bruta / password spraying:** muitas senhas em uma conta / poucas senhas em muitas contas.
- **IoC:** indicador de comprometimento, por exemplo um IP conhecido por ataques.
- **auth.log:** arquivo do Linux que registra autenticações, como os logins SSH.
- **access.log:** arquivo do servidor web com cada requisição recebida.

## Histórico de versões

| Versão | Data | Autor | O que mudou |
|---|---|---|---|
| 1.0 | 30/11/2026 | Caio Viol de Moraes | Versão inicial |
