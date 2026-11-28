# Deception Loop

**Ferramenta de automação em segurança que fecha o ciclo entre engano e detecção.**

![Demonstração do Deception Loop em ação](media/demo_deception_loop.gif)

> ### 🎥 Assista à demonstração do Deception Loop em ação
> **Respostas defensivas automáticas em menos de 1,2 segundo** — na prática, a mediana
> medida é de **19 milissegundos** entre a isca ser tocada e as regras estarem gravadas
> em disco.

<p align="center">
  <a href="https://deception-loop.vercel.app"><img alt="App online na Vercel" src="https://img.shields.io/badge/Ver%20o%20painel%20online-deception--loop.vercel.app-06B6D4"></a>
</p>

<p align="center">
  <img alt="Python 3.12+" src="https://img.shields.io/badge/Python-3.12%20%7C%203.13-3776AB?logo=python&logoColor=white">
  <img alt="Streamlit" src="https://img.shields.io/badge/Streamlit-1.61-FF4B4B?logo=streamlit&logoColor=white">
  <img alt="YARA" src="https://img.shields.io/badge/YARA-4.5.4-4B275F">
  <a href="https://github.com/ptkthg/deception-loop/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ptkthg/deception-loop/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Licença" src="https://img.shields.io/badge/uso-defensivo%20%2F%20educacional-06B6D4">
</p>

O Deception Loop transforma arquivos-isca (*honeyfiles*) em geradores automáticos de
assinaturas. Quando um atacante toca a isca, a ferramenta não se limita a registrar o
alerta: ela extrai o indicador de comprometimento, gera uma regra YARA validada e um
script de bloqueio de firewall — em milissegundos, sem intervenção humana.

```bash
git clone https://github.com/ptkthg/deception-loop.git
cd deception-loop
python -m venv venv && .\venv\Scripts\Activate.ps1
pip install -r requirements-local.txt
python run_app.py          # painel web em http://localhost:8501
```

> O GIF acima é gerado pela própria automação de testes
> (`python record_web_demo.py --gif`), dirigindo o navegador de verdade sobre o app
> real. O vídeo em alta resolução (`.webm`) fica fora do repositório por peso; rode o
> script para produzi-lo.

---

## Demonstração pública na Vercel

**[Abrir o painel](https://deception-loop.vercel.app)** · [Guia de deploy](DEPLOY.md)

O painel público usa o mesmo motor Python e os mesmos templates da versão local.
Cada simulação cria bytes fictícios, calcula SHA-256, compila a regra YARA e testa
um caso positivo e um negativo. Também gera regras compiladas para hashes externos
MD5, SHA-1 e SHA-256 e permite baixar os artefatos. Scripts de firewall nunca são executados.

O monitoramento contínuo de diretórios continua na CLI e no Streamlit **local**.
A demonstração Vercel processa eventos simulados por requisição, sem monitorar arquivos
do visitante. Os últimos 20 artefatos ficam na aba e desaparecem ao recarregar.
O antigo endereço Streamlit entrou em hibernação; a Vercel é o endereço principal.

```bash
pip install -r requirements.txt
python -m api.index 8137  # painel web em http://127.0.0.1:8137
```

## O conceito: Deception-to-Detection Feedback Loop

Honeypots tradicionais são **passivos**. Registram o incidente e esperam que um analista
leia o log, extraia os indicadores e escreva as regras manualmente. Entre a intrusão e a
defesa existe uma lacuna medida em horas ou dias — exatamente o intervalo que o atacante
usa para se movimentar lateralmente.

O Deception Loop fecha essa lacuna convertendo **cada evento de engano em uma detecção
reutilizável**:

1. **Engano (Deception).** Arquivos-isca com nomes atraentes (`senhas_confidenciais.txt`)
   ficam em diretórios monitorados. Não têm valor legítimo — ninguém autorizado tem motivo
   para lê-los ou modificá-los. Por isso qualquer interação é, por definição, suspeita:
   a taxa de falso positivo tende a zero.
2. **Detecção (Detection).** O monitor calcula o SHA256 real do arquivo tocado e monta um
   IoC estruturado com caminho, tamanho, tipo de evento e origem.
3. **Resposta (Response).** O IoC alimenta um motor de templates que produz uma regra YARA
   (validada por compilação antes de tocar o disco) e um script de bloqueio de firewall.
4. **Retroalimentação (Feedback).** As regras geradas passam a proteger todo o parque.
   O ataque contra a isca **ensina o ambiente a se defender** contra a mesma ameaça em
   qualquer outro host.

### Onde isso se encaixa em SOAR

O projeto implementa o núcleo de um fluxo **SOAR** (*Security Orchestration, Automation
and Response*) em escopo reduzido e auditável:

| Pilar SOAR | Implementação no Deception Loop |
|---|---|
| **Orchestration** | `DeceptionLoopOrchestrator` une monitoramento e geração num único ciclo |
| **Automation** | Do evento à regra em disco sem intervenção humana |
| **Response** | Artefatos acionáveis: regra YARA para caça e script de bloqueio por IP |

> **Nota de operação.** Os scripts de firewall são **gerados, nunca executados** pela
> ferramenta. Bloqueio automático de IP é uma decisão de risco — um falso positivo pode
> derrubar acesso legítimo, e um atacante que descubra a isca pode forjar eventos para
> provocar negação de serviço contra endereços da sua própria organização. Todo script sai
> com o cabeçalho `REVISE ANTES DE EXECUTAR` e comandos idempotentes. A execução é uma
> decisão consciente do operador.

---

## Fluxo da arquitetura

```
   ┌───────────────┐
   │   ATACANTE    │  lê, copia ou modifica a isca
   └───────┬───────┘
           │
           ▼
   ┌────────────────────────────────────────────────────────────┐
   │  HONEYPOT  ──  honeypot/senhas_confidenciais.txt           │
   │  Arquivo sem valor legítimo: qualquer acesso é suspeito    │
   └───────┬────────────────────────────────────────────────────┘
           │  watchdog (Observer + FileSystemEventHandler)
           ▼
   ┌────────────────────────────────────────────────────────────┐
   │  IoC EXTRACTOR  ──  src/bait/monitor.py                    │
   │  · filtra temporários (.tmp, .swp, ~$…)                    │
   │  · descarta a leitura inicial via baseline de hashes       │
   │  · calcula o SHA256 real (com retry contra lock de escrita)│
   │  · monta o EventIoC                                        │
   └───────┬────────────────────────────────────────────────────┘
           │  EventIoC(sha256, file_name, file_size, source_ip, …)
           ▼
   ┌────────────────────────────────────────────────────────────┐
   │  RULE GENERATOR  ──  src/engine/rule_generator.py          │
   │  · renderiza os templates Jinja2                           │
   │  · escapa caracteres hostis (barras do Windows, aspas)     │
   │  · VALIDA com yara.compile() antes de gravar               │
   └───────┬────────────────────────────────────────────────────┘
           │
           ▼
   ┌────────────────────────────────────────────────────────────┐
   │  RULES/                                                    │
   │  ├── yara_<sha10>.yar               regra de caça          │
   │  └── firewall_block_<ip>.ps1|.sh    script de bloqueio     │
   └───────┬────────────────────────────────────────────────────┘
           │
           └──────────►  retroalimenta a defesa do parque
```

---

## Mapeamento MITRE ATT&CK

O Deception Loop atua sobre técnicas que necessariamente **tocam o sistema de arquivos** —
o ponto cego que a isca cobre.

| Técnica | ID | Como a ferramenta cobre |
|---|---|---|
| **File and Directory Discovery** | [T1083](https://attack.mitre.org/techniques/T1083/) | A isca tem nome atraente para reconhecimento. Enumerar o diretório é inofensivo, mas abrir ou copiar o arquivo produz evento de acesso e gera o IoC. |
| **Indicator Removal: File Deletion** | [T1070.004](https://attack.mitre.org/techniques/T1070/004/) | Tentativas de apagar rastros no diretório monitorado disparam eventos. A regra YARA gerada sobrevive à remoção do arquivo original: identifica por conteúdo, não por caminho. |
| **Data Destruction** | [T1485](https://attack.mitre.org/techniques/T1485/) | Sobrescrita ou corrupção da isca muda o hash e gera IoC `modified` imediato — sinal precoce de wiper. |
| **Data Encrypted for Impact** | [T1486](https://attack.mitre.org/techniques/T1486/) | Ransomware que cifra a isca altera o conteúdo e dispara o loop. Como a isca costuma ser alcançada cedo na varredura alfabética, funciona como *canary* de criptografia em massa. |
| **Data from Local System** | [T1005](https://attack.mitre.org/techniques/T1005/) | Coleta de credenciais em arquivos locais é o comportamento que a isca simula recompensar. |
| **Unsecured Credentials: Credentials In Files** | [T1552.001](https://attack.mitre.org/techniques/T1552/001/) | A isca contém credenciais falsas em formato realista, atraindo exatamente essa técnica. |
| **Exfiltration Over C2 Channel** | [T1041](https://attack.mitre.org/techniques/T1041/) | O script de firewall gerado bloqueia o IP de origem associado ao IoC. |

### Cobertura defensiva

| Contramedida | ID |
|---|---|
| **Decoy File** | [M1056 Pre-compromise](https://attack.mitre.org/mitigations/M1056/) / [DTE0018 Detonate Malware](https://engage.mitre.org/) |
| **File Monitoring** | [DS0022 File Access / File Modification](https://attack.mitre.org/datasources/DS0022/) |

---

## Instalação

**Requisito: Python 3.12 ou 3.13, em 64 bits.**

> **Por que não 3.14:** o `yara-python` não publica *wheel* pré-compilada para 3.14. O `pip`
> tenta compilar do código-fonte e falha sem o Visual Studio Build Tools.
>
> **Por que 64 bits:** o `pandas` e o `pyarrow` — dependências do Streamlit — **não publicam
> wheel para Windows 32-bit em nenhuma versão**. Num Python 32-bit o painel web é impossível
> de instalar. A CLI sozinha funciona em 32 bits.

```bash
# 1. Clone o repositório
git clone <url-do-repositorio> deception-loop
cd deception-loop

# 2. Crie o ambiente virtual
python -m venv venv
```

**Ative o ambiente:**

```powershell
# Windows (PowerShell)
.\venv\Scripts\Activate.ps1

# Se a política de execução bloquear:
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

```bash
# Windows (cmd)
venv\Scripts\activate.bat

# Linux / macOS
source venv/bin/activate
```

**Instale as dependências:**

```bash
pip install --upgrade pip

# Apenas para usar a ferramenta:
pip install -r requirements-local.txt

# Para desenvolver, testar e gravar as demonstrações:
pip install -r requirements-dev.txt
playwright install chromium      # só se for usar record_web_demo.py
```

As dependências ficam separadas: a Vercel instala apenas o motor em `requirements.txt`;
CLI e Streamlit local usam `requirements-local.txt`; pytest e Playwright ficam em
`requirements-dev.txt`.

**Verifique a instalação:**

```bash
pytest                    # suíte completa; um teste de bash pode ser pulado no Windows
python main.py simulate   # simulação end-to-end, deve reportar SIMULACAO OK
python run_app.py         # painel web em http://localhost:8501
```

### Dependências

| Pacote | Arquivo | Papel |
|---|---|---|
| `watchdog` | runtime | Observação do sistema de arquivos (`ReadDirectoryChangesW` no Windows, `inotify` no Linux) |
| `jinja2` | runtime | Motor de templates das regras |
| `yara-python` | runtime | Validação por compilação e casamento das regras geradas |
| `rich` | runtime | Interface de terminal (painéis, tabelas, atualização ao vivo) |
| `streamlit` | runtime | Painel web para público não técnico |
| `pytest` | dev | Suíte de testes |
| `playwright` | dev | Automação de navegador para gravar as demonstrações |

---

## Como usar

O projeto oferece duas interfaces sobre o mesmo motor:

| Interface | Para quem | Comando |
|---|---|---|
| 🖥️ **Painel web** | Executivos, gestores, clientes — público não técnico | `python run_app.py` |
| ⌨️ **CLI** | Analistas de segurança, automação, CI | `python main.py <comando>` |

---

## 🖥️ Painel web (dashboard)

Interface visual desenhada para quem **não é da área de tecnologia**. Traduz o ciclo
técnico em linguagem de negócio, com storytelling visual e explicações de cada termo.

**Forma recomendada** — funciona com ou sem o venv ativado:

```powershell
python run_app.py
```

O `run_app.py` localiza o interpretador do venv, confere se as dependências estão lá e
delega para o Streamlit. Sem ele, dois tropeços são comuns: `streamlit` não existe no PATH
quando o venv não foi ativado, e `python` pode resolver para o Python do sistema, que não
tem as dependências instaladas.

**Forma direta** — exige o venv ativado:

```powershell
.\venv\Scripts\Activate.ps1
streamlit run app.py
```

Nos dois casos o navegador abre sozinho em `http://localhost:8501`.

> Se o navegador não abrir, confira se `.streamlit/config.toml` tem `headless = false`.
> Com `headless = true` o servidor sobe normalmente, mas o Streamlit não abre o navegador —
> nesse caso basta acessar a URL manualmente.

> **Acesso restrito à máquina local por padrão.** O arquivo `.streamlit/config.toml`
> força `address = "localhost"`. O padrão do Streamlit é escutar em `0.0.0.0`, o que
> publicaria o painel — com os detalhes de detecção e o conteúdo das regras — para toda a
> rede local. Para acesso remoto deliberado, use `streamlit run app.py --server.address 0.0.0.0`
> e proteja com VPN ou proxy reverso autenticado.

### O que o painel mostra

**📊 Painel Principal** — três cartões grandes de métrica: status da armadilha
(🟢 monitorando / 🔴 invasão detectada), tempo de resposta em segundos e total de proteções
criadas. Abaixo, a história do ataque em três etapas visuais:

```
🪤 Isca Tocada  ➔  🔍 Análise Automática  ➔  🛡️ Escudo Gerado
```

E o botão **▶️ Simular Invasão em 1 Clique**, que executa um ataque falso e mostra cada
etapa acontecendo ao vivo.

**📰 Linha do Tempo da Invasão** — cada tentativa vira um cartão em formato de feed, com
horário, o que a pessoa tentou fazer em português simples, a origem do acesso e a ação
defensiva tomada. Detalhes técnicos ficam numa sanfona opcional.

**🛡️ Proteções Criadas** — lista as regras de `rules/` com explicação em linguagem de
negócio. Exemplo do texto exibido para uma regra YARA:

> *"Esta proteção funciona como a ficha criminal do arquivo. Ela guarda a impressão digital
> exata do conteúdo, então qualquer outro computador da empresa passa a reconhecer esse mesmo
> arquivo mesmo que o invasor troque o nome dele."*

Cada item traz a sanfona **⚙️ Ver Código Técnico** para quem quiser o código-fonte da regra.

**❓ Como Funciona** — a analogia da carteira falsa deixada na mesa, mais um glossário dos
termos que aparecem na tela.

### Princípios de design aplicados

| Princípio | Implementação |
|---|---|
| **Paleta SOC dark** | Fundo `#0B0F17`, cards `#1E293B` com borda `#334155`, acentos ciano `#06B6D4`, esmeralda `#10B981` e carmim `#EF4444` |
| **Tipografia** | `Inter` para texto, `JetBrains Mono` para métricas, hashes e código |
| **Código de cores** | verde = seguro · vermelho = invasor detectado · ciano = escudo criado |
| **LED pulsante** | `@keyframes` no indicador de status: esmeralda em operação, carmim sob ameaça, apagado em pausa — respeitando `prefers-reduced-motion` |
| **Glassmorphism** | Cards com `backdrop-filter`, raio de 12px, filete de acento de 2px no topo e elevação no hover |
| **Linguagem simples** | "Digital Única do Arquivo (Hash)" em vez de "SHA256"; "Bloqueio de rede" em vez de "regra de firewall" |
| **Tooltips** | Ícone (?) nativo do Streamlit ao lado de cada termo técnico |
| **Ícones vetoriais** | SVG de traço fino no lugar de emojis, em `src/ui/components.py` |
| **Segurança por padrão** | A armadilha **inicia desligada** — o painel nunca começa vigiando disco sem consentimento explícito |

O CSS é injetado uma vez por rerun via `st.markdown`. Os seletores usam `data-testid`
sempre que possível: as classes que o Streamlit gera são ofuscadas e mudam entre versões,
enquanto os testids fazem parte da API de teste e são bem mais estáveis.

---

## ⌨️ Linha de comando

### `monitor` — loop contínuo

Inicia o ciclo completo com painel atualizado em tempo real a cada evento capturado.

```bash
python main.py monitor
```

```bash
# Origem e plataforma alvo personalizadas
python main.py monitor --source-ip 10.0.0.66 --platform linux_iptables

# Execução por tempo determinado (útil em CI)
python main.py monitor --duration 60

# Isca e saída em outros diretórios
python main.py --honeypot-dir /srv/iscas --rules-dir /etc/deception/rules monitor
```

O painel mostra hora, arquivo, tipo de evento, SHA256, e os nomes das duas regras geradas,
com contadores de IoCs, regras, descartes e falhas. `Ctrl+C` encerra e imprime o resumo.

### `simulate` — simulação de ataque end-to-end

Escreve um payload falso na isca e verifica o loop inteiro em 10 checagens: da criação da
regra ao casamento exato contra o payload, incluindo controle negativo contra falso positivo.

```bash
python main.py simulate            # limpa os artefatos ao final
python main.py simulate --keep     # preserva payload e regras para inspeção
```

Retorna código de saída `0` em sucesso e `1` em falha — pronto para *pipeline* de CI.

### `from-hash` — regras a partir de IoCs externos

Nem todo indicador vem da isca. Este subcomando converte hashes de feeds de inteligência,
relatórios ou de um colega em regras YARA, sem que o arquivo passe pelo honeypot.

```bash
# Um hash, com o tamanho conhecido
python main.py from-hash --hash 4fbdad01a4... --size 53 --name amostra.bin

# Só o hash: aceita MD5, SHA1 e SHA256, inferindo pelo comprimento
python main.py from-hash --hash d41d8cd98f00b204e9800998ecf8427e

# Em lote, a partir de uma lista
python main.py from-hash --arquivo iocs.csv
```

Formato da lista — uma entrada por linha, separada por vírgula, ponto e vírgula ou tab.
Comentários com `#` e cabeçalho de CSV são ignorados:

```
# feed do dia
hash,size,name
4fbdad01a46eae...,53,amostra.bin
d41d8cd98f00b204e9800998ecf8427e,,sem_tamanho.bin
da39a3ee5e6b4b0d3255bfef95601890afd80709
```

> **Sobre o tamanho.** É opcional, mas vale informar quando você tem. O YARA descarta o
> arquivo pelo tamanho antes de calcular o hash, que é caro — numa varredura de milhares
> de arquivos isso muda bastante o tempo. Sem ele a regra continua correta, só mais lenta.

As regras saem como `yara_ioc_<hash>.yar`, com o nome `DL_IoC_*`, para distinguir das
regras de isca (`DL_Bait_*`).

> Este caminho depende do módulo `hash` do YARA e não tem alternativa: sem o arquivo em
> mãos, não há como usar os bytes do cabeçalho. Veja [DEPLOY.md](DEPLOY.md) se o seu
> `yara-python` foi compilado sem OpenSSL.

### `list-rules` — inventário das regras geradas

Varre `rules/`, lê os metadados dos `.yar` e dos scripts `.ps1`/`.sh` e apresenta a tabela
consolidada.

```bash
python main.py list-rules
```

```
Regras geradas em D:\Projetos\Nova pasta\rules
┌────────────────────────┬──────────────┬─────────────────────┬───────────────┬─────────────────────┐
│ Nome da Regra          │ Tipo         │ SHA256 alvo         │ IP bloqueado  │ Data de Criacao     │
├────────────────────────┼──────────────┼─────────────────────┼───────────────┼─────────────────────┤
│ DL_Block_192_168_1_100 │ Firewall/Win │ 47c8089e6069bbb5... │ 192.168.1.100 │ 2026-08-14 18:14:55 │
│ DL_Bait_47c8089e60     │ YARA         │ 47c8089e6069bbb5... │ 192.168.1.100 │ 2026-08-14 18:14:55 │
│ DL_Bait_9bb3429a44     │ YARA         │ 9bb3429a44999816... │ 192.168.1.100 │ 2026-08-14 18:14:37 │
└────────────────────────┴──────────────┴─────────────────────┴───────────────┴─────────────────────┘
```

### Simulação direta (sem a CLI)

```bash
python tests/simulate_attack.py
python tests/simulate_attack.py --keep
```

---

## Exemplo de regra gerada

```yara
import "hash"

rule DL_Bait_9bb3429a44
{
    meta:
        description = "Arquivo-isca 'payload_malicioso_fake.exe' created no honeypot - possivel exfiltracao"
        author      = "Deception Loop"
        date        = "2026-08-14T18:14:37-03:00"
        severity    = "high"
        source      = "deception-loop-bait"
        file_name   = "payload_malicioso_fake.exe"
        sha256      = "9bb3429a4499981669e32be48fa42c45f..."
        file_size   = 137
        source_ip   = "192.168.1.100"

    condition:
        filesize == 137 and hash.sha256(0, filesize) == "9bb3429a4499981669e32be48fa42c45f..."
}
```

A condição usa `hash.sha256` em vez do nome do arquivo de propósito: a regra identifica o
alvo **por conteúdo**, então detecta cópias renomeadas em qualquer ponto do parque. Uma
regra baseada em nome seria contornada com um simples `rename`.

---

## Arquitetura técnica

```
deception-loop/
├── app.py                       painel web (Streamlit) para público não técnico
├── run_app.py                   inicializador: resolve o interpretador do venv
├── main.py                      CLI com os subcomandos monitor / simulate / list-rules
├── .streamlit/config.toml       binding em 127.0.0.1, abertura do navegador, tema
├── honeypot/                    diretório da isca
│   └── senhas_confidenciais.txt arquivo-isca de demonstração (credenciais falsas)
├── rules/                       saída: regras YARA e scripts de bloqueio
├── src/
│   ├── bait/                    captura
│   │   ├── models.py            EventIoC — estrutura do indicador
│   │   └── monitor.py           HoneypotMonitor — observação e hashing
│   ├── ui/                      camada de apresentação do painel
│   │   ├── styles.py            paleta SOC dark e CSS customizado
│   │   └── components.py        ícones SVG e blocos visuais (topbar, cards, stepper)
│   ├── engine/                  processamento
│   │   ├── rule_generator.py    RuleGenerator — renderiza, valida e persiste
│   │   ├── rule_index.py        leitura dos metadados das regras (CLI + painel)
│   │   └── orchestrator.py      DeceptionLoopOrchestrator — une captura e geração
│   └── templates/               Jinja2
│       ├── yara_template.j2     regra YARA
│       └── firewall_template.j2 netsh / iptables / nftables
└── tests/                       suíte automatizada + simulação de ataque
```

### `app.py` — painel web

Streamlit reexecuta o script inteiro a cada interação, mas o monitor precisa de uma thread
de longa duração. A ponte entre os dois é `EstadoPainel`, guardado em `@st.cache_resource`
para sobreviver aos *reruns*: o watchdog escreve os eventos de sua thread, a interface lê da
thread principal, e todo acesso passa por um `Lock`. O resultado da simulação fica em
`st.session_state` — sem isso, o aviso de sucesso seria apagado pela atualização automática
de 2 segundos.

A leitura das regras vive em `src/engine/rule_index.py`, compartilhada com a CLI para que
`main.py list-rules` e o painel interpretem os artefatos exatamente da mesma forma.

### `src/bait` — captura

`EventIoC` é uma `dataclass` com `slots`, validada na construção. `HoneypotMonitor`
encapsula o `Observer` do watchdog e resolve três problemas que só aparecem em uso real:

- **Baseline de hashes.** As iscas existentes têm o hash registrado na inicialização. Um
  evento só vira IoC se o conteúdo *mudou* de fato — isso suprime a leitura inicial e
  também os eventos duplicados que o Windows dispara para uma única escrita.
- **Retry no hashing.** O evento do watchdog chega antes de o escritor liberar o *handle*.
  A leitura tenta 5 vezes com intervalo de 50 ms antes de desistir.
- **Rename de editores.** Editores salvam via arquivo temporário seguido de `rename`. O
  evento `moved` é tratado; sem isso, uma edição no Bloco de Notas passaria despercebida.

### `src/engine` — processamento

`RuleGenerator` renderiza, valida e persiste — **nessa ordem**. Nenhuma regra inválida
chega ao disco. Decisões relevantes:

- **`StrictUndefined` no Jinja2.** Variável ausente vira exceção, não string vazia. Sem
  isso, um template incompleto geraria silenciosamente uma regra malformada.
- **Escape de caracteres.** Caminhos do Windows (`D:\Projetos\…`) contêm barras invertidas,
  que o YARA interpreta como escape. Sem tratamento, `\n` viraria quebra de linha.
- **Rejeição de arquivo vazio.** Uma regra com `filesize == 0` casaria com **todo** arquivo
  vazio do parque. Como o Windows cria o arquivo antes de gravar o conteúdo, o watchdog
  observa esse estado transitório de 0 byte — `EmptyFileError` impede o falso positivo em massa.

`DeceptionLoopOrchestrator` liga os dois módulos e expõe `start()`, `stop()`, `is_running()`,
callbacks de notificação e contadores de diagnóstico.

### `src/templates` — templates Jinja2

Separar as regras do código permite ajustar o formato sem tocar na lógica. O template de
firewall cobre três plataformas (`netsh`, `iptables`, `nftables`) e gera comandos
idempotentes — `iptables -C` antes do `-A`, verificação de tabela existente no `nft`.

---

## Testes

```bash
pytest                    # suíte completa
pytest -v                 # detalhado
pytest tests/test_integration.py   # apenas integração
```

| Arquivo | Cobertura |
|---|---|
| `test_monitor.py` | Hashing SHA256 (vetor NIST), filtro de temporários, baseline, deduplicação, callbacks, observer real em thread |
| `test_rule_generator.py` | Renderização, compilação YARA, casamento e controle negativo, três plataformas de firewall, escape, templates ausentes e corrompidos |
| `test_integration.py` | Loop completo, ciclo de vida, robustez a callbacks defeituosos, múltiplos payloads |
| `test_app.py` | Índice de regras, tradução para linguagem de negócio, estado do painel sob concorrência, e abertura real da interface via `AppTest` do Streamlit |
| `simulate_attack.py` | Simulação end-to-end reutilizada pelo pytest e pela CLI |

Um teste é pulado automaticamente em máquinas sem `bash` funcional (valida a sintaxe do
script Linux gerado com `bash -n`).

---

## Limitações conhecidas

**`source_ip` é um valor de simulação.** O watchdog observa o sistema de arquivos local e
não expõe o *peer* de rede. Eventos locais recebem `192.168.1.100` por padrão
(configurável por `--source-ip`). Obter a origem real exige outra fonte: auditoria SMB,
Windows Event Log (evento 5145) ou um honeypot de rede. **Os scripts de firewall gerados
bloqueiam esse IP de simulação — revise antes de executar.**

**Um script de firewall por IP.** O nome `firewall_block_<ip>.ps1` é chaveado apenas pelo
endereço, então IoCs sucessivos da mesma origem sobrescrevem o mesmo arquivo, que sempre
reflete o evento mais recente. As regras YARA, ao contrário, acumulam uma por hash.

**Detecção por conteúdo, não por acesso.** A ferramenta reage a criação e modificação. Uma
leitura pura (cópia sem alteração) não gera evento de sistema de arquivos no Windows sem
auditoria SACL habilitada.

**O painel não substitui um SIEM.** Ele mostra os eventos da sessão em memória (últimos 200)
e as regras em disco. Não há banco de dados nem histórico persistente entre reinícios — ao
fechar o painel, a linha do tempo é perdida. As regras geradas, essas sim, permanecem em
`rules/`.

**Ambiente validado.** Windows 11, Python 3.13.15 (64-bit), `yara-python` 4.5.4,
Streamlit 1.61.1. O código não usa APIs específicas de plataforma; o Linux deve funcionar
via `inotify`, mas não foi exercitado nesta configuração.

---

## Aviso de uso

Projeto para **defesa, pesquisa e educação em segurança**. As credenciais no arquivo-isca
são fictícias e não concedem acesso a sistema algum. Os scripts de firewall alteram
configuração de rede e exigem privilégio administrativo: revise antes de executar e use
apenas em ambientes que você administra ou tem autorização por escrito para testar.

