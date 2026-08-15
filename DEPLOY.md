# Guia de Publicação

Como colocar o painel do Deception Loop no ar pelo **Streamlit Community Cloud**, de graça.

---

## Antes de começar

| Requisito | Como conferir |
|---|---|
| Código no GitHub | O repositório precisa estar publicado (veja o final deste guia) |
| Conta no Streamlit Cloud | [share.streamlit.io](https://share.streamlit.io) — entre com a conta do GitHub |
| `requirements.txt` na raiz | Já existe, contendo **apenas** as dependências de execução |
| `.streamlit/config.toml` | Já ajustado: não fixa `server.address` nem `server.port` |

> **Por que esses dois últimos importam.** O Cloud instala o `requirements.txt` e lê o
> `config.toml`. Se o requirements trouxesse `pytest` e `playwright`, o build ficaria bem
> mais lento sem ganho algum. E se o config fixasse `server.address = "127.0.0.1"`, o app
> subiria preso ao loopback do contêiner — inacessível pelo proxy da plataforma. As
> dependências de desenvolvimento moram no `requirements-dev.txt`, e a restrição de rede
> local é aplicada pelo `run_app.py`.

---

## Leia isto antes de publicar

O Deception Loop **vigia o sistema de arquivos** da máquina onde roda. No Streamlit Cloud,
essa máquina é um contêiner efêmero da nuvem — não a sua rede.

Isso significa que a versão publicada funciona como **vitrine e demonstração**, e não como
proteção real:

- A isca vigiada é a do contêiner, não a do seu servidor de arquivos.
- As regras geradas ficam no disco temporário do contêiner e **somem quando ele reinicia**.
- O botão "Simular Invasão" funciona normalmente — é o melhor caminho para demonstrar.
- O `source_ip` continua sendo o valor de simulação.

Para proteção de verdade, rode a CLI (`python main.py monitor`) na máquina que você quer
vigiar. A publicação serve para apresentar o projeto a quem não vai clonar o repositório.

---

## Passo a passo

### 1. Acesse o Streamlit Cloud

Vá a [share.streamlit.io](https://share.streamlit.io) e entre com **Continue with GitHub**.
Autorize o acesso aos seus repositórios quando o GitHub pedir.

### 2. Crie o app

Clique em **Create app** e depois em **Deploy a public app from GitHub**.

### 3. Preencha os campos

| Campo | Valor |
|---|---|
| **Repository** | `SEU-USUARIO/deception-loop` |
| **Branch** | `main` |
| **Main file path** | `app.py` |
| **App URL** | escolha um nome, ex.: `deception-loop` |

> Use `app.py`, **não** `run_app.py`. O `run_app.py` é um lançador que chama o Streamlit
> por subprocesso — útil no seu computador, desnecessário e problemático na nuvem, onde a
> plataforma já executa o Streamlit por você.

### 4. Escolha a versão do Python

Em **Advanced settings**, selecione **Python 3.12** ou **3.13**.

Isso não é opcional: o `yara-python` não publica pacote pré-compilado para versões mais
novas, e o build falha se a plataforma escolher outra.

### 5. Publique

Clique em **Deploy**. A primeira construção leva de 2 a 5 minutos, a maior parte
compilando o `yara-python`. Acompanhe o log pelo painel lateral.

Ao final, seu app fica em:

```
https://deception-loop.streamlit.app
```

### 6. Visibilidade do app

**Este passo é fácil de esquecer e quebra o link para quem não é você.**

Um app publicado pode exigir login. Se estiver assim, quem abrir a URL não vê o painel:
é redirecionado (HTTP 303) para `share.streamlit.io/-/auth/app`, uma tela de
autenticação. Para um link de portfólio, isso inutiliza o botão.

Confira pelo terminal, sem precisar abrir o navegador:

```bash
curl -s -o /dev/null -w "%{http_code}\n" https://deception-loop.streamlit.app/
```

| Resposta | Significado |
|---|---|
| `200` | Público — qualquer pessoa acessa |
| `303` | **Privado** — exige login, o link não serve para o portfólio |

Para tornar público: no painel do app, **⋮ → Settings → Sharing**, e mude quem pode ver
para **qualquer pessoa / público**. A mudança vale em segundos.

### 7. Registre a URL

A URL aparece no topo do painel, e você pode copiá-la em **⋮ → Copy app URL**.
Ela já está preenchida no `PORTFOLIO_ENTRY.md` e no `README.md` deste repositório.

Falta apenas apontá-la no GitHub, para o link aparecer na lateral do repositório:

```bash
gh repo edit ptkthg/deception-loop --homepage "https://deception-loop.streamlit.app"
```

---

## Se der errado

**O build falha no `yara-python`.** Quase sempre é a versão do Python. Volte em
*Settings → General* e fixe 3.12 ou 3.13.

**A regra YARA não compila: `invalid field name "sha256"`.** O módulo `hash` do YARA
depende do OpenSSL. A *wheel* do Windows já o embute, mas em Linux o `pip` compila o
`yara-python` do código-fonte — e sem o `libssl-dev` presente nesse momento, o módulo sai
sem os campos de criptografia. O `packages.txt` na raiz resolve, instalando as dependências
de sistema antes.

> ⚠️ **`packages.txt` não aceita comentários.** O Streamlit Cloud passa **cada linha**
> direto para o `apt-get install`. Uma linha começando com `#` vira uma tentativa de
> instalar um pacote chamado `#`, o apt sai com código diferente de zero e **o deploy
> inteiro falha** antes de o app subir — com dezenas de `E: Unable to locate package`
> no log. Só nomes de pacote, um por linha. Há um teste no projeto (`pytest`) que
> verifica isso.

Mesmo sem o `libssl-dev`, a ferramenta continua funcionando: ela detecta que o build do
YARA não expõe `hash.sha256` e passa a identificar o arquivo pelo tamanho exato mais os
primeiros bytes em hexadecimal. A identificação segue sendo por conteúdo, apenas não
criptográfica.

**O app sobe mas fica em branco.** Confira se o *Main file path* é `app.py`.

**Erro de importação de `src/`.** O `app.py` precisa estar na raiz do repositório, junto
da pasta `src/`. Não mova o arquivo.

**O app "dorme".** Apps gratuitos hibernam após alguns dias sem acesso. O primeiro
visitante depois disso espera o religamento. É comportamento normal do plano gratuito.

---

## Atualizando o app publicado

O Streamlit Cloud observa o repositório. Depois do primeiro deploy, basta:

```bash
git add .
git commit -m "feat: descreva a mudança"
git push
```

O app se reconstrói sozinho em poucos minutos.

---

## Se precisar de segredos no futuro

Este projeto não usa chaves de API. Se um dia precisar, **nunca** comite o arquivo — o
`.gitignore` já bloqueia `.streamlit/secrets.toml`. Configure pelo painel, em
*Settings → Secrets*, no formato TOML:

```toml
MINHA_CHAVE = "valor"
```

E leia no código com `st.secrets["MINHA_CHAVE"]`.

---

## Apêndice: publicando o repositório no GitHub

Se o repositório ainda não existe, com o [GitHub CLI](https://cli.github.com) autenticado:

```bash
gh auth login                 # apenas na primeira vez
gh repo create deception-loop --public --source=. --remote=origin --push
```

Sem o `gh`, crie o repositório vazio pela interface do GitHub (**sem** README, `.gitignore`
ou licença, para não conflitar) e então:

```bash
git remote add origin https://github.com/SEU-USUARIO/deception-loop.git
git branch -M main
git push -u origin main
```

---

## Alternativas de hospedagem

O Streamlit Cloud é o caminho mais curto, mas não o único:

| Plataforma | Observação |
|---|---|
| **Hugging Face Spaces** | Suporta Streamlit, com escolha de versão de Python |
| **Render / Railway** | Contêiner próprio; mais controle, exige `Dockerfile` |
| **Docker local** | O mais próximo do uso real, já que vigia o disco da sua máquina |

Comando de execução para plataformas genéricas:

```bash
streamlit run app.py --server.port $PORT --server.address 0.0.0.0
```
