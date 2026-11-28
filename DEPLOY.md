# Deploy do Deception Loop

Produção: **https://deception-loop.vercel.app**.

## Por que a hospedagem mudou

Em 28/11/2026, o endereço Streamlit mostrava hibernação por inatividade. A demonstração
foi adaptada para Vercel: interface estática e função Python por requisição. Não se
executa Streamlit/WebSocket ou watchdog permanente dentro da função serverless.

## Arquitetura

- `public/`: HTML/CSS/JS sem dependências de frontend ou scripts externos.
- `api/index.py`: handler HTTP Python, health check e limite de 16 KB por requisição.
- `src/web_demo.py`: adaptador isolado para o `RuleGenerator` e templates existentes.
- `.python-version`: Python 3.12; `requirements.txt`: Jinja2 e yara-python fixados.

Cada simulação cria bytes fictícios, calcula SHA-256, compila a regra YARA e testa
uma amostra positiva e uma negativa. O motor roda também para hashes externos MD5,
SHA-1 e SHA-256. Sem o arquivo original, essa operação só comprova compilação.

O servidor não monitora arquivos do visitante, não executa comandos de firewall,
não abre URLs e não usa credenciais externas. Cada requisição usa um diretório
temporário isolado e removido ao terminar. Os últimos 20 artefatos ficam apenas na
memória da aba do navegador; não há histórico compartilhado entre visitantes.

## Executar e testar

```bash
python -m venv .venv
# Ative o ambiente virtual conforme seu sistema operacional.
pip install -r requirements-local.txt pytest
python -m pytest -q
python -m api.index 8137
```

Abra http://127.0.0.1:8137. Para monitoramento real de diretórios e Streamlit local,
instale `requirements-local.txt` e execute `python run_app.py` ou `python main.py monitor`.
As ferramentas opcionais de gravação continuam em `requirements-dev.txt`.

## Publicar

```bash
npx vercel link --project deception-loop
npx vercel deploy --prod
```

`vercel.json` serve `public/` e `/api`, configura headers de segurança e limita o
pacote Python. `.vercelignore` evita o envio do venv, testes e mídia. O vínculo
`.vercel/project.json` não vai para o Git. O CI roda a suíte em Python 3.12/Linux.
A integração Git da Vercel publica `main`; faça push depois dos testes.

## Conferir produção

```bash
curl https://deception-loop.vercel.app/api
python scripts/smoke_public.py https://deception-loop.vercel.app
```

O health check deve retornar `status: ok`, `engine: yara-python` e `hash_module: true`.
O smoke test verifica três plataformas de firewall, três algoritmos e entradas inválidas.
Se o módulo hash do YARA estiver indisponível, a API retorna 503 em vez de declarar
validação. Esse módulo depende de OpenSSL; prefira a wheel Linux de yara-python.

## Limites

O tempo mostrado é o processamento no servidor, sem latência de rede. O IP é uma
origem simulada informada pelo visitante, não um atacante observado. Os scripts
gerados exigem revisão do IP e dos comandos antes de uso autorizado. Nenhum script
é executado pela aplicação. O Streamlit anterior não é mais o endereço de produção.

Referências: [runtime Python](https://vercel.com/docs/functions/runtimes/python) e
[funções em /api](https://vercel.com/docs/functions/runtimes/python/api-directory).
