# Entrada de Portfólio — Deception Loop

Trechos prontos para copiar no seu site pessoal. Escolha o formato conforme a stack.

> **Links já preenchidos, é só copiar:**
> App: <https://deception-loop.streamlit.app> · Código: <https://github.com/ptkthg/deception-loop>
>
> ⚠️ Confirme que o app está com visibilidade **pública** no painel do Streamlit Cloud
> (*Settings → Sharing*). Se estiver privado, o link cai numa tela de login — veja
> [DEPLOY.md](DEPLOY.md#visibilidade-do-app).

---

## Sobre os números

As métricas abaixo são **medidas**, não estimadas. Vale saber o que cada uma significa,
porque a diferença aparece se alguém perguntar numa entrevista:

| Métrica | Valor real | O que foi medido |
|---|---|---|
| Tempo de resposta | **19 ms** (mediana de 12 execuções; p95 = 23 ms; máx. = 37 ms) | Da escrita na isca até as duas regras gravadas em disco |
| Ciclo de validação completo | **~1,1 s** | As 10 verificações do `main.py simulate`, incluindo compilar a regra YARA e casá-la contra o arquivo |
| Testes | **189 passando, 1 pulado** | `pytest` na suíte completa. O pulado valida sintaxe de shell script e se auto-pula em máquinas sem `bash` |

Se preferir uma frase única e conservadora para o portfólio, **"resposta automática em
menos de 1,2 segundo"** é verdadeira e cobre o ciclo inteiro com validação. Mas o número
forte é o de 19 ms — e ele se sustenta, porque o benchmark está no repositório.

Reproduza a medição a qualquer momento:

```bash
pytest                    # 189 passando
python main.py simulate   # ciclo completo com as 10 verificações
```

---

## 1. Markdown (README de portfólio, Notion, Dev.to)

```markdown
### Deception Loop — Autonomous SOAR & Deception Platform

Plataforma de segurança que usa **armadilhas digitais** para detectar invasores e criar
proteções automaticamente. Quando alguém toca num arquivo-isca, o sistema identifica a
ameaça e gera as defesas — assinatura de antivírus e bloqueio de firewall — em
**milissegundos**, sem esperar por um analista.

`Python 3.13` · `Streamlit` · `YARA` · `Cybersecurity / SOAR` · `Pytest` · `Watchdog`

| ⚡ Resposta | 🧪 Testes | 🛡️ Proteções |
|---|---|---|
| 19 ms (mediana) | 189 automatizados, 100% aprovados | YARA por hash SHA256 + Firewall |

[**Ver Projeto Online**](https://deception-loop.streamlit.app) · [**Código no GitHub**](https://github.com/ptkthg/deception-loop)

![Demonstração](https://raw.githubusercontent.com/ptkthg/deception-loop/main/media/demo_deception_loop.gif)
```

---

## 2. HTML puro

```html
<article class="projeto-card">
  <header>
    <h3>Deception Loop — Autonomous SOAR &amp; Deception Platform</h3>
    <p class="resumo">
      Plataforma de segurança que usa <strong>armadilhas digitais</strong> para detectar
      invasores e criar proteções automaticamente em milissegundos, sem intervenção humana.
    </p>
  </header>

  <ul class="tags">
    <li>Python 3.13</li>
    <li>Streamlit</li>
    <li>YARA</li>
    <li>Cybersecurity / SOAR</li>
    <li>Pytest</li>
    <li>Watchdog</li>
  </ul>

  <dl class="metricas">
    <div><dt>⚡ Tempo de resposta</dt><dd>19 ms <small>(mediana medida)</small></dd></div>
    <div><dt>🧪 Testes automatizados</dt><dd>189 <small>(100% aprovados)</small></dd></div>
    <div><dt>🛡️ Proteções geradas</dt><dd>YARA (SHA256) + Firewall</dd></div>
  </dl>

  <!-- Vídeo: o GIF funciona em qualquer lugar; o .webm exige hospedagem própria -->
  <figure class="demo">
    <img
      src="https://raw.githubusercontent.com/ptkthg/deception-loop/main/media/demo_deception_loop.gif"
      alt="Deception Loop detectando uma invasão e gerando defesas automaticamente"
      loading="lazy" width="800" height="450">
    <figcaption>
      🎥 Demonstração do Deception Loop em ação — respostas defensivas automáticas
      em menos de 1,2 segundo.
    </figcaption>
  </figure>

  <nav class="acoes">
    <a class="btn btn-primario" href="https://deception-loop.streamlit.app"
       target="_blank" rel="noopener noreferrer">Ver Projeto Online</a>
    <a class="btn btn-secundario" href="https://github.com/ptkthg/deception-loop"
       target="_blank" rel="noopener noreferrer">Código no GitHub</a>
  </nav>
</article>
```

### CSS de apoio (opcional, tema escuro)

```css
.projeto-card {
  --acento: #06B6D4;
  background: linear-gradient(160deg, #1E293B, #0F172A);
  border: 1px solid #334155;
  border-radius: 14px;
  padding: 1.75rem;
  color: #E2E8F0;
  font-family: 'Inter', system-ui, sans-serif;
  max-width: 900px;
}
.projeto-card h3 { margin: 0 0 .5rem; font-size: 1.4rem; letter-spacing: -.02em; }
.projeto-card .resumo { color: #94A3B8; line-height: 1.6; margin: 0 0 1.25rem; }

.tags { display: flex; flex-wrap: wrap; gap: .5rem; list-style: none; padding: 0; margin: 0 0 1.5rem; }
.tags li {
  font-size: .75rem; font-weight: 600; letter-spacing: .04em;
  padding: .3rem .7rem; border-radius: 999px;
  color: var(--acento); background: rgba(6,182,212,.12);
  border: 1px solid rgba(6,182,212,.3);
}

.metricas { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 1rem; margin: 0 0 1.5rem; }
.metricas div { background: rgba(15,23,42,.6); border: 1px solid #334155; border-top: 2px solid var(--acento); border-radius: 10px; padding: .9rem 1rem; }
.metricas dt { font-size: .7rem; text-transform: uppercase; letter-spacing: .1em; color: #64748B; margin-bottom: .35rem; }
.metricas dd { margin: 0; font-family: 'JetBrains Mono', monospace; font-size: 1.35rem; font-weight: 700; color: var(--acento); }
.metricas dd small { display: block; font-size: .72rem; font-weight: 400; color: #64748B; font-family: 'Inter', sans-serif; }

.demo img { width: 100%; height: auto; border-radius: 10px; border: 1px solid #334155; display: block; }
.demo figcaption { color: #94A3B8; font-size: .85rem; margin-top: .6rem; text-align: center; }

.acoes { display: flex; gap: .75rem; flex-wrap: wrap; margin-top: 1.5rem; }
.btn { padding: .7rem 1.3rem; border-radius: 9px; font-weight: 600; font-size: .9rem; text-decoration: none; transition: all .18s ease; }
.btn-primario { background: linear-gradient(100deg, #06B6D4, #6366F1); color: #04121A; }
.btn-primario:hover { transform: translateY(-2px); box-shadow: 0 10px 28px rgba(6,182,212,.4); }
.btn-secundario { border: 1px solid #334155; color: #E2E8F0; }
.btn-secundario:hover { border-color: var(--acento); color: #fff; }
```

---

## 3. React + Tailwind

```jsx
const PROJETO = {
  titulo: "Deception Loop — Autonomous SOAR & Deception Platform",
  resumo:
    "Plataforma de segurança que usa armadilhas digitais para detectar invasores e " +
    "criar proteções automaticamente em milissegundos, sem intervenção humana.",
  tags: ["Python 3.13", "Streamlit", "YARA", "Cybersecurity / SOAR", "Pytest", "Watchdog"],
  metricas: [
    { icone: "⚡", rotulo: "Tempo de resposta", valor: "19 ms", nota: "mediana medida" },
    { icone: "🧪", rotulo: "Testes automatizados", valor: "189", nota: "100% aprovados" },
    { icone: "🛡️", rotulo: "Proteções geradas", valor: "YARA + FW", nota: "por hash SHA256" },
  ],
  demo: "https://raw.githubusercontent.com/ptkthg/deception-loop/main/media/demo_deception_loop.gif",
  online: "https://deception-loop.streamlit.app",
  repo: "https://github.com/ptkthg/deception-loop",
};

export default function DeceptionLoopCard() {
  return (
    <article className="mx-auto max-w-3xl rounded-2xl border border-slate-700 bg-gradient-to-br from-slate-800 to-slate-900 p-7 text-slate-200">
      <h3 className="text-2xl font-bold tracking-tight text-white">{PROJETO.titulo}</h3>
      <p className="mt-2 leading-relaxed text-slate-400">{PROJETO.resumo}</p>

      <ul className="mt-5 flex flex-wrap gap-2">
        {PROJETO.tags.map((tag) => (
          <li
            key={tag}
            className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-semibold tracking-wide text-cyan-400"
          >
            {tag}
          </li>
        ))}
      </ul>

      <dl className="mt-6 grid gap-3 sm:grid-cols-3">
        {PROJETO.metricas.map((m) => (
          <div
            key={m.rotulo}
            className="rounded-xl border border-slate-700 border-t-2 border-t-cyan-500 bg-slate-900/60 p-4"
          >
            <dt className="text-[0.65rem] font-semibold uppercase tracking-widest text-slate-500">
              {m.icone} {m.rotulo}
            </dt>
            <dd className="mt-1 font-mono text-2xl font-bold text-cyan-400">{m.valor}</dd>
            <dd className="text-xs text-slate-500">{m.nota}</dd>
          </div>
        ))}
      </dl>

      <figure className="mt-6">
        <img
          src={PROJETO.demo}
          alt="Deception Loop detectando uma invasão e gerando defesas automaticamente"
          loading="lazy"
          width={800}
          height={450}
          className="w-full rounded-xl border border-slate-700"
        />
        <figcaption className="mt-2 text-center text-sm text-slate-400">
          🎥 Demonstração do Deception Loop em ação — respostas defensivas automáticas
          em menos de 1,2 segundo.
        </figcaption>
      </figure>

      <nav className="mt-6 flex flex-wrap gap-3">
        <a
          href={PROJETO.online}
          target="_blank"
          rel="noopener noreferrer"
          className="rounded-lg bg-gradient-to-r from-cyan-500 to-indigo-500 px-5 py-2.5 font-semibold text-slate-900 transition hover:-translate-y-0.5 hover:shadow-lg hover:shadow-cyan-500/40"
        >
          Ver Projeto Online
        </a>
        <a
          href={PROJETO.repo}
          target="_blank"
          rel="noopener noreferrer"
          className="rounded-lg border border-slate-700 px-5 py-2.5 font-semibold text-slate-200 transition hover:border-cyan-500 hover:text-white"
        >
          Código no GitHub
        </a>
      </nav>
    </article>
  );
}
```

---

## 4. Vídeo em alta resolução (opcional)

O GIF acima é a opção sem atrito: funciona em README, Notion, LinkedIn e qualquer site.

Para vídeo com qualidade maior, gere o `.webm` e hospede em algum lugar (o arquivo fica
fora do repositório por peso):

```bash
python record_web_demo.py          # gera media/demo_streamlit_deception_loop.webm
```

E então embuta:

```html
<video controls muted loop playsinline poster="/img/deception-loop-capa.jpg" width="800">
  <source src="/videos/deception-loop.webm" type="video/webm">
  Seu navegador não suporta vídeo. <a href="/videos/deception-loop.webm">Baixe aqui.</a>
</video>
```

> **`<video>` não funciona com caminho relativo no README do GitHub** — por isso o
> projeto usa GIF lá. Num site próprio, o `<video>` é melhor: menor e com controles.

---

## 5. Texto curto para LinkedIn / currículo

> **Deception Loop — Autonomous SOAR & Deception Platform**
> Desenvolvi uma ferramenta de cibersegurança que transforma arquivos-isca em geradores
> automáticos de defesa. Ao detectar acesso não autorizado, ela extrai o indicador de
> comprometimento, gera uma regra YARA validada por compilação e um script de bloqueio de
> firewall — mediana de 19 ms entre a detecção e as regras em disco. Python, Streamlit,
> YARA e watchdog, com 189 testes automatizados e painel web voltado a público não técnico.
> Mapeada contra 7 técnicas do MITRE ATT&CK.

---

## 6. Perguntas que podem aparecer numa entrevista

**"Por que a regra usa hash em vez do nome do arquivo?"**
Porque nome se troca com um `rename`. A condição usa `hash.sha256(0, filesize)`, então a
regra identifica o arquivo pelo conteúdo e detecta cópias renomeadas em qualquer host.

**"Como você evita falso positivo?"**
A isca não tem valor legítimo — ninguém autorizado tem motivo para abri-la, então qualquer
interação já é suspeita. Além disso, o gerador recusa arquivos de 0 byte: uma regra com
`filesize == 0` casaria com todo arquivo vazio do parque. Esse caso aparece de verdade,
porque o Windows cria o arquivo antes de gravar o conteúdo.

**"O que acontece se o template quebrar?"**
A regra é validada com `yara.compile()` **antes** de tocar o disco. Nenhum `.yar` inválido
chega a `rules/`, e há teste garantindo isso.

**"Isso bloqueia o atacante sozinho?"**
Não, e é deliberado. Os scripts de firewall são **gerados, nunca executados**. Bloqueio
automático de IP é risco: um falso positivo derruba acesso legítimo, e quem descobrir a
isca pode forjar eventos para provocar negação de serviço contra a própria organização.
A execução é decisão consciente do operador.
