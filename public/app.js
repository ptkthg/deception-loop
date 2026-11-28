'use strict';

const $ = (id) => document.getElementById(id);
let events = 0;
let artifacts = [];
let objectUrls = [];
let busy = false;

function feedback(message, error = false) {
  $('feedback').textContent = message;
  $('feedback').classList.toggle('error', error);
}

function resetUrls() {
  objectUrls.forEach((url) => URL.revokeObjectURL(url));
  objectUrls = [];
}

function renderArtifacts() {
  resetUrls();
  $('artifacts').replaceChildren();
  for (const artifact of artifacts) {
    const card = document.createElement('article');
    card.className = 'artifact';
    const header = document.createElement('div');
    header.className = 'artifact-header';
    const info = document.createElement('div');
    const title = document.createElement('h3');
    title.textContent = artifact.name;
    const type = document.createElement('span');
    type.className = 'artifact-type';
    type.textContent = artifact.kind === 'YARA' ? 'YARA · compilação aprovada' : 'Firewall · revisão necessária';
    info.append(title, type);
    const actions = document.createElement('div');
    actions.className = 'artifact-actions';
    const download = document.createElement('a');
    const url = URL.createObjectURL(new Blob([artifact.content], { type: 'text/plain;charset=utf-8' }));
    objectUrls.push(url);
    download.href = url;
    download.download = artifact.name;
    download.textContent = 'Baixar arquivo';
    download.setAttribute('aria-label', 'Baixar ' + artifact.name);
    const copy = document.createElement('button');
    copy.type = 'button';
    copy.textContent = 'Copiar';
    copy.setAttribute('aria-label', 'Copiar ' + artifact.name);
    copy.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(artifact.content);
        feedback('Código copiado: ' + artifact.name);
      } catch {
        feedback('Não foi possível acessar a área de transferência. Use Baixar arquivo.', true);
      }
    });
    actions.append(download, copy);
    header.append(info, actions);
    const details = document.createElement('details');
    const summary = document.createElement('summary');
    summary.textContent = 'Inspecionar código';
    const pre = document.createElement('pre');
    pre.tabIndex = 0;
    pre.setAttribute('aria-label', 'Código de ' + artifact.name);
    const code = document.createElement('code');
    code.textContent = artifact.content;
    pre.append(code);
    details.append(summary, pre);
    card.append(header, details);
    $('artifacts').append(card);
  }
  if (!artifacts.length) {
    const empty = document.createElement('p');
    empty.className = 'empty';
    empty.textContent = 'Nenhum artefato nesta aba. Comece pela simulação ou informe um hash externo.';
    $('artifacts').append(empty);
  }
  $('artifact-count').textContent = String(artifacts.length);
  $('nav-count').textContent = String(artifacts.length);
  $('clear-session').hidden = !artifacts.length;
}

function renderResult(result) {
  events += 1;
  $('event-count').textContent = String(events);
  $('latency').replaceChildren(document.createTextNode(String(result.elapsed_ms) + ' '));
  const unit = document.createElement('small');
  unit.textContent = 'ms';
  $('latency').append(unit);
  $('console-empty').hidden = true;
  $('run-state').textContent = result.mode === 'simulation' ? 'Simulação concluída' : 'Hash processado';
  $('run-log').replaceChildren();
  result.steps.forEach((step, index) => {
    const li = document.createElement('li');
    const number = document.createElement('span');
    number.textContent = String(index + 1).padStart(2, '0');
    const text = document.createElement('span');
    text.textContent = step;
    li.append(number, text);
    $('run-log').append(li);
  });
  $('test-result').hidden = false;
  $('test-result').textContent = result.mode === 'simulation'
    ? 'Controle aprovado: a isca foi detectada; a amostra benigna, descartada.'
    : 'Sintaxe aprovada pelo YARA. Correspondência com arquivo não testada.';
  // Keep memory and DOM bounded; no data is saved across visitors or reloads.
  artifacts = [...result.artifacts, ...artifacts].slice(0, 20);
  renderArtifacts();
  feedback(result.artifacts.length + ' artefato(s) gerado(s). Você pode inspecionar e baixar em Proteções geradas.');
}

async function submit(event, payload) {
  event.preventDefault();
  if (busy) return;
  busy = true;
  const buttons = [...document.querySelectorAll('form button[type="submit"]')];
  const button = event.currentTarget.querySelector('button[type="submit"]');
  const label = button.textContent;
  buttons.forEach((item) => { item.disabled = true; });
  button.textContent = 'Gerando e validando…';
  $('run-state').textContent = 'Processando…';
  try {
    const response = await fetch('/api', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload), signal: AbortSignal.timeout(30000) });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || 'A geração não foi concluída.');
    renderResult(result);
  } catch (error) {
    $('run-state').textContent = 'Falha na geração';
    feedback(error.name === 'TimeoutError' ? 'O servidor demorou a responder. Tente novamente.'
      : (error.message || 'Não foi possível conectar ao servidor. Tente novamente.'), true);
  } finally {
    busy = false;
    button.textContent = label;
    buttons.forEach((item) => { item.disabled = false; });
  }
}

$('simulation-form').addEventListener('submit', (event) => submit(event, {
  action: 'simulate', platform: $('platform').value, source_ip: $('source-ip').value.trim(),
}));
$('source-ip').addEventListener('input', () => $('source-ip').setCustomValidity(''));
$('source-ip').addEventListener('change', () => {
  const parts = $('source-ip').value.trim().split('.');
  const valid = parts.length === 4 && parts.every((part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255);
  $('source-ip').setCustomValidity(valid ? '' : 'Informe um IPv4 válido, como 192.0.2.10.');
});
$('hash-form').addEventListener('submit', (event) => {
  const payload = { action: 'hash', hash: $('hash').value.trim() };
  if ($('sample-name').value.trim()) payload.name = $('sample-name').value.trim();
  if ($('sample-size').value) payload.size = Number($('sample-size').value);
  submit(event, payload);
});
$('hash').addEventListener('input', () => $('hash').setCustomValidity(''));
$('hash').addEventListener('change', () => {
  $('hash').setCustomValidity(/^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i.test($('hash').value.trim())
    ? '' : 'Use 32, 40 ou 64 caracteres hexadecimais.');
});
$('clear-session').addEventListener('click', () => {
  artifacts = [];
  events = 0;
  renderArtifacts();
  $('event-count').textContent = '0';
  $('latency').textContent = '—';
  $('run-log').replaceChildren();
  $('console-empty').hidden = false;
  $('test-result').hidden = true;
  $('run-state').textContent = 'Aguardando evento';
  feedback('Sessão limpa. Os arquivos já baixados permanecem no seu computador.');
  $('simulation-form').querySelector('button').focus();
});

fetch('/api', { signal: AbortSignal.timeout(15000) }).then(async (response) => {
  const health = await response.json();
  if (!response.ok || !health.hash_module) throw new Error('YARA unavailable');
  $('engine-status').textContent = 'YARA ' + health.version + ' · motor disponível';
  $('engine-status').className = 'engine-status ready';
}).catch(() => {
  $('engine-status').textContent = 'Motor indisponível · tente uma nova execução';
  $('engine-status').className = 'engine-status unavailable';
});
