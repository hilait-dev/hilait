(() => {
  'use strict';
  const $ = selector => document.querySelector(selector);
  const escaped = value => String(value ?? '').replace(/[&<>"']/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
  const agentText = (value, command) => escaped(visibleText(value, command));
  let token = sessionStorage.getItem('hilait-token') || '';
  const fragment = new URLSearchParams(location.hash.slice(1));
  // One-time link that adds a passkey: the first one (#setup=) or another (#add=).
  const linkToken = fragment.get('setup') || fragment.get('add') || '';
  // Links such as /#settings=backup open a page of the settings after the sign-in. Others open one machine, the terminal of one agent, the request of a new agent, the log or one entry of it, or the agents (/#settings=agents, up to 1.3.5).
  let pendingPlace = fragment.get('agent') ? {request: fragment.get('agent')} : fragment.get('settings') === 'agents' ? {agents: true} : fragment.get('machine') ? {machine: fragment.get('machine'), account: fragment.get('account')} : fragment.get('watch') ? {watch: fragment.get('watch')} : fragment.has('log') ? {log: fragment.get('log')} : ['secrets', 'updates', 'passkeys', 'backup'].includes(fragment.get('settings')) ? {settings: fragment.get('settings')} : null;
  if (location.hash) history.replaceState(null, '', location.pathname);
  let state = null, selectedSession = null, terminal = null, terminalSocket = null, eventsSocket = null;

  let toastTimer;
  function toast(message, bad = false) { const box = $('#toast'); clearTimeout(toastTimer); box.textContent = ''; write(box, [].concat(message)); box.classList.remove('hidden'); box.classList.toggle('error-toast', bad); box.setAttribute('role', bad ? 'alert' : 'status'); toastTimer = setTimeout(() => box.classList.add('hidden'), 4800); }
  async function api(path, method = 'GET', body, stops = false, signal) {
    const call = (path, method, body) => rawApi(path, method, body, stops, signal);
    try {
      return await call(path, method, await window.HilaitPasskey.attach(path, method, body, call));
    } catch (error) {
      // Only the server knows whether an address or a login is another one. Try once more with the passkey.
      const step = error.details?.detail?.step;
      if (error.status !== 403 || !/^\/api\/profiles(?:\/|$)/.test(path) ||
          !['connection_address', 'account_change'].includes(step?.action)) throw error;
      return call(path, method, await window.HilaitPasskey.attach(path, method, body, call, step));
    }
  }
  /** `stops` marks what takes access away: it never waits for the live channel, and not longer than 10 seconds for an answer. */
  async function rawApi(path, method = 'GET', body, stops = false, signal) {
    const headers = {...(token ? {'Authorization': 'Bearer ' + token} : {}), ...(body === undefined ? {} : {'Content-Type': 'application/json'})};
    const offlineError = () => Object.assign(new Error('No connection to Hilait. Trying again…'), {offline: true});
    if (method !== 'GET' && offline && !stops) throw offlineError();
    let response, data;
    try {
      response = await fetch(path, {method, headers, body: body === undefined ? undefined : JSON.stringify(body), keepalive: path === '/api/auth/logout' /* the page is left; for others, giving up after 10 seconds must be final */,
        signal: stops || ['/api/state', '/api/agent-setup-messages'].includes(path) ? AbortSignal.timeout(10000) : signal});
      let foreign = stops && response.status >= 502;
      data = await response.json().catch(error => { if (error.name !== 'SyntaxError') throw error; foreign ||= stops || response.ok; return {}; });
      if (path === '/api/state' && response.ok && !Array.isArray(data?.grants)) foreign = true;
      if (foreign) throw new Error('Something between this page and Hilait answered, such as the sign-in page of a proxy.');
    } catch { if (!signal?.aborted) askHilait(); throw offlineError(); }
    if (!response.ok) { const error = new Error(data.error || data.detail?.message || data.detail || `Request failed (${response.status})`); error.details = data; error.status = response.status; throw error; }
    return data;
  }
  // News from Hilait that changes nothing is not drawn again: a tap just then would hit a row that is gone.
  let drawn = '';
  async function refresh(onlyNews = false) { state = await api('/api/state'); if (onlyNews && JSON.stringify(state) === drawn) return; if (selectedSession && !selectedConnection() && !(watched() && terminal?.sessionId === selectedSession)) selectedSession = null; render(); }
  async function action(task, afterRefresh) { try { const result = await task(); await refresh(); await afterRefresh?.(result); } catch (error) { toast(error.message, true); } }
  // ---- Taking access away. These buttons stay on without the live channel, and a press without an answer says so. ----
  const stop = (path, method = 'POST', body = method === 'POST' ? {} : undefined) => api(path, method, body, true);
  const {write, name, target, sentence} = window.HilaitRequests;
  const notAnswered = (about, label) => ['Hilait did not answer, so ', ...about, `. Press ${label} again.`];
  async function stopRefused(error) { if (error.status === 401 || error.status === 423) await showSignIn(); else toast(error.message, true); }
  let unseen = null;  // {gone, finish, look} of a press that was not answered, until Hilait shows that it happened
  /** Make `button` of a dialog send its request. Only gone() tells, from the state, whether it happened: whatever stands between
   *  this page and Hilait can answer "200 OK" too. finish() goes on after it. `look` reads what gone() needs, if it is not in
   *  the state. The text about a missing answer stands after `above`. */
  function stopButton(button, {path, method, body, about = ['this may not have happened'], gone, finish, look = refresh, above = button.closest('.actions')}) {
    const problem = document.createElement('p'); problem.className = 'form-error'; problem.setAttribute('role', 'alert');
    above.after(problem); button.dataset.stops = '';
    button.onclick = async () => {
      unseen = null;
      let failed = null;
      try { await stop(path, method, body); } catch (error) { failed = error; }
      if (!failed?.offline) await look().catch(() => {});
      if (gone()) { if (button.isConnected) await finish(); return; }
      problem.textContent = '';
      if (failed && !failed.offline) { await stopRefused(failed); return; }
      const text = notAnswered(about, button.textContent);
      if (button.isConnected) { write(problem, text); problem.scrollIntoView({block: 'nearest'}); unseen = {gone, finish, look}; } else toast(text, true);
    };
  }
  /** A list that is not in the state, such as the passkeys: `has` tells what Hilait showed last, and `look` asks again. */
  function listFrom(path, key, items) {
    return {has: test => items.some(test), look: async () => { const now = (await api(path, 'GET', undefined, true))[key]; if (Array.isArray(now)) items = now; }};
  }
  function seeUnseen() {
    const press = unseen, happened = () => { if (unseen !== press || !press.gone()) return false; unseen = null; press.finish(); return true; };
    if (press && !happened() && press.look !== refresh) press.look().then(happened, () => {});
  }
  function stopDialog(title, message, label, request, after, cancelLabel) {
    confirmDialog(title, message, label, null, null, true, cancelLabel);
    stopButton($('#confirm-action'), {...request, finish: async () => { closeModal(); await after?.(); }});
  }
  const working = grant => ['Approved', 'Paused'].includes(grant.state);
  const watched = () => selectedSession && state?.grants.find(grant => grant.session === selectedSession);
  const silent = (agent, next) => ['Hilait did not answer, so ', name(agent), ' may still be working. ', next];
  const unpaused = new Set();  // the access of each agent for which a press of Pause got no answer
  // Each Stop that Hilait has not confirmed: agent and account → {grant, ids, text, timer, round, again}. It is sent until it happened.
  const stops = new Map();
  const stopKey = grant => [grant.agentId, grant.profile, grant.privilege].join('/');
  const sameAccount = grant => item => item.agent_id === grant.agentId && item.profile_id === grant.profile && (item.privilege || 'legacy') === grant.privilege;
  const stopHappened = ({grant, ids}) => !state.grants.some(item => ids.includes(item.access) && working(item)) && !state.authorizations.some(sameAccount(grant));
  const agentProblem = grant => stops.get(stopKey(grant))?.text || (unpaused.has(grant.access) ? silent(grant.agent, 'Press Pause again.') : '');
  function stopAgent(grant) {
    const key = stopKey(grant), press = stops.get(key) || {text: '', round: 0};
    press.grant = grant; press.ids = state.grants.filter(item => stopKey(item) === key && working(item)).map(item => item.access);
    stops.set(key, press);
    return sendStop(key, press);
  }
  async function sendStop(key, press) {
    clearTimeout(press.timer); press.timer = null;
    const {grant} = press, round = ++press.round;
    let answer = null, problem = null;
    try { answer = await stop(`/api/agents/${grant.agentId}/stop`, 'POST', {profile: grant.profile, privilege: grant.privilege}); } catch (error) { problem = error; }
    if (stops.get(key) !== press) return;
    if (answer?.stopped === grant.agentId && answer.profile === grant.profile && answer.privilege === grant.privilege) {  // true already, also if the state cannot be read now
      for (const item of state.grants) if (press.ids.includes(item.access) && working(item)) Object.assign(item, {state: 'Revoked', ending: 'stopped'});
      state.authorizations = state.authorizations.filter(item => !sameAccount(grant)(item));
      render(); await refresh().catch(() => {}); return;
    }
    if (round !== press.round) return;
    if (problem?.status === 401 || problem?.status === 423) { press.again = true; await showSignIn(); return; }  // sent after the sign-in
    if (problem && !problem.offline) { stops.delete(key); render(); toast(problem.message, true); return; }
    if (!problem) await refresh().catch(() => {});
    if (stops.get(key) !== press || round !== press.round) return;
    press.text = silent(grant.agent, 'Trying again…');
    press.timer = setTimeout(() => sendStop(key, press), TRY_EVERY);
    render();
  }
  /** Forget what happened, and go on with what has to be sent again. */
  function seeStops() {
    for (const access of unpaused) if (state.grants.find(grant => grant.access === access)?.state !== 'Approved') unpaused.delete(access);
    for (const [key, press] of stops) {
      if (stopHappened(press)) {
        clearTimeout(press.timer); stops.delete(key);
        if (!press.ids.includes(watched()?.access)) toast([name(press.grant.agent), ' is stopped. It has to ask you again before it can use ', ...target(press.grant), '.']);
      } else if (press.again) { press.again = false; sendStop(key, press); }
    }
  }
  async function pauseAgent({access, agent}) {
    const now = () => state.grants.find(grant => grant.access === access);
    let answer = null, problem = null;
    try { answer = await stop(`/api/grants/${access}/pause`); } catch (error) { problem = error; }
    const confirmed = answer?.access === access && answer.state !== 'Approved';
    if (confirmed || problem && !problem.offline) unpaused.delete(access);
    if (confirmed && now()) Object.assign(now(), answer);
    if (!problem?.offline) { render(); await refresh().catch(() => {}); }
    if (confirmed || now()?.state !== 'Approved') return;
    if (problem && !problem.offline) { await stopRefused(problem); return; }
    unpaused.add(access); render();
    if (watched()?.access !== access) toast(silent(agent, 'Press Pause again.'), true);
  }
  // ---- Watching: the page of one agent that works, and the list of all of them. ----
  function agentButton(label, press, cls = '') {
    const button = document.createElement('button'); button.type = 'button'; button.textContent = label; button.className = cls; button.onclick = press;
    if (label !== 'Continue' && label !== 'Watch') button.dataset.stops = '';
    return button;
  }
  const stopFor = grant => agentButton('Stop', () => stopAgent(grant), 'danger');
  let wholePurpose = '';  // the access whose long purpose was opened on a phone
  function renderWatch(grant) {
    const box = $('#watch');
    box.classList.toggle('hidden', !grant);
    if (!grant) { box.dataset.drawn = ''; return; }
    const secrets = working(grant) ? state.secretApprovals.filter(item => item.session === grant.session) : [], problem = agentProblem(grant);
    const key = JSON.stringify([grant.access, grant.state, grant.ending, secrets, problem, offline]);
    if (box.dataset.drawn === key) return;  // drawing it again would move what is being read, and take the focus away
    box.dataset.drawn = key; box.replaceChildren();
    const add = (tag, cls, parts) => { const el = document.createElement(tag); el.className = cls; write(el, parts); box.append(el); return el; };
    const agent = name(grant.agent), machine = name(grant.connection);
    const title = {Approved: [agent, ' is working on ', machine], Paused: [agent, ' is paused on ', machine]}[grant.state]
      || {finished: [agent, ' is finished'], idle: [agent, ` was stopped after ${grant.idleMinutes} minutes without doing anything`]}[grant.ending] || [agent, ' is stopped'];
    add('h1', '', title);
    const text = add('p', 'watch-text', grant.state === 'Approved' ? [visibleText(grant.purpose)] : grant.state === 'Paused' ? ['It cannot do anything until you continue. You can type in the terminal.']
      : grant.ending === 'stopped' ? ['It has to ask you again before it can use ', ...target(grant), '.'] : []);
    if (grant.state === 'Approved') {
      text.tabIndex = 0;
      const more = agentButton('Show all', () => { wholePurpose = grant.access; text.classList.remove('cut'); more.remove(); text.focus({preventScroll: true}); }, 'show-all');
      if (wholePurpose !== grant.access) { text.classList.add('cut'); box.append(more); const fits = () => { more.hidden = text.scrollHeight <= text.clientHeight + 1; }; fits(); new ResizeObserver(fits).observe(text); }
    }
    const actions = document.createElement('div'); actions.className = 'actions'; box.append(actions);
    if (!working(grant)) { actions.append(agentButton('Open the log', () => action(() => openEntry(grant.access)))); return; }
    if (secrets.length) actions.append(agentButton(`Secrets · ${secrets.length}`, () => secretApprovals(secrets)));
    actions.append(grant.state === 'Approved' ? agentButton('Pause', () => pauseAgent(grant)) : agentButton('Continue', () => action(() => api(`/api/grants/${grant.access}/continue`, 'POST', {}))), stopFor(grant));
    if (offline) add('p', 'still', [`You can still press ${grant.state === 'Approved' ? 'Pause and ' : ''}Stop. Do not wait for the connection.`]);
    add('p', 'form-error', problem || []).setAttribute('role', 'alert');
  }
  function renderWorking() {
    const list = $('#working-list'), rows = state.grants.filter(grant => working(grant) && state.sessions.some(item => item.id === grant.session));
    $('#working').classList.toggle('hidden', !rows.length);
    const key = JSON.stringify(rows.map(grant => [grant.access, grant.state, agentProblem(grant)]));
    if (list.dataset.drawn === key) return;
    list.dataset.drawn = key; list.replaceChildren();
    list.append(...rows.map(workingRow));
  }
  function workingRow(grant) {
    const session = state.sessions.find(item => item.id === grant.session), row = document.createElement('div'), about = document.createElement('div'), problem = document.createElement('p');
    row.className = 'working-agent';
    write(about.appendChild(document.createElement('strong')), [name(grant.agent), ' on ', name(grant.connection)]);
    write(about.appendChild(document.createElement('small')), grant.state === 'Paused' ? ['Paused'] : [name(grant.account), ` · since ${sessionTime(session)}`]);
    problem.className = 'form-error'; problem.setAttribute('role', 'alert'); write(problem, agentProblem(grant) || []);
    row.append(about, agentButton('Watch', () => openSession(session)), stopFor(grant), problem); return row;
  }
  /** What Hilait did for the agent beside the terminal, drawn into it. Nothing in `item` can send a control character. */
  const DONE = {list: 'Listed', stat: 'Looked at', read: 'Read', write: 'Wrote', mkdir: 'Created', symlink: 'Created the link', rename: 'Renamed', delete: 'Deleted', chmod: 'Changed the permissions of', copy: 'Copied'};
  function drawNote(view, item) {
    const lines = text => '\x1b[0m\x1b(B\x0f\x1b[33m' + text.split('\n').map(line => `\u2502 ${line}\r\n`).join('') + '\x1b[0m';
    const shown = text => visibleText(text, true).replaceAll('\t', '    ');
    let text;
    if (item.type === 'command') {
      const what = item.secrets.length ? item.secrets.join(', ') + (item.sudo ? ' with sudo' : '') : 'Sudo';
      text = '\r\n' + lines(`${what}, approved by you at ${new Date(item.approvedUtc).toLocaleTimeString([], {hour: 'numeric', minute: '2-digit'})}\n${shown(item.command)}\nRunning…`);
    } else if (item.type === 'result') {
      // "Running…" becomes the result, if nothing was printed since.
      text = (view.running ? '\x1b[1A\x1b[2K' : '\r\n') + lines(item.exitCode === 0 ? 'Finished without an error' : `Ended with ${item.exitCode === null ? 'an error' : `error ${item.exitCode}`}`);
    } else text = '\r\n' + lines(`${DONE[item.action] || item.action} ${shown(item.path)}${item.destination ? ` to ${shown(item.destination)}` : ''}`);
    view.running = item.type === 'command';
    view.term.write(text, () => view.updateCaret());
  }
  let modalReturnFocus = null;
  function openModal(markup, narrow = false, size = '') { unseen = null; const modal = $('#modal'); if ($('#modal-backdrop').classList.contains('hidden')) modalReturnFocus = document.activeElement; modal.innerHTML = markup; modal.className = 'modal' + (narrow ? ' narrow' : '') + (size ? ' ' + size : ''); modal.tabIndex = -1; $('#modal-backdrop').classList.remove('hidden'); document.body.classList.add('modal-open'); modal.scrollTop = 0; modal.querySelectorAll('[data-close]').forEach(button => button.addEventListener('click', closeModal)); requestAnimationFrame(() => { const field = modal.querySelector('.decision-body') || modal.querySelector('input:not([type="hidden"]):not([type="checkbox"]), textarea'); (field && !matchMedia('(pointer: coarse)').matches ? field : modal).focus({preventScroll: true}); }); }
  function closeModal() { unseen = null; $('#modal-backdrop').classList.add('hidden'); document.body.classList.remove('modal-open'); $('#modal').innerHTML = ''; modalReturnFocus?.focus(); modalReturnFocus = null; }
  document.addEventListener('keydown', event => { if ($('#modal-backdrop').classList.contains('hidden')) return; if (event.key === 'Escape') { event.preventDefault(); closeModal(); return; } if (event.key !== 'Tab') return; const controls = [...$('#modal').querySelectorAll('button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), a[href]')].filter(el => el.getClientRects().length); if (!controls.length) return; const first = controls[0], last = controls.at(-1); if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); } else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); } });
  function head(title, subtitle = '') { return `<div class="modal-header"><div><h2 id="modal-title">${escaped(title)}</h2>${subtitle ? `<p>${escaped(subtitle)}</p>` : ''}</div><button class="text-button" data-close aria-label="Close">×</button></div>`; }
  function confirmDialog(title, message, buttonLabel, task, after, refreshState=true, cancelLabel='Cancel') { openModal(head(title) + `<p class="confirm-copy"></p><div class="actions"><button data-close>${escaped(cancelLabel)}</button><button id="confirm-action" class="danger">${escaped(buttonLabel)}</button></div>`, true); write($('#modal .confirm-copy'), [].concat(message)); $('#confirm-action').onclick = async () => { const button=$('#confirm-action');button.disabled=true;try{await task();closeModal();if(refreshState)await refresh();await after?.();}catch(error){toast(error.message,true);if(button.isConnected)button.disabled=false;} }; }
  function field(label, name, value = '', type = 'text', extra = '') { return `<label>${escaped(label)}<input name="${name}" type="${type}" value="${escaped(value)}" ${extra}></label>`; }
  function renameDialog(profile) {
    openModal(head(`Rename ${profile.name}`) + `<form class="form-grid">${field('Name', 'name', profile.name, 'text', 'required maxlength="60"')}<p class="form-error" role="alert"></p><div class="actions"><button type="button" data-close>Cancel</button><button class="primary" type="submit">Save</button></div></form>`, true);
    const form = $('#modal form'), button = form.querySelector('[type="submit"]');
    form.onsubmit = async event => { event.preventDefault(); button.disabled = true; try { await api(`/api/profiles/${profile.id}/name`, 'POST', formData(form)); closeModal(); await refresh(); } catch (error) { form.querySelector('.form-error').textContent = error.message; button.disabled = false; } };
  }
  function formData(form) { return Object.fromEntries(new FormData(form).entries()); }
  const touch = () => matchMedia('(pointer: coarse), (max-width: 700px)').matches;
  const sessionTime = session => new Date(session.createdUtc).toLocaleTimeString([], {hour:'numeric', minute:'2-digit'});
  function openSession(session) { leave(); page = null; selectedSession = session.id; arrive(); closeModal(); render(); }
  const selectedConnection = () => state?.sessions.find(s => s.id === selectedSession);

  // While a button of an agent is pressed, nothing is drawn: a new button, or one that moved, would not get the press.
  // The click ends it. Some presses never get one, and some never get an end: then it is drawn a little later.
  let pressed = null;
  function pressBegins(event) { clearTimeout(pressed?.timer); pressed = {pointer: event.pointerId, waiting: pressed?.waiting, timer: setTimeout(pressEnds, 10000)}; }
  function pressReleased(event) { if (pressed && pressed.pointer === event.pointerId) { clearTimeout(pressed.timer); pressed.timer = setTimeout(pressEnds, 500); } }
  function pressEnds() { if (!pressed) return; const {timer, waiting} = pressed; clearTimeout(timer); pressed = null; if (waiting) render(); }
  const agentPress = event => event.target.closest?.('#watch button, #page button');
  document.addEventListener('pointerdown', event => { if (agentPress(event)) pressBegins(event); });
  document.addEventListener('keydown', event => { if (event.key === ' ' && !event.repeat && agentPress(event)) pressBegins(event); });
  for (const end of ['pointerup', 'pointercancel', 'keyup']) document.addEventListener(end, pressReleased);
  document.addEventListener('click', pressEnds);  // after the button itself has got it
  function render() {
    if (pressed) { pressed.waiting = true; return; }
    drawn = JSON.stringify(state);
    seeStops(); seeUnseen();
    const shown = renderPage();
    renderSelected(); renderWaiting();
    const section = !shown ? 'machines' : page?.agents || /^(agent\/|request\/|connect$)/.test(page?.form) ? 'agents' : page?.log || page?.entry ? 'log' : page?.settings || /^secret\//.test(page?.form) ? 'settings' : 'machines';
    for (const button of document.querySelectorAll('.nav [data-go]')) button.setAttribute('aria-current', button.dataset.go === section ? 'page' : 'false');
  }
  /** The first page: what waits, what works, and the machines. */
  function renderMachines() {
    const any = state.profiles.length > 0;
    $('#machines-title').textContent = any ? 'Machines' : 'Add your first machine';
    $('#new-profile').classList.toggle('hidden', !any); $('#your-machines').classList.toggle('hidden', !any); $('#first-machine').classList.toggle('hidden', any);
    $('#first-restore').classList.toggle('hidden', !state.canRestore);
    $('#find-machine').classList.toggle('hidden', state.profiles.length <= 10);
    $('#old-files').classList.toggle('hidden', !state.oldFiles); $('#old-files span').textContent = state.oldFiles || '';
    renderKeep($('#machines-page .keep-secrets')); renderWorking(); renderList();
  }
  function renderList() {
    const list = $('#machine-list'), search = state.profiles.length > 10 ? $('#search-profiles').value.trim().toLowerCase() : '';
    const rows = state.profiles.filter(p => `${p.name} ${p.host}`.toLowerCase().includes(search)), key = JSON.stringify([rows, state.agents.map(a => [a.id, a.name, a.active])]);
    if (list.dataset.drawn === key) return;  // drawing it again would take the focus away
    const focused = document.activeElement?.dataset?.id;
    list.dataset.drawn = key; list.replaceChildren(...rows.map(machineRow));
    if (focused) list.querySelector(`[data-id="${CSS.escape(focused)}"]`)?.focus({preventScroll: true});
  }
  function machineRow(profile) {
    const row = press('', () => openPage({machine: profile.id}), 'card machine'), names = profile.accounts.map(a => a.username), problem = machineProblem(profile); row.dataset.id = profile.id;
    row.append(...card(profile.name, [[`${shownAddress(profile)} · ${names.length > 2 ? `${names.length} accounts` : `account${names.length > 1 ? 's' : ''} ${names.join(' and ')}`}`],
      problem ? [problem, 'caution-text'] : mayAsk([...new Set(profile.accounts.flatMap(a => a.allowed_agent_ids))])]).childNodes);
    return row;
  }
  // ---- Pages: one machine, the agents, and the forms ----
  // `page` is null for the list of machines, or {machine, ...}, {agents: true}, {log: true}, {entry}, {settings} or {form, ...}. A form stays in the page, hidden, until it is saved: going back loses nothing.
  let page = null;
  const forms = new Map();
  const shownAddress = ({host, port}) => port === 22 ? host : host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`;
  const agentNames = ids => state.agents.filter(agent => agent.active && ids.includes(agent.id)).map(agent => agent.name);
  const both = (names, what = 'agents') => names.length > 2 ? `${names.length} ${what}` : names.join(' and ');
  const clock = value => new Date(value).toLocaleTimeString([], {hour: 'numeric', minute: '2-digit'});
  const isToday = value => new Date(value).toDateString() === new Date().toDateString();
  const moment = value => `${isToday(value) ? 'today' : new Date(value).toLocaleDateString()} at ${clock(value)}`;
  /** How long an approval without asking lasts. Those from earlier versions can last for months. */
  const until = item => `until ${item.permanent ? 'you revoke it' : isToday(item.expires_utc) ? clock(item.expires_utc) : moment(item.expires_utc)}`;
  const unchecked = profile => profile.accounts.some(account => account.unchecked) || profile.check === 'unchecked';
  const NOT_CHECKED = 'Not checked yet. Agents cannot use it until you check the login.';
  const machineProblem = profile => ({unchecked: NOT_CHECKED, changed: 'Identity changed. Agents cannot use it until you check it.'})[profile.check] || '';
  const make = (tag, cls = '', parts = []) => { const el = document.createElement(tag); el.className = cls; write(el, [].concat(parts)); return el; };
  const press = (label, go, cls = '', stops = false) => { const button = make('button', cls, label); button.type = 'button'; button.onclick = go; if (stops) button.dataset.stops = ''; return button; };
  const backTo = (label, go) => { const button = press('', go, 'page-back'); write(button, ['‹ ', label]); button.setAttribute('aria-label', label); return button; };
  // The back gesture of a phone goes through the places on this page, not out of it. What one shows is only in memory: after a reload, all are the list.
  const LOADED = crypto.randomUUID?.() || String(Math.random()), places = [], scrolled = new Map();
  let at = -1, returning = false;
  const placeKey = () => selectedSession ? `watch/${selectedSession}` : page?.machine || page?.form || (page?.entry ? `entry/${page.entry}` : page?.settings ? `settings/${page.settings}` : page?.log ? 'log' : page?.agents ? 'agents' : 'machines');
  const leave = () => { if (!$('#page').classList.contains('hidden')) scrolled.set(placeKey(), $('#page').scrollTop); };
  function arrive() {
    const key = placeKey(), place = {key, page, session: selectedSession, entry};
    if (returning || places[at]?.key === key) { places[at] = place; return; }
    places.splice(++at, Infinity, place);
    history[at ? 'pushState' : 'replaceState']({loaded: LOADED, at}, '');
  }
  window.addEventListener('popstate', event => {
    if (!state) return;
    const known = event.state?.loaded === LOADED ? event.state.at : 0, place = places[known] || {page: null}, {page: old} = place, [kind, id] = (old?.form || '').split('/');
    leave(); at = known; returning = true;
    const session = place.session && state.sessions.find(item => item.id === place.session);
    if (session) openSession(session);
    else if (kind === 'agent') openAgent(id);
    else if (kind === 'request') openRequest(id);
    else if (kind === 'connect') openConnect();
    else if (old?.settings) openSettings(old.settings);
    else { if (old?.entry) entry = place.entry; openPage(old?.machine ? {machine: old.machine, ask: old.ask, problem: old.problem} : old, true); readShown(); }
    returning = false;
  });
  /** Show a page. Those that were only left for a moment, such as a list, are where they were. */
  function openPage(next, keep = !next) {
    if (pressed) { clearTimeout(pressed.timer); pressed = null; }
    leave(); page = next; selectedSession = null; arrive(); closeModal(); render();
    $('#page').scrollTop = keep && scrolled.get(placeKey()) || 0;
    ($('#page > :not(.hidden) [aria-invalid="true"]') || $('#page > :not(.hidden) h1'))?.focus({preventScroll: true});
  }
  function heading(text) { const title = make('h1', '', text); title.tabIndex = -1; return title; }

  function renderPage() {
    for (const [key, form] of forms) if (form.machine && !state.profiles.some(p => p.id === form.machine && (!form.account || p.accounts.some(a => a.id === form.account)))) { form.remove(); forms.delete(key); }
    // The page that waits for an agent turns into its request. One that was there before could be anybody's.
    const asks = page?.before && !selectedSession && state.tokenRequests.find(item => !page.before.includes(item.id));
    if (asks) page = {form: requestForm(asks.id)};
    for (const [key, form] of forms) if (form.gone?.(page?.form === key)) { form.remove(); forms.delete(key); if (page?.form === key) page = form.home; }
    if (page?.machine && !state.profiles.some(p => p.id === page.machine) || page?.form && !forms.has(page.form)) page = null;
    const shown = !selectedSession;
    $('#page').classList.toggle('hidden', !shown);
    for (const [key, form] of forms) { form.classList.toggle('hidden', page?.form !== key); showChoices(form); form.update?.(); }
    $('#machines-page').classList.toggle('hidden', Boolean(page));
    if (shown && !page) renderMachines();
    $('#machine-page').classList.toggle('hidden', !page?.machine);
    if (shown && page?.machine) renderMachine(state.profiles.find(p => p.id === page.machine));
    $('#agents-page').classList.toggle('hidden', !page?.agents);
    if (shown && page?.agents) renderAgents();
    for (const [box, open, draw] of [['#log-page', page?.log, renderLog], ['#entry-page', page?.entry, renderEntry], ['#settings-page', page?.settings, renderSettings]]) { $(box).classList.toggle('hidden', !open); if (shown && open) draw(); }
    showSeen();
    if (asks) { $('#page').scrollTop = 0; $('#page > :not(.hidden) h1').focus({preventScroll: true}); }
    return shown;
  }
  function card(title, lines, button) {
    const box = make('div', 'card'), about = make('div'); about.append(make('strong', '', title));
    for (const [text, cls = ''] of lines) about.append(make('small', cls, text));
    box.append(about, ...[].concat(button || [])); return box;
  }
  const mayAsk = ids => { const names = agentNames(ids); return names.length ? [`${both(names)} may ask`] : ['No agent may use it', 'caution-text']; };
  function renderMachine(profile) {
    const box = $('#machine-page'), busy = grant => grant.profile === profile.id && working(grant) && state.sessions.some(item => item.id === grant.session);
    const standing = state.authorizations.filter(item => item.profile_id === profile.id), key = JSON.stringify([profile, page, standing, state.agents.map(a => [a.id, a.name, a.active]), state.grants.filter(busy).map(grant => [grant.access, grant.state, agentProblem(grant)])]);
    if (box.dataset.drawn === key) return;  // drawing it again would take the focus away
    box.dataset.drawn = key; box.replaceChildren(backTo('Machines', () => openPage(null)));
    if (page.ask) { box.append(heading(profile.name), fingerprintQuestion(page.ask, profile.accounts.every(a => a.auth_method === 'key'), () => openPage({machine: profile.id}), () => checkMachine(profile, page.ask.fingerprint))); return; }
    const top = make('div', 'page-top'); top.append(heading(profile.name), press('Rename', () => renameDialog(profile))); box.append(top);
    if (page.saved) { const note = make('p', 'page-note', page.saved); note.setAttribute('role', 'status'); box.append(note); }
    const rows = state.grants.filter(busy);
    if (rows.length) box.append(make('h2', '', 'Working now'), ...rows.map(workingRow));
    box.append(make('h2', '', 'Accounts'));
    for (const account of profile.accounts) {
      const free = standing.filter(item => (item.privilege || 'legacy') === account.id).map(item => [`${state.agents.find(a => a.id === item.agent_id)?.name} may use it without asking, ${until(item)}`]);
      box.append(card(account.username, [mayAsk(account.allowed_agent_ids), window.HilaitRequests.sudoLine(account.sudo_line, profile.name),
        ...(account.unchecked && profile.check !== 'unchecked' ? [[NOT_CHECKED, 'caution-text']] : []), ...free], press('Change', () => accountForm(profile, account))));
    }
    const add = make('div', 'page-actions'); add.append(press('Add an account', () => accountForm(profile))); box.append(add, make('h2', '', 'Address'));
    const last = profile.accounts.map(a => a.checked_utc).filter(Boolean).sort().at(-1);
    const how = profile.check === 'changed' ? [`${profile.name} does not identify itself as before. If you reinstalled it, this is normal. If not, somebody else may be answering at its address. Press Check now in both cases: it compares the fingerprint first. If it is a new one, your ${profile.accounts.every(a => a.auth_method === 'key') ? 'key is not used' : 'password is not sent'} before you say yes.`, 'caution-text']
      : profile.check === 'unchecked' ? [page.problem ? 'Agents cannot use it until the login works.' : NOT_CHECKED, 'caution-text'] : [last ? `Checked ${moment(last)}` : 'Checked'];
    const buttons = [press('Change', () => addressForm(profile))];
    if (unchecked(profile) || profile.check === 'changed') { const check = press(page.checking ? 'Checking…' : 'Check now', () => checkMachine(profile), 'primary'); check.disabled = Boolean(page.checking); buttons.unshift(check); }
    const address = card(shownAddress(profile), [how], buttons); box.append(address); address.classList.toggle('long', profile.check === 'changed');
    if (page.problem) { const problem = make('p', 'form-error', page.problem); problem.setAttribute('role', 'alert'); address.append(problem); }
    box.append(press(`Remove ${profile.name}`, () => removeMachine(profile), 'danger page-remove', true));
  }
  const removeMachine = profile => stopDialog(`Remove ${profile.name}?`, 'Its accounts and passwords are deleted from Hilait, and agents that use it are stopped. Nothing changes on ' + profile.name + '. The log stays.', `Remove ${profile.name}`,
    {path: `/api/profiles/${profile.id}`, method: 'DELETE', gone: () => !state.profiles.some(item => item.id === profile.id)}, () => openPage(null));

  /** What went wrong, as [box, text]. Only the owner sees it: what agents are told has no address and no username. */
  function loginProblem(error, {host, name, username, key}) {
    const {reason, field, code} = error.details || {};
    if (field) return [field, error.message];
    return ({
      login: key ? ['private_key', `${name} refused this key for ${username}. Check the username, and that the key is allowed there.`] : ['secret', `${name} refused this username and password. Check both, then try again.`],
      no_answer: ['address', `${host} did not answer. Check the address and that the machine is on. Or save it now, and check it later.`],
      refused: ['address', `${host} is on, but does not accept SSH here. Check that SSH is running. If it uses another port, add it, such as ${host.includes(':') ? `[${host}]` : host}:2222.`],
      not_ssh: ['address', `Something else than SSH answered at ${host}. Check the port.`],
      unknown_name: ['address', 'There is no machine with this address. Check the spelling.'],
    })[reason] || [code === 'login' ? (key ? 'private_key' : 'secret') : '', error.message];
  }
  /** Compare the fingerprint and try the saved logins. Only then can agents ask for this machine. */
  async function checkMachine(profile, fingerprint) {
    const mine = page = {machine: profile.id, checking: true}; render();
    const show = next => { if (page === mine) openPage({machine: profile.id, ...next}); };
    try { await api(`/api/profiles/${profile.id}/check`, 'POST', fingerprint ? {fingerprint} : {}); await refresh(); show({}); }
    catch (error) {
      if (error.details?.fingerprint) { show({ask: error.details}); return; }
      await refresh().catch(() => {});
      const now = state.profiles.find(p => p.id === profile.id), account = now?.accounts.find(a => a.unchecked) || now?.accounts[0];
      if (!now) return;
      show({problem: loginProblem(error, {host: now.host, name: now.name, username: account.username, key: account.auth_method === 'key'})[1].replace(' Or save it now, and check it later.', '')});
    }
  }
  /** The one question about a fingerprint. Approving a request never asks it. */
  function fingerprintQuestion(details, key, no, yes) {
    const box = make('section', 'ask'), host = details.host.replace(/^\[(.*)\]:22$/, '$1').replace(/^\[([^\]:]*)\]/, '$1');
    const title = heading('Is this your machine?'); box.append(title);
    box.append(make('p', '', `${host} answered with this fingerprint. It is like a passport: if it is the right one, nobody else is pretending to be your machine. ${key ? 'Your key has not been used yet.' : 'Your password has not been sent yet.'}`), make('div', 'code', details.fingerprint));
    if (details.previous) box.append(make('p', '', 'The fingerprint before, which is different:'), make('div', 'code', details.previous));
    box.append(make('p', '', 'To compare, run this on the machine itself:'), make('div', 'code', `ssh-keygen -lf /etc/ssh/ssh_host_${details.key_type}_key.pub`), make('p', '', 'Press Yes only if it shows the fingerprint at the top. If it shows another one, press No.'));
    const actions = make('div', 'page-actions end'); actions.append(press('No, cancel', no), press('Yes, it is my machine', yes, 'primary')); box.append(actions);
    return box;
  }

  const input = (label, name, type = 'text', extra = '') => `<label class="page-field">${label}<input name="${name}" type="${type}" autocomplete="${type === 'password' ? 'new-password' : 'off'}" autocapitalize="off" spellcheck="false" ${extra}></label>`;
  /** A form as a page. `parts` are its boxes, `send` is where it goes, and `saved` goes on after it. */
  function openForm(key, {title, back, parts, send, about, done, machine, account, prepare}) {
    let form = forms.get(key);
    if (!form) {
      form = make('form', 'page-form'); form.noValidate = true; Object.assign(form, {machine, account, about, send, done, back});
      form.innerHTML = `<div class="page-fields">${parts}<p class="form-error" data-problem="" role="alert"></p><div class="page-actions end"><button type="button" class="hidden" data-unchecked>Save without checking</button><button type="button" class="hidden" data-cancel>Cancel</button><button type="submit" class="primary">Check and save</button></div></div>`;
      form.prepend(backTo(back.label, () => { form.stop?.abort(); openPage(back.page); }), heading(title));
      form.refresh = () => {}; $('#page').append(form); forms.set(key, form); prepare?.(form);
      form.addEventListener('input', event => { if (event.target.name) clear(form, event.target.name); if (event.target.name === 'address') { form.confirmed = null; offerUnchecked(form, false); } form.refresh(); });
      form.addEventListener('submit', event => { event.preventDefault(); checkAndSave(form); });
      form.querySelector('[data-unchecked]').onclick = () => checkAndSave(form, {unchecked: true});
      form.querySelector('[data-cancel]').onclick = () => form.stop?.abort();
    }
    openPage({form: key}); form.refresh();
    return form;
  }
  function clear(form, field) { form.querySelectorAll(`[data-problem="${field}"]`).forEach(text => text.replaceChildren()); form.elements[field]?.removeAttribute?.('aria-invalid'); }
  /** An error stands under its box, and nothing that was typed is lost. */
  function fail(form, field, text, extra) {
    const box = form.elements[field]; let place = form.querySelector(`[data-problem="${box ? field : ''}"]`);
    if (!place) { place = make('p', 'form-error'); place.dataset.problem = field; place.id = `problem-${field}-${[...forms.values()].indexOf(form)}`; place.setAttribute('role', 'alert'); box.closest('.page-field').after(place); box.setAttribute('aria-describedby', place.id); }
    write(place, text); if (extra) place.append(' ', extra);
    if (box) { box.setAttribute('aria-invalid', 'true'); box.focus(); } else place.scrollIntoView({block: 'nearest'});
  }
  function offerUnchecked(form, offer) { form.querySelector('[data-unchecked]').classList.toggle('hidden', !offer); form.again = offer; form.querySelector('[type="submit"]').textContent = offer ? 'Check again' : 'Check and save'; }
  async function checkAndSave(form, extra = {}) {
    if (form.stop) return;
    form.querySelectorAll('[data-problem]').forEach(text => clear(form, text.dataset.problem));
    const body = {...form.values(), ...(form.confirmed ? {fingerprint: form.confirmed} : {}), ...extra}, about = form.about(), stop = form.stop = new AbortController();
    const buttons = form.querySelectorAll('[type="submit"], [data-unchecked]'), submit = buttons[1], still = () => form.isConnected;
    buttons.forEach(button => { button.disabled = true; }); submit.textContent = 'Checking…'; form.querySelector('[data-cancel]').classList.remove('hidden');
    let result, problem;
    try { result = await api(...form.send, body, false, stop.signal); } catch (error) { problem = error; }
    form.stop = null; buttons.forEach(button => { button.disabled = false; }); form.querySelector('[data-cancel]').classList.add('hidden'); offerUnchecked(form, form.again);
    if (result) {
      const open = page?.form && forms.get(page.form) === form;
      form.remove(); forms.forEach((item, key) => { if (item === form) forms.delete(key); });
      await refresh().catch(() => {});
      if (open) openPage({machine: result.profile.id, saved: form.done(result)}); else render();
      return;
    }
    if (!still() || stop.signal.aborted) return;
    if (problem.status === 401 || problem.status === 423) { await showSignIn(); return; }
    const details = problem.details || {};
    if (details.fingerprint) {
      const fields = form.querySelector('.page-fields'), back = () => { ask.remove(); fields.classList.remove('hidden'); };
      const ask = fingerprintQuestion(details, body.auth_method === 'key', back, () => { back(); form.confirmed = details.fingerprint; checkAndSave(form, extra); });
      fields.classList.add('hidden'); form.querySelector('.ask')?.remove(); form.append(ask); ask.querySelector('h1').focus({preventScroll: true});
      return;
    }
    if (problem.offline) { fail(form, '', `Hilait did not answer, so this may not have happened. Press ${submit.textContent} again.`); return; }
    if (details.field === 'passphrase') { form.locked = true; form.refresh(); }
    const [field, text] = loginProblem(problem, {...about, username: body.username, key: body.auth_method === 'key'});
    offerUnchecked(form, ['no_answer', 'refused', 'unknown_name'].includes(details.reason));
    fail(form, field, text, details.machine && press('Open it', () => openPage({machine: details.machine}), 'link'));
  }

  function toggleRow(text, value, on) {
    const row = make('label', 'toggle'), toggle = make('input'); toggle.type = 'checkbox'; toggle.value = value; toggle.checked = on;
    row.append(make('span', '', text), toggle); return row;
  }
  /** The switches for agents and machines, also for those that were added or removed while the form was open. */
  function showChoices(form) {
    for (const [of, items, none, empty] of [
      ['agents', state.agents.filter(agent => agent.active), form.send ? 'No agent can use this machine until you choose one.' : 'No agent can use it until you choose one.', 'No agent is connected yet. You can choose one later.'],
      ['machines', state.profiles, 'No agent can use it until you choose a machine.', 'You have no machine yet. You can choose one later.']]) {
      const box = form.querySelector(`.${of}`); if (!box || form.showAccounts) continue;
      const old = new Map([...box.querySelectorAll('input')].map(item => [item.value, item.checked])), key = JSON.stringify(items.map(item => [item.id, item.name]));
      if (box.dataset.drawn !== key) {
        box.dataset.drawn = key; box.classList.toggle('hidden', !items.length);
        box.replaceChildren(...items.map(item => toggleRow(visibleText(item.name), item.id, old.get(item.id) ?? form.chosen[of].includes(item.id))));
      }
      const now = of === 'agents' && form.allowed?.();
      if (now) {  // what another window changed shows here too, unless it was pressed here
        for (const item of box.querySelectorAll('input')) if (item.checked === form.chosen.agents.includes(item.value)) item.checked = now.includes(item.value);
        form.chosen.agents = now;
      }
      const note = box.nextElementSibling;
      note.classList.toggle('hidden', Boolean(box.querySelector('input:checked'))); note.classList.toggle('caution', items.length > 0);
      note.textContent = items.length ? none : empty;
    }
  }
  // An encrypted key says so itself, in the part that is not secret.
  function keyIsLocked(text) {
    if (!/OPENSSH/.test(text)) return /ENCRYPTED/.test(text);
    try { return !atob(text.replace(/-----[^-]+-----|\s/g, '').slice(0, 64)).startsWith('openssh-key-v1\0\0\0\0\x04none'); } catch { return false; }
  }
  const KEEP = 'Leave empty to keep the saved one';
  function loginParts(address) {
    return `${address ? input('Address', 'address', 'text', 'placeholder="web-01.example.com or ssh deploy@web-01.example.com"') + '<p class="known-machine hidden" role="status"></p>' : ''}${input('Username', 'username')}
      <div class="segments" role="group" aria-label="Login with"><button type="button" data-method="password">Password</button><button type="button" data-method="key">Key</button></div>
      <div data-for="password">${input('Password', 'secret', 'password')}</div>
      <div data-for="key"><label class="page-field">Private key<textarea name="private_key" class="masked" rows="3" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="Paste the key, or choose its file"></textarea></label>
        <div class="page-actions"><button type="button" data-choose>Choose file</button><input type="file" hidden></div>
        <div class="key-passphrase hidden">${input('Passphrase of the key', 'passphrase', 'password')}</div></div>
      <fieldset class="choices"><legend>Which agents may ask to use it?</legend><div class="agents switches"></div><p class="no-agent"></p></fieldset>
      <div class="sudo"><div class="switches"><label class="toggle"><span>Agents may ask to use sudo</span><input type="checkbox" name="sudo"></label></div><div class="sudo-secret hidden">${input('Sudo password', 'sudo_secret', 'password')}</div></div>
      <p class="caution stops-agents hidden"></p>`;
  }
  /** The boxes of a login behave the same for a new machine, a new account and a saved one. */
  function prepareLogin(form, profile, account) {
    const box = form.elements, el = selector => form.querySelector(selector); let method = account?.auth_method || 'password', known = null;
    form.chosen = {agents: account?.allowed_agent_ids || [], sudo: Boolean(account?.has_saved_sudo_secret)};
    const saved = () => account && state.profiles.find(p => p.id === profile.id)?.accounts.find(a => a.id === account.id);
    if (account) form.allowed = () => saved()?.allowed_agent_ids;
    box.username.value = account?.username || ''; box.sudo.checked = form.chosen.sudo;
    form.update = () => {  // as with the agents: what another window changed shows here too, unless it was pressed here
      const now = saved()?.has_saved_sudo_secret; if (now === undefined || now === form.chosen.sudo) return;
      if (box.sudo.checked === form.chosen.sudo) box.sudo.checked = now;
      form.chosen.sudo = now; form.refresh();
    };
    form.refresh = () => {
      const same = account?.auth_method === method, root = box.username.value.trim() === 'root' || profile?.platform === 'windows';
      form.querySelectorAll('[data-method]').forEach(button => button.setAttribute('aria-pressed', String(button.dataset.method === method)));
      form.querySelectorAll('[data-for]').forEach(part => part.classList.toggle('hidden', part.dataset.for !== method));
      box.secret.placeholder = same && account.has_saved_secret ? KEEP : ''; box.private_key.placeholder = same && account.has_key ? KEEP : 'Paste the key, or choose its file';
      if (!box.private_key.value.trim()) form.locked = false;
      el('.key-passphrase').classList.toggle('hidden', !(form.locked || keyIsLocked(box.private_key.value)));
      el('.sudo').classList.toggle('hidden', root);
      el('.sudo-secret').classList.toggle('hidden', !box.sudo.checked);
      box.sudo_secret.placeholder = form.chosen.sudo && !(method === 'password' && (saved() || account).sudo_uses_login) ? KEEP : method === 'password' ? 'Leave empty if it is the same password' : '';
      el('.stops-agents').classList.toggle('hidden', !account || !(box.username.value.trim() !== account.username || !same || box.secret.value || box.private_key.value || box.sudo_secret.value || box.sudo.checked !== form.chosen.sudo));
      if (account) el('.stops-agents').textContent = `This stops agents that use ${account.username} now, and they have to ask again.`;
      const here = known && state.profiles.find(p => p.host.toLowerCase() === known.host.toLowerCase() && p.port === known.port), user = box.username.value.trim(), line = el('.known-machine');
      if (line) { line.classList.toggle('hidden', !here || !user || here.accounts.some(a => a.username === user)); if (here) write(line, [name(here.name), ' is already in Hilait. This adds the account ', name(user), ' to it.']); }
      showChoices(form);
    };
    form.querySelectorAll('[data-method]').forEach(button => button.onclick = () => { method = button.dataset.method; form.refresh(); });
    form.addEventListener('change', event => { if (event.target.type === 'checkbox') form.refresh(); });
    const file = el('[type="file"]'); el('[data-choose]').onclick = () => file.click();
    file.onchange = async () => { const chosen = file.files[0]; file.value = ''; if (!chosen) return; clear(form, 'private_key'); box.private_key.value = chosen.size > 65536 ? 'too large' : await chosen.text(); form.refresh(); };
    if (box.address) {
      const read = async () => { const text = box.address.value.trim(); if (!text) { known = null; form.refresh(); return; }
        try { const found = await api('/api/address', 'POST', {address: text}); if (box.address.value.trim() !== text) return; known = found; if (found.username && !box.username.value) box.username.value = found.username; if (found.username || /^ssh\b/.test(text)) box.address.value = shownAddress(found); form.refresh(); }
        catch (error) { known = null; if (error.details?.field && box.address.value.trim() === text) { fail(form, 'address', error.message); if (document.activeElement === box.address) box.address.blur(); } } };
      box.address.addEventListener('change', read);
      form.about = () => ({host: known?.host || box.address.value.trim(), name: (known?.host || box.address.value.trim()).replace(/^([^.:]*[a-z][^.:]*)\..*$/i, '$1')});
    }
    form.values = () => ({address: box.address?.value, account: account?.id, username: box.username.value, auth_method: method, secret: method === 'password' ? box.secret.value : '', private_key: method === 'key' ? box.private_key.value : '', passphrase: box.passphrase.value,
      agents: [...form.querySelectorAll('.agents input:checked')].map(item => item.value), agents_before: account && form.chosen.agents, sudo: box.sudo.checked, sudo_before: account && form.chosen.sudo, sudo_secret: el('.sudo-secret').classList.contains('hidden') ? '' : box.sudo_secret.value});
  }
  function savedText({profile, account}) {
    const row = profile.accounts.find(a => a.id === account), names = agentNames(row.allowed_agent_ids), what = profile.accounts.length > 1 ? `The account ${row.username} on ${profile.name}` : profile.name;
    return `${what} is saved.${names.length && !row.unchecked ? ` ${both(names)} can ask to use it now.` : ''}`;
  }
  const addMachine = async () => { if (!state) await refresh().catch(() => {}); if (state) openForm('add', {title: 'Add a machine', back: {label: 'Machines', page: null}, parts: loginParts(true), send: ['/api/profiles', 'POST'], done: savedText, prepare: form => prepareLogin(form)}); };
  function accountForm(profile, account) {
    return openForm(`${profile.id}/${account?.id || ''}`, {title: account ? `Change ${account.username} on ${profile.name}` : `Add an account on ${profile.name}`, back: {label: profile.name, page: {machine: profile.id}}, parts: loginParts(false),
      send: [`/api/profiles/${profile.id}/accounts`, 'POST'], about: () => profile, done: savedText, machine: profile.id, account: account?.id, prepare: form => {
        prepareLogin(form, profile, account);
        if (account && profile.accounts.length > 1) form.append(press(`Remove ${account.username}`, () => removeAccount(profile, account), 'danger page-remove', true));
      }});
  }
  function removeAccount(profile, account) {
    const saved = () => state.profiles.find(item => item.id === profile.id);
    stopDialog(`Remove ${account.username} from ${profile.name}?`, `Its password is deleted from Hilait, and agents that use it are stopped. Nothing changes on ${profile.name}.`, `Remove ${account.username}`,
      {path: `/api/profiles/${profile.id}/accounts/${account.id}/remove`, gone: () => !saved()?.accounts.some(item => item.id === account.id)}, () => openPage(saved() ? {machine: profile.id} : null));
  }
  function addressForm(profile) {
    return openForm(`${profile.id}/address`, {title: `Change the address of ${profile.name}`, back: {label: profile.name, page: {machine: profile.id}}, parts: input('Address', 'address') + '<p class="caution"></p>',
      send: [`/api/profiles/${profile.id}/address`, 'POST'], done: () => `${profile.name} is saved.`, machine: profile.id, prepare: form => {
        form.elements.address.value = shownAddress(profile);
        form.querySelector('.caution').textContent = `This stops agents that use ${profile.name} now, and they have to ask again.`;
        form.values = () => ({address: form.elements.address.value, auth_method: profile.accounts.every(a => a.auth_method === 'key') ? 'key' : 'password', username: profile.accounts[0].username});
        form.about = () => ({host: form.elements.address.value.trim(), name: profile.name});
      }});
  }
  // ---- The agents: all of them, one of them, how to connect one, and the request of a new one ----
  const standingOf = agent => state.authorizations.filter(item => item.agent_id === agent.id)
    .map(item => ({...item, multipleAccounts: state.profiles.find(p => p.id === item.profile_id)?.accounts.length > 1}));
  const REVOKED = ['Revoked. It cannot connect again without a new code.', 'caution-text'];  // up to 1.3.5, an agent without a token stayed in the list
  function seenText({lastSeenUtc}) {
    if (!lastSeenUtc) return 'Not connected since Hilait last started';
    const minutes = Math.floor((Date.now() - new Date(lastSeenUtc)) / 60000);
    return `Last here ${minutes < 1 ? 'just now' : minutes < 60 ? `${minutes} minute${minutes === 1 ? '' : 's'} ago` : moment(lastSeenUtc)}`;
  }
  // Only this line changes by itself, so the rest is not drawn again for it.
  function showSeen() { for (const line of document.querySelectorAll('[data-seen]')) { const agent = state.agents.find(item => item.id === line.dataset.seen); if (agent) line.textContent = seenText(agent); } }
  function renderAgents() {
    const box = $('#agents-page'), rows = state.agents.map(agent => ({...agent, lastSeenUtc: '', standing: standingOf(agent),
      machines: state.profiles.filter(p => p.accounts.some(a => a.allowed_agent_ids.includes(agent.id))).map(p => p.name)})), key = JSON.stringify(rows);
    if (box.dataset.drawn === key) return;  // drawing it again would take the focus away
    box.dataset.drawn = key; box.replaceChildren();
    const connect = press('Connect an agent', openConnect, 'primary');
    if (!rows.length) { box.append(heading('Connect your first agent'), make('p', '', 'It can then ask you to use your machines. It cannot do anything before you approve.'), connect); return; }
    const top = make('div', 'page-top'); top.append(heading('Agents'), connect); box.append(top);
    for (const agent of rows) {
      const row = press('', () => openAgent(agent.id), 'card'), seen = make('small'); seen.dataset.seen = agent.id;
      row.append(...card(name(agent.name), agent.active ? [agent.machines.length ? [`May ask to use ${both(agent.machines, 'machines')}`] : ['May not ask for any machine', 'caution-text'],
        ...agent.standing.map(item => [['Without asking: ', ...target(item), `, ${until(item)}`]])] : [REVOKED]).childNodes);
      if (agent.active) row.firstElementChild.append(seen);
      box.append(row);
    }
  }

  /** A switch for each account. One that was not pressed shows what is saved, also if that changes meanwhile. */
  function accountSwitches(form, agentId) {
    const box = make('div', 'switches accounts'), note = make('p', 'no-agent'), touched = new Map(); let drawn = null;
    box.addEventListener('change', ({target: {dataset, value, checked}}) => { touched.set(`${dataset.machine} ${value}`, checked); form.update(); });
    form.accounts = () => { const chosen = {}; for (const {dataset, value} of box.querySelectorAll('input:checked')) (chosen[dataset.machine] ||= []).push(value); return chosen; };
    form.saved = () => touched.clear();
    form.showAccounts = () => {
      const rows = state.profiles.flatMap(p => p.accounts.map(a => ({machine: p.id, id: a.id, text: [name(p.name), ...(p.accounts.length > 1 ? [' · ', name(a.username)] : [])], on: a.allowed_agent_ids.includes(agentId)})));
      if (drawn !== JSON.stringify(rows)) {
        drawn = JSON.stringify(rows); const focused = document.activeElement?.value;
        box.replaceChildren(...rows.map(({machine, id, text, on}) => { const row = toggleRow(text, id, touched.get(`${machine} ${id}`) ?? on); row.lastChild.dataset.machine = machine; return row; }));
        if (focused) box.querySelector(`input[value="${CSS.escape(focused)}"]`)?.focus({preventScroll: true});
      }
      box.classList.toggle('hidden', !rows.length);
      note.classList.toggle('hidden', Boolean(box.querySelector('input:checked'))); note.classList.toggle('caution', rows.length > 0);
      note.textContent = rows.length ? 'It cannot ask for any machine until you choose one.' : 'You have no machine yet. Choose it when you add one.';
    };
    return [box, note];
  }
  function agentForm(key, back, home = {agents: true}) {
    const form = make('form', 'page-form'); form.noValidate = true; form.home = home;
    form.append(backTo(...back)); forms.set(key, form); $('#page').append(form); return form;
  }
  const generalProblem = () => { const text = make('p', 'form-error'); text.dataset.problem = ''; text.setAttribute('role', 'alert'); return text; };
  const submitButton = label => { const button = make('button', 'primary', label); button.type = 'submit'; return button; };
  const toAgents = ['Agents', () => openPage({agents: true})];
  /** Send such a form, and return the answer. What went wrong stands in the form, and nothing that was typed is lost. */
  async function sendForm(form, send) {
    if (form.busy) return null;
    const button = form.querySelector('[type="submit"]'); form.busy = button.disabled = true;
    form.querySelectorAll('[data-problem]').forEach(text => clear(form, text.dataset.problem));
    let answer = null, problem = null;
    try { answer = await send(); } catch (error) { problem = error; }
    if (problem && !problem.offline) await refresh().catch(() => {});
    form.busy = button.disabled = false;
    if (!problem) return answer;
    if (problem.status === 401 || problem.status === 423) { await showSignIn(); return null; }
    render();
    if (form.contains(button)) fail(form, problem.details?.field || '', problem.cancelled ? `Not ${button.textContent === 'Approve' ? 'approved' : 'saved'}. Your passkey was not confirmed.`
      : problem.offline ? `Hilait did not answer, so this may not have happened. Press ${button.textContent} again.` : problem.message);
    return null;
  }

  function openAgent(id, saved) {
    const key = `agent/${id}`, agent = state.agents.find(item => item.id === id);
    if (agent && !forms.has(key)) {
      const form = agentForm(key, toAgents), note = make('p', 'page-note'), free = make('div'); let drawn = '';
      form.classList.add('wide'); note.setAttribute('role', 'status');
      form.append(heading(name(agent.name)), note, free);
      // What was pressed but not saved goes when the page is left: later it would look as if it were so.
      form.gone = open => !open || !state.agents.some(item => item.id === id);
      form.update = () => {
        note.classList.toggle('hidden', !page?.saved); note.replaceChildren(); write(note, [].concat(page?.saved || []));
        const items = standingOf(agent);
        form.showAccounts?.();
        if (drawn === JSON.stringify(items)) return;
        drawn = JSON.stringify(items); free.replaceChildren(...(items.length ? [make('h2', '', 'May use without asking')] : []));
        for (const item of items) {
          const revoke = press('Revoke', null, 'danger', true), box = card(item.multipleAccounts ? ['The account ', ...target(item).slice(1)] : target(item), [[until(item).replace('u', 'U')]], revoke);
          free.append(box);
          stopButton(revoke, {path: `/api/authorizations/${item.id}/revoke`, gone: () => !state.authorizations.some(other => other.id === item.id), finish: () => {}, above: revoke});
        }
      };
      if (agent.active) {
        const actions = make('div', 'page-actions end'), switches = accountSwitches(form, id); actions.append(submitButton('Save'));
        form.append(make('h2', '', 'May ask to use'), ...switches, generalProblem(), actions);
        form.addEventListener('change', () => { if (page) page.saved = null; form.update(); });
        form.addEventListener('submit', async event => {
          event.preventDefault();
          if (!await sendForm(form, () => api(`/api/agents/${id}/permissions`, 'POST', {accounts: form.accounts()}))) return;
          await refresh().catch(() => {}); form.saved();
          if (page?.form === key) { page.saved = 'Saved.'; render(); }
        });
      } else form.append(make('p', 'caution', REVOKED[0]));
      form.append(press(`Remove ${visibleText(agent.name)}`, () => stopDialog(`Remove ${visibleText(agent.name)}?`, 'It is stopped everywhere and cannot connect again without a new code. The log stays.', `Remove ${visibleText(agent.name)}`,
        {path: `/api/agents/${id}`, method: 'DELETE', gone: () => !state.agents.some(item => item.id === id)}, toAgents[1]), 'danger page-remove', true));
    }
    openPage(agent ? {form: key, saved} : {agents: true});
  }

  /** The request of a new agent. It stays, also when it is over, until the owner leaves it. */
  function requestForm(id) {
    const key = `request/${id}`, waits = () => state.tokenRequests.find(item => item.id === id), request = waits();
    if (forms.has(key)) return key;
    const form = agentForm(key, toAgents); let over = false;
    form.gone = open => !open && !waits();
    form.update = () => {
      if (over || form.busy || form.denied || waits()) { if (!over) form.showAccounts(); return; }
      over = true; form.replaceChildren(form.firstChild, heading('This request is over'), make('p', '', 'It was approved or denied, or it waited longer than 10 minutes. The agent can ask again.'));
    };
    if (!request) return key;
    const code = make('label', 'page-field code-field', 'Code that the agent gave you'), digits = make('input'), choices = make('fieldset', 'choices'), actions = make('div', 'page-actions end');
    Object.assign(digits, {name: 'code', inputMode: 'numeric', autocomplete: 'off', maxLength: 7}); code.append(digits);
    digits.addEventListener('input', () => clear(form, 'code'));
    choices.append(make('legend', '', 'What may it ask to use?'), ...accountSwitches(form, null));
    const deny = press('Deny', null, 'danger', true); actions.append(deny, submitButton('Approve'));
    const hidden = hiddenCaution(request.name + '\n' + request.reason, 'Deny');
    form.append(heading(sentence('agent', request)), make('p', 'reason', `“${visibleText(request.reason)}”`), ...(hidden ? [make('p', 'caution', hidden)] : []),
      code, make('p', 'hint', 'No code from your own agent? Then it is somebody else’s: deny it.'), choices, generalProblem(), actions);
    deny.addEventListener('click', () => { form.denied = true; });  // then the page goes on by itself
    stopButton(deny, {path: `/api/agent-enrollment/${id}/reject`, gone: () => !waits(), finish: toAgents[1], above: actions});
    form.addEventListener('submit', async event => {
      event.preventDefault(); form.denied = false;
      const answer = await sendForm(form, () => api(`/api/agent-enrollment/${id}/approve`, 'POST', {accounts: form.accounts(), code: digits.value}));
      if (!answer) return;
      const open = page?.form === key; form.denied = true;
      await refresh().catch(() => {});
      if (open && page?.form === key) openAgent(answer.agent_id, [name(request.name), ' is connected. Tell it to go on.']);
    });
    return key;
  }
  function openRequest(id) { openPage({form: requestForm(id)}); }

  // ---- Connect an agent ----
  let setupMessages = null;
  function openConnect() {
    if (!forms.has('connect')) connectForm();
    openPage({form: 'connect', before: state.tokenRequests.map(item => item.id)});
  }
  function connectForm() {
    const form = agentForm('connect', toAgents), el = selector => form.querySelector(selector); let asking = false, drawn = '';
    form.append(heading('Connect an agent')); form.insertAdjacentHTML('beforeend', `
      <label class="page-field">1. Which agent?<select name="client"></select></label>
      <div class="page-field">2. Send it this message</div><div class="code config-snippet" id="agent-message"></div>
      <div class="page-actions"><button type="button" class="primary" data-copy disabled>Copy message</button></div>
      <details class="config-alternative"><summary>My agent cannot reach Hilait</summary><ul class="setting-hint">
        <li>Open <code>${escaped(location.origin)}/health</code> in a browser on the agent’s computer. If that page does not open, the agent cannot reach Hilait either.${location.hostname.endsWith('.ts.net') ? ' That computer needs Tailscale, signed in to your network.' : ''}</li>
        <li>Agents that run in the cloud need an address the internet can reach. If yours is different from this one, enter it here, and the message changes:</li></ul>
        ${input('Address for this agent', 'address', 'url')}</details>
      <div class="page-field">3. Wait here</div><p class="hint">Waiting for the agent. It gives you a code with six digits, and this page then asks for it.</p><div class="asked-before"></div>`);
    const {client, address} = form.elements, text = el('#agent-message'), copy = el('[data-copy]');
    // The address is in every message exactly as in url, so another one can take its place.
    const paint = () => {
      const other = address.value.trim(), usable = address.validity.valid && /^https?:\/\//.test(other);
      text.textContent = setupMessages.messages.find(item => item.id === client.value).text.replaceAll(setupMessages.url, usable ? other : setupMessages.url);
    };
    async function ask() {
      asking = true;
      try { setupMessages = await api('/api/agent-setup-messages'); } catch (error) { text.textContent = error.message; }
      asking = false; if (!setupMessages) return;
      client.append(...setupMessages.messages.map(item => new Option(item.name, item.id)));
      address.value = setupMessages.url; client.onchange = address.oninput = paint; paint(); copy.disabled = false;
    }
    copy.onclick = () => navigator.clipboard.writeText(text.textContent).then(() => toast('Copied. Send it to your agent.'), () => toast('Copy failed; select the text instead', true));
    form.addEventListener('submit', event => event.preventDefault());
    form.update = () => {
      if (page?.form !== 'connect') return;
      if (!setupMessages && !asking && !offline) ask();
      const items = window.HilaitRequests.waiting(state).filter(item => item.kind === 'agent'), key = JSON.stringify(items.map(item => item.id));
      if (drawn !== key) { drawn = key; el('.asked-before').replaceChildren(...items.map(waitingRow)); }
    };
  }
  // Requests wait here until the owner opens one. None of them ever covers what is on the screen.
  function renderWaiting() {
    const items = window.HilaitRequests.waiting(state), list = $('#waiting-list');
    $('#waiting').classList.toggle('hidden', items.length === 0);
    const count = $('#waiting-count'); count.classList.toggle('hidden', items.length === 0); count.textContent = items.length;
    count.parentElement.setAttribute('aria-label', 'Machines' + (items.length ? ` · Waiting for you: ${items.length}` : ''));
    const shown = JSON.stringify(items.map(item => [item.id, item.parts, window.HilaitRequests.asked(item.since)]));
    if (list.dataset.shown === shown) return;  // drawing it again would take the focus away
    const focused = document.activeElement?.dataset?.waiting;
    list.dataset.shown = shown; list.replaceChildren();
    for (const item of items) { const row = waitingRow(item); list.append(row); if (item.id === focused) row.focus({preventScroll: true}); }
  }
  function waitingRow(item) {
    const row = press('', () => item.kind === 'agent' ? openRequest(item.id) : location.assign(item.url), 'waiting-request'); row.dataset.waiting = item.id;
    if (item.kind === 'agent') row.dataset.stops = '';  // this opens without a connection, and there is Deny
    row.append(make('strong', '', item.parts), make('small', '', window.HilaitRequests.asked(item.since))); return row;
  }
  setInterval(() => { if (state) { renderWaiting(); showSeen(); readShown(); } }, 20000);
  function renderSelected() {
    const session = selectedConnection(), grant = watched();
    $('#session-view').classList.toggle('hidden', !session && !grant);
    renderWatch(grant);
    if (!session) { terminalSocket?.close(); terminalSocket = null; if (!grant) { terminal?.dispose(); terminal = null; } else terminal?.type(false); return; }
    if (!terminal || terminal.sessionId !== session.id) openTerminal(session.id);
    terminal.type(grant?.state === 'Paused');
  }
  async function openTerminal(sessionId) {
    terminalSocket?.close(); terminal?.dispose(); $('#terminal').innerHTML = '';
    const profileId = state.sessions.find(item=>item.id===sessionId)?.profile;
    const platform = state.profiles.find(item=>item.id===profileId)?.platform;
    const current = new window.HilaitTerminal($('#terminal'),platform); current.sessionId = sessionId; terminal = current;
    current.type = can => { current.term.options.disableStdin = !can; };
    await current.ready;
    if (terminal !== current || selectedSession !== sessionId) return;
    const url = `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws/terminal/${sessionId}`;
    const socket = new WebSocket(url); terminalSocket = socket;
    socket.onopen = () => { socket.send(JSON.stringify({type:'auth', token})); current.fit(); if (!current.term.options.disableStdin) current.focus(); socket.send(JSON.stringify({type:'resize', columns:current.columns(), rows:current.rows()})); };
    socket.onmessage = event => { if (terminal !== current) return; const item = JSON.parse(event.data); if (item.type === 'output') { current.running = false; current.write(item.base64); } else if (['command', 'result', 'file'].includes(item.type)) drawNote(current, item); else if (item.type === 'reset') (current.running = false, current.write('G2M='))/* full terminal reset: the whole buffer follows */; else if (item.type === 'screen_request') socket.send(JSON.stringify({type:'screen_response', id:item.id, screen:current.screen()})); else if (item.type === 'closed') refresh(); };
    current.onInput = data => { if (socket.readyState === 1) socket.send(JSON.stringify({type:'input', text:data})); };
    current.onBinary = base64 => { if (socket.readyState === 1) socket.send(JSON.stringify({type:'input', base64})); };
    current.onResize = (columns, rows) => { if (socket.readyState === 1) socket.send(JSON.stringify({type:'resize', columns, rows})); };
    current.onStatus = toast;
  }
  // ---- Settings: one page that says how things are, and a page behind each line ----
  const SETTINGS = {notifications: ['Notifications', notificationSettings], passkeys: ['Passkeys', passkeySettings], secrets: ['Secrets', secretSettings], review: ['AI review', reviewSettings],
    log: ['Log', logSettings], backup: ['Backup', backupSettings], restore: ['Restore a backup', restoreSettings], updates: ['Update', updateSettings]};
  const settingsBox = name => $(`#settings-page > [data-settings="${name}"] > .settings-content`);
  function openSettings(name, more) { openPage({settings: name}, name === true); if (name === true) readFacts(); else SETTINGS[name][1](more); }
  function renderSettings() {
    const name = page.settings, all = $('#settings-page');
    if (!settingsBox(name)) {
      const section = make('section'); section.dataset.settings = name;
      section.append(...(name === true ? [] : [backTo('Settings', () => openSettings(true))]), heading(name === true ? 'Settings' : SETTINGS[name][0]), make('div', 'settings-content')); all.append(section);
    }
    for (const section of all.children) section.classList.toggle('hidden', section.dataset.settings !== String(name));
    if (name === true) renderOverview(); else if (name === 'secrets' || name === 'review') SETTINGS[name][1]();
  }
  let learned = {};  // what the lines show that is not in the state
  function readFacts() {
    const read = (key, task) => task().then(value => { learned[key] = value; if (page?.settings === true) render(); }, () => {});
    read('push', async () => { const [{devices}, here] = await Promise.all([api('/api/push'), thisDevice().catch(() => ({}))]); return {devices, here: here.hash}; });
    read('update', () => api('/api/update'));
  }
  const firstAnd = names => names.length > 2 ? `${names[0]} and ${names.length - 1} more` : names.join(' and ');
  function renderOverview() {
    const {push, update} = learned, {model, problem, off} = state.reviewSettings, secrets = state.secrets.map(item => item.name), days = state.retentionDays, wait = ['Checking…'];
    const mine = push?.devices.find(device => device.endpoint_sha256 === push.here), devices = push ? [...(mine ? [touch() ? 'this phone' : 'this computer'] : []), ...push.devices.filter(device => device !== mine).map(device => device.name)] : [];
    const rows = [
      ['Notifications', ...!push ? [wait, 'Change'] : devices.length ? [[`On for ${firstAnd(devices)}`], 'Change'] : [['Off. You only see requests while Hilait is open.', 'caution-text'], 'Turn on', () => openSettings('notifications', true)], 'notifications'],
      ['Passkeys', ...state.passkeys === 1 ? [['You have only one. If you lose it, nobody can open Hilait again.', 'caution-text'], 'Add a second'] : [[`${state.passkeys} passkeys`], 'Change'], 'passkeys'],
      ['Secrets', ...secrets.length ? [[`${firstAnd(secrets)}${secrets.length > 1 ? ' that' : ', which'} agents may use in commands that you approve`], 'Change'] : [['None'], 'Add', () => openSecret()], 'secrets'],
      ['AI review', ...!model || off ? [['Off. Nobody checks what agents do, except you.'], model ? 'Change' : 'Set up'] : [problem ? ['Not working: the model does not answer. Nobody checks what agents do, except you.', 'caution-text'] : [`On, with ${visibleText(model)}`], 'Change'], 'review'],
      ['Log', [days === null ? 'Kept forever' : `Kept for ${counted(days, 'day')}`], 'Change', 'log'],
      ['Backup', ['Saves machines, agents and settings in one encrypted file'], 'Create', 'backup'],
      ['Update', ...!update ? [wait, 'What is new'] : update.releases[0]?.newer ? [[`Version ${update.latest} is ready`], 'Update'] : [[update.error ? `Hilait ${update.current}. ${update.error}` : `Hilait ${update.current} is the newest version`], 'What is new'], 'updates'],
    ], box = settingsBox(true), key = JSON.stringify(rows);
    if (box.dataset.drawn === key) return;  // drawing it again would take the focus away
    const focused = box.contains(document.activeElement) && document.activeElement.getAttribute('aria-label');
    box.dataset.drawn = key; box.replaceChildren(...rows.map(([title, line, label, ...rest]) => {
      const button = press(label, rest.length > 1 ? rest[0] : () => openSettings(rest.at(-1))); button.setAttribute('aria-label', `${label}: ${title}`); return card(title, [line], button);
    }), press('Sign out', signOut, 'sign-out'));
    if (focused) box.querySelector(`[aria-label="${CSS.escape(focused)}"]`)?.focus({preventScroll: true});
  }
  // ---- Settings → Secrets: values go in and are never shown again ----
  const day = value => new Date(value).toLocaleDateString();
  /** Up to 1.3.5, a secret could have an end date or be for one use. No agent can use such a one until this is answered. */
  function renderKeep(box) {
    const items = state.secrets.filter(item => item.ask_keep), key = JSON.stringify(items.map(item => [item.id, item.name]));
    if (box.dataset.drawn === key) return;
    box.dataset.drawn = key; box.replaceChildren(...items.map(item => {
      const keep = press('Keep', async () => {
        problem.replaceChildren(); keep.disabled = true;
        try { await api(`/api/secrets/${item.id}/keep`, 'POST', {}); await refresh(); }
        catch (error) { if (error.status === 401 || error.status === 423) await showSignIn(); else problem.append(error.cancelled ? 'Your passkey was not confirmed.' : error.message); }
        keep.disabled = false;
      }, 'primary'), remove = press('Delete', null, 'danger', true), row = card(['Keep ', name(item.name), '?'], [['Hilait no longer deletes secrets by itself.']], [keep, remove]), problem = make('p', 'form-error');
      problem.setAttribute('role', 'alert'); row.append(problem);
      stopButton(remove, {...deleteSecret(item), finish: () => {}, above: problem}); return row;
    }));
  }
  const deleteSecret = item => ({path: `/api/secrets/${item.id}`, method: 'DELETE', gone: () => !state.secrets.some(secret => secret.id === item.id)});
  function secretSettings() {
    const box = settingsBox('secrets');
    if (!box.firstChild) {
      const add = make('div', 'page-actions'); add.append(press('Add a secret', () => openSecret(), 'primary'));
      box.append(make('p', 'setting-hint', 'Tokens, passwords and keys that an agent may use in a command that you approve. Hilait hides the value in every terminal, file that an agent reads, and log, but a command can still give it away. Read each command before you approve it. Nobody can see the value again here.'),
        add, make('div', 'keep-secrets'), make('div', 'saved-secrets'));
    }
    renderKeep(box.querySelector('.keep-secrets'));
    const list = box.lastChild, rows = state.secrets.filter(item => !item.ask_keep).map(item => [item, mayAsk(item.agent_ids), state.profiles.filter(p => item.profile_ids.includes(p.id)).map(p => p.name)]), key = JSON.stringify(rows);
    if (list.dataset.drawn === key) return;
    list.dataset.drawn = key; list.replaceChildren(...rows.map(([item, agents, machines]) => card(item.name, [agents, machines.length ? [`On ${both(machines, 'machines')}`] : ['On no machine', 'caution-text'],
      [`${item.replaced_utc ? `Replaced ${day(item.replaced_utc)}` : `Added ${day(item.created_utc)}`} · ${item.last_used_utc ? `last used ${moment(item.last_used_utc)} by ${visibleText(item.last_used_by)}` : 'never used'}`]],
      press('Change', () => openSecret(item)))), ...(state.secrets.length ? [] : [make('p', 'hint', 'No secrets saved.')]));
  }
  function openSecret(item) {
    const key = `secret/${item?.id || 'new'}`, toSecrets = () => openSettings('secrets');
    if (!forms.has(key)) {
      const form = agentForm(key, ['Secrets', toSecrets], {settings: 'secrets'}), actions = make('div', 'page-actions end'); actions.append(submitButton('Save'));
      form.gone = () => item && !state.secrets.some(secret => secret.id === item.id);
      form.chosen = {agents: item?.agent_ids || [], machines: item?.profile_ids || []};
      form.append(heading(item ? `Change ${item.name}` : 'Add a secret'), make('p', 'hint', 'An agent can use it in a command that you approve. Hilait hides it in the output, but a command can still give it away. You cannot see it again here.'));
      form.insertAdjacentHTML('beforeend', `${input('Name', 'name', 'text', 'maxlength="64" placeholder="DEPLOY_TOKEN"')}
        <label class="page-field">Secret<textarea name="value" class="masked" rows="3" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="${item ? KEEP : 'A token, a password or a whole key'}"></textarea></label>
        <fieldset class="choices"><legend>Which agents may ask to use it?</legend><div class="agents switches"></div><p class="no-agent"></p></fieldset>
        <fieldset class="choices"><legend>On which machines?</legend><div class="machines switches"></div><p class="no-agent"></p></fieldset>`);
      const box = form.elements.name, value = form.elements.value, chosen = of => [...form.querySelectorAll(`.${of} input:checked`)].map(one => one.value);
      box.value = item?.name || '';
      box.addEventListener('input', () => { const at = box.selectionStart; box.value = box.value.toUpperCase().replace(/[\s-]/g, '_'); box.setSelectionRange(at, at); });
      form.addEventListener('input', ({target}) => { if (target.name) clear(form, target.name); showChoices(form); });
      form.append(generalProblem(), actions);
      form.addEventListener('submit', async event => {
        event.preventDefault();
        const saved = await sendForm(form, () => api('/api/secrets', 'POST', {id: item?.id, name: box.value, value: value.value, agent_ids: chosen('agents'), profile_ids: chosen('machines')}));
        if (!saved) return;
        const open = page?.form === key; form.remove(); forms.delete(key);
        await refresh().catch(() => {});
        if (open) toSecrets(); toast(`${saved.name} is saved.`);
      });
      if (item) form.append(press(`Delete ${item.name}`, () => stopDialog(`Delete ${item.name}?`, 'Agents can no longer use it. Hilait does not cancel it where it comes from: do that too if it is no longer needed.', `Delete ${item.name}`, deleteSecret(item), toSecrets), 'danger page-remove', true));
    }
    openPage({form: key});
  }
  // ---- Settings → Update: what is new, guided install and restart ----
  const UPDATE_PHASES=[['queued','Waiting for the updater'],['checking','Checking the release'],['installing','Installing'],['restarting','Restarting Hilait'],['reconnecting','Reconnecting'],['done','Done']];
  let updateWatch=null;
  async function updateSettings(refreshList = false) {
    const box = settingsBox('updates'); box.innerHTML = '<p>Checking for updates…</p>';
    let data; try { data = learned.update = await api('/api/update' + (refreshList ? '?refresh=true' : '')); } catch (error) { box.innerHTML = `<p class="error">${escaped(error.message)}</p>`; return; }
    const releases = data.releases || [], release = releases[0]?.newer ? releases[0] : null, status = data.status || {};
    const active = ['queued','checking','installing','restarting','rolling_back'].includes(status.phase);
    const recentFailure = status.phase === 'failed' && Date.now() / 1000 - (status.updated || 0) < 86400;
    const notes = r => `<article class="release-card" data-release="${escaped(r.version)}"><header><strong>${escaped(r.version)}</strong>${r.current ? '<span class="release-badge">Installed</span>' : r.newer ? '<span class="release-badge new">New</span>' : ''}<time>${escaped(r.date)}</time></header>${r.notes.length ? `<ul>${r.notes.map(n => `<li>${escaped(n)}</li>`).join('')}</ul>` : '<p class="setting-hint">No notes.</p>'}</article>`;
    box.innerHTML = `
      <div class="update-summary"><div><span class="setting-hint">Installed</span><strong>Hilait ${escaped(data.current)}</strong><small>Build ${escaped(data.build || '')}</small></div>
        <div><span class="setting-hint">Latest</span><strong>${escaped(data.latest || 'unknown')}</strong><small>${release ? `Version ${escaped(release.version)} is ready` : data.error ? '' : 'You are up to date'}</small></div></div>
      ${data.error ? `<p class="review-status" role="status">${escaped(data.error)}</p>` : ''}
      ${active ? `<div class="update-banner" role="status"><span>Updating to ${escaped(status.version || '')}: ${escaped(status.message || status.phase)}</span><button id="update-show-progress">Show progress</button></div>` : ''}
      ${recentFailure ? `<div class="review-status" role="alert"><strong>Last update did not complete.</strong> ${escaped(status.message || '')}${status.log ? `<details><summary>Installer output</summary><pre class="code">${escaped(status.log)}</pre></details>` : ''}</div>` : ''}
      ${!data.supported ? '<p class="setting-hint">In-app updates need Hilait running as a Linux systemd service. Update this installation with <code>python -m pip install --upgrade</code>.</p>' : !data.updater ? `<div class="setting-row"><strong>One-time setup</strong><p class="setting-hint">Hilait runs as an unprivileged service and cannot reinstall itself. Run this once on the server to add the small root helper that installs the newest version and restarts Hilait:</p><div class="code config-snippet">${escaped(data.setup_command)}</div><div class="actions"><button id="copy-update-setup">Copy command</button><button id="update-recheck" class="primary">I ran it, check again</button></div></div>` : ''}
      <div class="page-actions"><button type="button" id="update-check">Check for updates</button>${release ? `<button type="button" id="update-submit" class="primary" ${!data.updater || active ? 'disabled' : ''}>Update to ${escaped(release.version)}</button>` : ''}</div>
      <h2>What is new</h2><div class="release-list" id="release-list"></div><div class="page-actions"><button type="button" id="release-older">Show older</button></div>`;
    let count = Math.max(1, releases.filter(r => r.newer).length);
    const show = () => { $('#release-list').innerHTML = releases.slice(0, count).map(notes).join('') || '<p class="setting-hint">The release list is unavailable.</p>'; $('#release-older').classList.toggle('hidden', count >= releases.length); };
    show(); $('#release-older').onclick = () => { count += 10; show(); };
    $('#update-check').onclick = () => updateSettings(true);
    $('#update-show-progress')?.addEventListener('click', () => watchUpdate(status.version));
    $('#copy-update-setup')?.addEventListener('click', () => navigator.clipboard.writeText(data.setup_command).then(() => toast('Setup command copied'), () => toast('Copy failed; select the text instead', true)));
    $('#update-recheck')?.addEventListener('click', () => updateSettings(true));
    $('#update-submit')?.addEventListener('click', () => confirmUpdate(data, release));
  }
  function confirmUpdate(data,release){
    
    openModal(head(`Update Hilait to ${release.version}`)+`<form id="update-confirm"><p class="confirm-copy">Hilait will install ${escaped(release.version)} and restart. Hilait is locked after the restart: sign in with your passkey to unlock it.</p>
      ${data.active_grants?'<p class="caution-text">Agents that work now are stopped, and have to ask you again.</p>':''}
      <p class="setting-hint">You will confirm with your passkey.</p>
      <div class="actions"><button type="button" data-close>Cancel</button><button type="submit" class="primary">Install and restart</button></div></form>`,true);
    const form=$('#update-confirm');
    form.onsubmit=async event=>{event.preventDefault();const submit=form.querySelector('[type=submit]');submit.disabled=true;
      try{await api('/api/update','POST',{version:release.version});closeModal();watchUpdate(release.version);}
      catch(error){submit.disabled=false;toast(error.message,true);}};
  }
  function updateOverlay(){let overlay=$('#update-overlay');if(!overlay){overlay=document.createElement('div');overlay.id='update-overlay';overlay.className='update-overlay';overlay.setAttribute('role','dialog');overlay.setAttribute('aria-modal','true');overlay.setAttribute('aria-labelledby','update-overlay-title');document.body.appendChild(overlay);}return overlay;}
  function renderUpdate(target,phase,message,log,final){
    const order=UPDATE_PHASES.map(p=>p[0]),index=Math.max(0,order.indexOf(phase==='rolling_back'?'restarting':phase));
    updateOverlay().innerHTML=`<div class="update-panel"><h2 id="update-overlay-title">${phase==='failed'?'Update did not complete':phase==='done'?'Hilait is updated':`Updating Hilait to ${escaped(target)}`}</h2>
      ${phase==='failed'?'':`<ol class="update-steps">${UPDATE_PHASES.map(([key,text],i)=>`<li class="${i<index?'done':i===index?'current':''}">${escaped(text)}</li>`).join('')}</ol>`}
      <p class="update-message" role="status">${escaped(message||'')}</p>
      ${log?`<details><summary>Installer output</summary><pre class="code">${escaped(log)}</pre></details>`:''}
      ${final?`<div class="actions"><button id="update-overlay-close" class="primary">Close</button></div>`:'<p class="setting-hint">Keep this page open. It reloads by itself when the new version answers.</p>'}</div>`;
    $('#update-overlay-close')?.addEventListener('click',()=>{updateOverlay().remove();});
  }
  async function watchUpdate(target){
    if(updateWatch)return;const started=Date.now();let lastPhase='queued',serverLost=false,sawDown=false;
    closeModal();renderUpdate(target,'queued','Waiting for the updater service to pick up the request.');
    const reloadWhenReady=async()=>{try{const response=await fetch('/health',{cache:'no-store'});if(!response.ok){sawDown=true;return false;}const health=await response.json();if(health.status==='ready'&&(health.version===target||(health.version===undefined&&sawDown))){renderUpdate(target,'reconnecting',`Hilait ${target} is running. Reloading…`);setTimeout(()=>location.reload(),800);return true;}}catch{sawDown=true;}return false;};
    updateWatch=setInterval(async()=>{
      if(Date.now()-started>15*60*1000){clearInterval(updateWatch);updateWatch=null;renderUpdate(target,'failed','The update is taking longer than expected. Check Settings → Update or the server log (journalctl -u hilait-update).',null,true);return;}
      let current;try{current=await rawApi('/api/update/status');}catch{serverLost=true;}
      if(serverLost||!current){renderUpdate(target,'restarting','Hilait is restarting…');if(await reloadWhenReady()){clearInterval(updateWatch);updateWatch=null;}return;}
      if(current.current===target&&(current.phase==='done'||serverLost||lastPhase==='restarting')){clearInterval(updateWatch);updateWatch=null;renderUpdate(target,'reconnecting',`Hilait ${target} is running. Reloading…`);setTimeout(()=>location.reload(),800);return;}
      if(current.phase==='failed'&&(current.version===target)){clearInterval(updateWatch);updateWatch=null;renderUpdate(target,'failed',current.message,current.log,true);return;}
      lastPhase=current.phase||lastPhase;renderUpdate(target,lastPhase,current.message);
      if(lastPhase==='restarting'&&await reloadWhenReady()){clearInterval(updateWatch);updateWatch=null;}
    },2000);
  }
  async function resumeUpdateWatch(){try{const s=await rawApi('/api/update/status');
    // This page already runs the requested version: the update is finished even if the updater has not written "done" yet.
    const arrived=s.version&&s.version===s.current&&['restarting','done'].includes(s.phase)&&Date.now()/1000-(s.updated||0)<300;
    if(arrived){if(sessionStorage.getItem('hilait-updated')!==s.id){sessionStorage.setItem('hilait-updated',s.id);toast(`Hilait updated to ${s.current}`);}return;}
    if(['queued','checking','installing','restarting','rolling_back'].includes(s.phase)&&s.version)watchUpdate(s.version);
  }catch{}}
  function logSettings() {
    const box = settingsBox('log'), saved = state.retentionDays, preset = saved === null ? 'forever' : [7, 30, 90, 365].includes(saved) ? String(saved) : 'custom';
    if (box.dataset.drawn === String(saved)) return;  // what was chosen and not saved stays
    box.dataset.drawn = String(saved);
    box.innerHTML = `<form><label class="page-field">Keep the log<select name="retention"><option value="forever">Forever</option><option value="7">7 days</option><option value="30">30 days</option><option value="90">90 days</option><option value="365">1 year</option><option value="custom">Another number of days</option></select></label>
      <div class="custom-days">${input('Days', 'days', 'number', `min="1" max="3650" step="1" value="${saved ?? ''}"`)}</div>
      <p class="setting-hint">An entry stays complete until nothing happened in it for this time. Older ones are deleted when you save, and then every hour. Work that is going on stays.</p><p class="form-error" data-problem="" role="alert"></p><div class="page-actions end"><button type="submit" class="primary">Save</button></div></form>`;
    const form = box.firstChild, {retention, days} = form.elements, custom = () => form.querySelector('.custom-days').classList.toggle('hidden', retention.value !== 'custom');
    form.noValidate = true; retention.value = preset; retention.onchange = custom; custom(); days.oninput = () => clear(form, 'days');
    form.onsubmit = event => {
      event.preventDefault(); clear(form, 'days');
      const kept = retention.value === 'forever' ? null : Number(retention.value === 'custom' ? days.value : retention.value);
      if (kept !== null && !(Number.isInteger(kept) && kept >= 1 && kept <= 3650)) { fail(form, 'days', 'Enter a number from 1 to 3650.'); return; }
      const save = () => api('/api/activity/settings', 'PUT', {retention_days: kept}), after = () => { toast('Saved.'); openSettings(true); };
      if (kept !== null && (saved === null || kept < saved)) confirmDialog('Delete older entries?', `Everything that is older than ${counted(kept, 'day')} is deleted from the log, and cannot come back. Work that is going on stays.`, 'Save and delete', save, after);
      else action(save, after);
    };
  }
  const MODELS_FROM = [['local', 'Ollama, on your own computer'], ['openai', 'OpenAI'], ['anthropic', 'Anthropic'], ['google', 'Google (Gemini)'], ['grok', 'Grok (xAI)']];
  function reviewSettings() {
    const box = settingsBox('review'), saved = state.reviewSettings, key = JSON.stringify([saved.model, saved.problem, saved.last, saved.off, saved.tooLong, saved.failed]), shown = box.querySelector('[data-review]');
    if (saved.model && shown?.dataset.review === key) { const stop = shown.querySelector('input'); if (stop) stop.checked = saved.stop; return; }  // drawing it again would take it away from under the finger
    if (!saved.model && box.querySelector('form')) return;  // nor what was typed
    const hint = text => make('p', 'setting-hint', text);
    const change = (path, body) => action(() => api(`/api/review/${path}`, 'POST', body));
    const privacy = 'The model gets the commands and the terminal output, which can contain private data.';
    if (saved.off) {  // up to 1.3.5 it reviewed only on demand
      const turnOn = press('Turn on', () => { turnOn.disabled = true; change('connect', {}).then(() => { turnOn.disabled = false; }); }, 'primary'), off = card([name(saved.model)], [['Off. Nobody checks what agents do, except you.']], [turnOn, press('Disconnect', () => change('disconnect', {}))]);
      off.classList.add('long'); off.dataset.review = key; box.replaceChildren(off, hint(`When it is on, it reviews every session by itself. ${privacy}`));
      return;
    }
    if (saved.model) {
      const missing = (count, why) => count ? [[`${counted(count, 'session')} ${count === 1 ? 'was' : 'were'} not reviewed completely: ${why}. The log says which.`, 'caution-text']] : [];
      const lines = [...(saved.problem ? [['Not working: the model does not answer. Nobody checks what agents do, except you.', 'caution-text'], [visibleText(saved.problem)]] : [[saved.last ? `Last review ${moment(saved.last.utc)}: ${visibleText(saved.last.problem || 'no problem')}` : 'No review yet']]),
        ...missing(saved.tooLong, 'too much text for the AI review'), ...missing(saved.failed, 'the AI review failed')];
      const row = toggleRow('Stop the agent when the review finds something dangerous', 'stop', saved.stop), switches = make('div', 'switches'); switches.append(row); switches.dataset.review = key;
      row.lastChild.onchange = ({target}) => { target.disabled = true; change('stop', {stop: target.checked}).then(() => { target.disabled = false; target.checked = state.reviewSettings.stop; }); };
      box.replaceChildren(card(['Connected to ', name(saved.model)], lines, [...(saved.problem ? [press('Check again', event => { event.target.disabled = true; change('connect', {}).then(() => { event.target.disabled = false; }); })] : []), press('Disconnect', () => change('disconnect', {}))]),
        switches, hint('You get a notification each time. The agent then has to ask you again.'));
      return;
    }
    const form = make('form'), labelled = (text, input) => { const label = make('label', 'page-field', text); label.append(input); return label; }, general = generalProblem();
    const options = (named, rows) => { const list = make('select'); list.name = named; list.append(...rows.map(([value, text]) => new Option(text, value))); return list; };
    const from = options('provider', MODELS_FROM), where = make('div'), model = make('div'), send = submitButton('Connect'), end = make('div', 'page-actions end'); end.append(send); form.noValidate = true; form.id = 'review-form';
    const ask = () => {
      const input = make('input'), local = from.value === 'local'; input.name = local ? 'endpoint' : 'api_key'; input.type = local ? 'url' : 'password'; input.autocomplete = 'off'; input.value = local ? 'http://localhost:11434' : '';
      input.oninput = () => { model.replaceChildren(); clear(form, input.name); }; where.replaceChildren(labelled(local ? 'Address' : 'API key', input)); model.replaceChildren();
    };
    from.onchange = ask; ask();
    form.append(labelled('Model from', from), where, model, general, hint(privacy), end);
    form.onsubmit = async event => {
      event.preventDefault(); send.disabled = true; send.textContent = 'Connecting…'; form.querySelectorAll('[data-problem]').forEach(text => clear(form, text.dataset.problem));
      try {
        const found = await api('/api/review/connect', 'POST', formData(form));
        if (found.models) { model.replaceChildren(labelled('Model', options('model', found.models.map(one => [one, visibleText(one)])))); model.querySelector('select').focus(); }
        else await refresh();
      } catch (error) { if (error.status === 401 || error.status === 423) await showSignIn(); else if (form.isConnected) fail(form, error.details?.field || '', error.message); }
      send.disabled = false; send.textContent = 'Connect';
    };
    box.replaceChildren(hint('A second AI reads what each agent did and compares it with its purpose. It is off until you connect a model.'), form);
  }
  // ---- Browser (Web Push) notifications ----
  const pushSupported = () => window.isSecureContext && 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;
  const iosNeedsHomeScreen = () => /iPhone|iPad|iPod/.test(navigator.userAgent) && !navigator.standalone && !matchMedia('(display-mode: standalone)').matches;
  function deviceName() {
    const ua = navigator.userAgent;
    const platform = /iPhone/.test(ua) ? 'iPhone' : /iPad/.test(ua) ? 'iPad' : /Android/.test(ua) ? 'Android' : /Windows/.test(ua) ? 'Windows' : /Mac OS X/.test(ua) ? 'Mac' : /Linux/.test(ua) ? 'Linux' : 'Device';
    const browser = /Edg\//.test(ua) ? 'Edge' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'browser';
    return `${platform} · ${matchMedia('(display-mode: standalone)').matches || navigator.standalone ? 'Hilait app' : browser}`;
  }
  function pushKey(text) { const raw = atob((text + '='.repeat((4 - text.length % 4) % 4)).replace(/-/g, '+').replace(/_/g, '/')); return Uint8Array.from(raw, c => c.charCodeAt(0)); }
  async function pushSubscription() { if (!pushSupported()) return null; const registration = await navigator.serviceWorker.getRegistration('/'); return registration ? registration.pushManager.getSubscription() : null; }
  async function enablePush() {
    if ((await Notification.requestPermission()) !== 'granted') throw new Error('Notifications are blocked for Hilait. Allow them in your browser or phone settings, then try again.');
    const {publicKey} = await api('/api/push');
    const registration = await navigator.serviceWorker.register('/sw.js', {scope: '/'}); await navigator.serviceWorker.ready;
    let subscription = await registration.pushManager.getSubscription();
    if (subscription && subscription.options?.applicationServerKey && btoa(String.fromCharCode(...new Uint8Array(subscription.options.applicationServerKey))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') !== publicKey) { await subscription.unsubscribe(); subscription = null; }
    subscription ||= await registration.pushManager.subscribe({userVisibleOnly: true, applicationServerKey: pushKey(publicKey)});
    return api('/api/push/devices', 'POST', {...subscription.toJSON(), name: deviceName()});
  }
  if (pushSupported()) {
    navigator.serviceWorker.register('/sw.js', {scope: '/'}).catch(() => {});
    navigator.serviceWorker.addEventListener('message', event => { if (event.data?.type === 'hilait-push-resubscribe' && token && Notification.permission === 'granted') enablePush().catch(() => {}); });
  }
  /** The subscription of this browser. Hilait never lists the address of a device, only a hash of it. */
  async function thisDevice() {
    const subscription = await pushSubscription();
    const hash = subscription && [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(subscription.endpoint)))].map(byte => byte.toString(16).padStart(2, '0')).join('');
    return {subscription, hash};
  }
  const turnOn = async () => { try { await enablePush(); toast('Notifications are on for this device'); } catch (error) { toast(error.message, true); } };
  async function pushSection(box) {
    const area = $('#push-area');
    if (!pushSupported()) { area.innerHTML = '<p class="setting-hint">This browser cannot show notifications from Hilait' + (window.isSecureContext ? '.' : ': open Hilait over HTTPS.') + '</p>'; return; }
    if (iosNeedsHomeScreen()) { area.innerHTML = '<p class="setting-hint">On iPhone and iPad, notifications work only in the Home Screen app: tap Share, then Add to Home Screen, open Hilait from there and come back here.</p>'; return; }
    let settings, subscription, hash;
    try { [settings, {subscription, hash}] = await Promise.all([api('/api/push'), thisDevice()]); } catch (error) { area.innerHTML = `<p class="error">${escaped(error.message)}</p>`; return; }
    const blocked = Notification.permission === 'denied';
    const here = subscription && Notification.permission === 'granted' ? subscription.endpoint : null;
    const devices = settings.devices.map(device => `<li class="push-device"><span><strong>${escaped(device.name)}</strong><small>Added ${escaped(new Date(device.created_utc).toLocaleDateString())}${device.last_sent_utc ? ` · last notified ${escaped(new Date(device.last_sent_utc).toLocaleString())}` : ''}</small></span><span class="push-device-actions"><button type="button" data-push-test="${escaped(device.id)}">Test</button><button type="button" data-push-remove="${escaped(device.id)}">Remove</button></span></li>`).join('');
    area.innerHTML = `<div class="setting-row"><span><strong>This device</strong><small>${blocked ? 'Notifications are blocked for Hilait in this browser’s settings.' : here ? 'Notifications are on.' : 'Notifications are off.'}</small></span>${here ? '<button type="button" id="push-off">Turn off</button>' : `<button type="button" class="primary" id="push-on" ${blocked ? 'disabled' : ''}>Turn on notifications</button>`}</div>${devices ? `<ul class="push-devices">${devices}</ul>` : '<p class="setting-hint">No device receives browser notifications yet.</p>'}`;
    const rerender = () => pushSection(box);
    $('#push-on')?.addEventListener('click', async () => { await turnOn(); rerender(); });
    const list = listFrom('/api/push', 'devices', settings.devices);
    const removes = (button, body, isIt, finish, above) => stopButton(button, {path: '/api/push/devices/remove', body, look: list.look, gone: () => !list.has(isIt),
      above, finish: async () => { await finish(); rerender(); }});
    if (here) removes($('#push-off'), {endpoint: here}, device => device.endpoint_sha256 === hash,
      async () => { await subscription.unsubscribe().catch(() => {}); toast('Notifications are off for this device'); }, $('#push-off'));
    area.querySelectorAll('[data-push-test]').forEach(button => button.onclick = async () => { try { await api(`/api/push/devices/${encodeURIComponent(button.dataset.pushTest)}/test`, 'POST', {}); toast('Test notification sent'); } catch (error) { toast(error.message, true); } rerender(); });
    area.querySelectorAll('[data-push-remove]').forEach(button => removes(button, {id: button.dataset.pushRemove}, device => device.id === button.dataset.pushRemove, () => toast('Device removed'), button.closest('li').querySelector('small')));
  }
  async function notificationSettings(now = false) {
    const box = settingsBox('notifications');
    if (!box.firstChild) box.innerHTML = '<p class="setting-hint">Get access requests, sudo requests and requests of new agents as notifications on this phone or computer, like any website. Tapping one opens Hilait on that request.</p><div id="push-area"><p>Checking this device…</p></div>';
    if (now && pushSupported() && !iosNeedsHomeScreen()) await turnOn();
    await pushSection(box);
  }
  // ---- Settings → Backup: one encrypted file, made and opened in the server's memory ----
  function suggestPassphrase() {
    // 30 random characters without look-alikes: almost 150 random bits.
    const alphabet='abcdefghjkmnpqrstuvwxyz23456789x',bytes=crypto.getRandomValues(new Uint8Array(30));
    return [...bytes].map((byte,i)=>(i&&i%5===0?'-':'')+alphabet[byte%32]).join('');
  }
  async function readError(response){const data=await response.json().catch(()=>({}));return new Error(data.error||data.detail||`Request failed (${response.status})`);}
  function restoreSettings() {
    const box=settingsBox('restore');if(box.firstChild)return;
    box.innerHTML=`<p class="setting-hint">Brings back the machines, passwords and keys, secrets, agents and settings saved in a Hilait backup file. They are encrypted under this server's own passkeys. This is possible only on a new installation, before you add a machine, an agent or a secret.</p>
      <form id="restore-form" class="form-grid"><label class="full">Backup file<input name="file" type="file" accept=".hilait" required></label>${field('Passphrase of the backup','passphrase','','password','required autocomplete="off" class="full"')}<p id="restore-error" class="form-error full hidden" role="alert"></p><div class="actions full"><button class="primary">Restore</button></div></form>`;
    const form=$('#restore-form');form.onsubmit=async event=>{event.preventDefault();const button=form.querySelector('[class="primary"]'),error=$('#restore-error');button.disabled=true;button.textContent='Restoring…';error.classList.add('hidden');
      try{const response=await fetch('/api/backup/restore',{method:'POST',headers:{Authorization:'Bearer '+token},body:new Blob([JSON.stringify({passphrase:form.passphrase.value})+'\n',form.file.files[0]])});
        if(!response.ok)throw await readError(response);const done=await response.json();form.reset();await refresh();openPage(null);toast(`Restored ${counted(done.connections,'machine')} and ${counted(done.agents,'agent')}`);}
      catch(problem){error.textContent=problem.message;error.classList.remove('hidden');}finally{button.disabled=false;button.textContent='Restore';}};
  }
  function backupSettings() {
    const box=settingsBox('backup');if(box.firstChild)return;  // what was typed stays
    box.innerHTML=`<p class="setting-hint">One encrypted file with your machines, saved passwords and keys, agents and settings. Use it to set up Hilait again on a new server. Hilait keeps no copy: save the file somewhere safe, such as a USB drive.</p>
      <p class="review-status"><strong>The passphrase protects everything in the file.</strong> Anyone who gets the file can guess at it offline, so make it long, and store it apart from the file. Without it the backup cannot be opened.</p>
      <form id="backup-form" class="form-grid">${field('Passphrase (at least 20 characters)','passphrase','','text','required minlength="20" autocomplete="off" spellcheck="false" class="full"')}<div class="full"><button type="button" id="backup-suggest">Suggest a strong one</button></div>${field('Type it again','again','','text','required autocomplete="off" spellcheck="false" class="full"')}
      <p class="setting-hint full">Not included: the log and your passkeys.</p><p id="backup-error" class="form-error full hidden" role="alert"></p><div class="actions full"><button type="submit" class="primary">Create backup</button></div></form>`;
    const form=$('#backup-form');$('#backup-suggest').onclick=()=>{form.passphrase.value=suggestPassphrase();form.again.value='';toast('Write it down, then type it again below');form.again.focus();};
    form.onsubmit=async event=>{event.preventDefault();const button=form.querySelector('[type=submit]'),error=$('#backup-error');error.classList.add('hidden');button.disabled=true;
      try{if(form.passphrase.value!==form.again.value)throw new Error('The two passphrases are different.');
        const body=await window.HilaitPasskey.attach('/api/backup','POST',{passphrase:form.passphrase.value},rawApi);
        const response=await fetch('/api/backup',{method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify(body)});if(!response.ok)throw await readError(response);
        const link=document.createElement('a');link.href=URL.createObjectURL(await response.blob());link.download=response.headers.get('Content-Disposition')?.match(/filename="([^"]+)"/)?.[1]||'hilait-backup.hilait';link.click();setTimeout(()=>URL.revokeObjectURL(link.href),60000);form.reset();toast('Backup created');}
      catch(problem){error.textContent=problem.message;error.classList.remove('hidden');}finally{button.disabled=false;}};
  }
  async function passkeySettings() {
    const box=settingsBox('passkeys');box.innerHTML='<p>Loading passkeys…</p>';
    let current;try{current=await api('/api/passkeys');}catch(error){box.innerHTML=`<p class="error">${escaped(error.message)}</p>`;return;}
    const only=current.passkeys.length===1;
    box.innerHTML=`<p class="setting-hint">Your passkeys are the only way into Hilait, and your saved data can be opened only with one of them. There is no recovery: if you lose them all, you set up Hilait again from scratch.</p>
      ${only?'<p class="review-status" role="alert"><strong>You have only one passkey.</strong> Add a second one on another device or a security key now.</p>':''}
      <div class="setting-list">${current.passkeys.map(item=>`<div class="setting-row"><div><strong>${escaped(item.name)}</strong><small>${escaped(item.origin)} · added ${escaped(new Date(item.created_utc).toLocaleString())}${item.last_used_utc?` · last used ${escaped(new Date(item.last_used_utc).toLocaleString())}`:''}</small></div>${only?'':`<div class="actions"><button class="danger" data-stops data-remove-passkey="${escaped(item.id)}" data-name="${escaped(item.name)}">Remove</button></div>`}</div>`).join('')}</div>
      <div class="actions"><button id="passkey-add-here" class="primary">Add a passkey on this device</button><button id="passkey-add-elsewhere">Add from another device or address…</button></div>`;
    const invite=async()=>(await api('/api/passkeys/invite','POST',{})).token;
    $('#passkey-add-here').onclick=async()=>{try{showSetup(await invite(),false);}catch(error){toast(error.message,true);}};
    $('#passkey-add-elsewhere').onclick=async()=>{try{const key=await invite();
      openModal(head('Add a passkey elsewhere','Scan the code with your phone\'s camera, or open the link on another device.')+`<form id="passkey-link-form"><label>Hilait address<input name="address" type="url" value="${escaped(location.origin)}" required></label><div id="passkey-qr" class="qr-code"></div><p id="passkey-qr-hint" class="setting-hint"></p><div class="code config-snippet" id="passkey-link"></div><p class="setting-hint">The code and the link work once, for 15 minutes. Anyone who opens the link can add a passkey and get full access, so do not show or send it to anybody else.</p><div class="actions"><button type="button" data-close>Close</button><button class="primary">Copy link</button></div></form>`,true);
      const form=$('#passkey-link-form'),show=()=>{
        const address=form.address.value.trim().replace(/\/+$/,''),link=address+'/#add='+key,host=/^https?:\/\/([^/:]+)/i.exec(address)?.[1]?.toLowerCase();
        const local=!host||host==='localhost'||host.endsWith('.localhost')||host==='127.0.0.1';  // means the phone itself, on a phone
        $('#passkey-link').textContent=link;$('#passkey-qr').classList.toggle('hidden',local);
        $('#passkey-qr').replaceChildren(...local?[]:[HilaitQR(link,'QR code with the link that adds a passkey')]);
        $('#passkey-qr-hint').textContent=local?'A phone cannot open this address, so there is no code to scan. Enter the address that your phone uses for Hilait.':/\.ts\.net$/.test(host)?'If the phone cannot open this address, install the Tailscale app on it and sign in to the same account.':'';
      };show();form.address.oninput=show;
      form.onsubmit=async e=>{e.preventDefault();try{await navigator.clipboard.writeText($('#passkey-link').textContent);toast('Link copied');}catch(error){toast(error.message,true);}};
    }catch(error){toast(error.message,true);}};
    box.querySelectorAll('[data-remove-passkey]').forEach(button=>button.onclick=()=>{const id=button.dataset.removePasskey,list=listFrom('/api/passkeys','passkeys',current.passkeys);
      stopDialog('Remove '+button.dataset.name,'It can no longer open Hilait, and every other browser is signed out. Confirm with a passkey you are keeping.','Remove passkey',{path:`/api/passkeys/${encodeURIComponent(id)}/delete`,look:list.look,gone:()=>!list.has(item=>item.id===id)},async()=>{await refresh().catch(()=>{});openSettings('passkeys');});});
  }
  /** What to copy for one agent, and whether it has made contact. With `chosen`, that client's setup is shown first. */
  function secretApprovals(approvals){
    openModal(head('Secrets approved for this connection','Each approval covers exactly this command, and ends when the connection closes.')+approvals.map(item=>`<div class="setting-row" data-approval="${escaped(item.id)}"><strong class="secret-name">${escaped(item.secrets.map(secret=>secret.name).join(', '))}</strong><div class="code">${agentText(item.command,true)}</div><div class="actions"><button type="button" class="danger">Revoke</button></div></div>`).join(''),true);
    for(const row of document.querySelectorAll('[data-approval]'))stopButton(row.querySelector('button'),{path:`/api/secret-approvals/${row.dataset.approval}/revoke`,gone:()=>!state.secretApprovals.some(item=>item.id===row.dataset.approval),finish:async()=>{const left=state.secretApprovals.filter(item=>item.session===selectedSession&&item.id!==row.dataset.approval);if(left.length)secretApprovals(left);else closeModal();toast('Approval revoked');}});
  }
  // ---- The log: one card for each session, and the page of one of them ----
  const OUTCOMES = {waiting: ['Waiting for you', 'now'], working: ['Working now', 'now'], finished: ['Finished'], stopped: ['Stopped by you', 'bad'], denied: ['Denied', 'bad'], expired: ['Not answered'],
    failed: ['Could not connect'], restart: ['Ended by a restart'], review: ['Stopped by the AI review', 'bad']};
  const outcome = item => item.outcome === 'idle' ? [`Ended after ${item.idleMinutes ?? 10} minutes without activity`] : OUTCOMES[item.outcome];
  const outcomeTag = item => outcome(item) ? [make('span', `tag ${outcome(item)[1] || ''}`, outcome(item)[0])] : [];
  const who = item => [name(item.agent || 'An agent'), ' on ', name(item.connection || 'a machine'), ...(item.account ? [', ', name(item.account)] : [])];
  const notReviewed = item => ({all: 'Not reviewed: too much text for the AI review.', rest: 'Only the beginning was reviewed: too much text for the AI review.',
    failed: 'Not reviewed: the AI review failed.', failed_rest: 'Only the beginning was reviewed: the AI review failed.'})[item.notReviewed];
  const counted = (number, what) => `${number} ${what}${number === 1 ? '' : 's'}`;
  function facts(item) {
    const end = ['working', 'waiting'].includes(item.outcome) ? Date.now() : new Date(item.lastUtc);
    return [clock(item.startUtc), ...(item.openedUtc ? [counted(Math.max(1, Math.round((end - new Date(item.openedUtc)) / 60000)), 'minute')] : []),
      ...(item.commands ? [counted(item.commands, 'command') + (item.sudo ? `, ${item.sudo} with sudo` : '')] : [])].join(' · ');
  }
  function dayName(value) {
    const yesterday = new Date(); yesterday.setDate(yesterday.getDate() - 1);
    return isToday(value) ? 'Today' : new Date(value).toDateString() === yesterday.toDateString() ? 'Yesterday' : new Date(value).toLocaleDateString([], {weekday: 'long', year: 'numeric', month: 'long', day: 'numeric'});
  }
  let log = null, readingLog = null, entry = null;
  const openLog = () => action(async () => { await readLog(25); openPage({log: true}); });
  function backToLog() {
    if (!log) { openLog(); return; }
    const {entry: last} = page; openPage({log: true}, true);
    $('#log-page').querySelector(`[data-entry="${CSS.escape(last)}"]`)?.focus({preventScroll: true}); readShown();
  }
  /** The newest `count` entries. They are read again while the page is open: an agent goes on working. */
  async function readLog(count) {
    const turn = readingLog = {}, sessions = [];
    let part = {next: ''};
    do {
      part = await api(`/api/logs?limit=${Math.min(100, count - sessions.length)}${part.next ? `&before=${encodeURIComponent(part.next)}` : ''}`);
      if (turn !== readingLog) return;
      sessions.push(...part.sessions);
    } while (part.next && sessions.length < count);
    log = {...part, sessions}; render();
    if (log.loading) setTimeout(() => { if (turn === readingLog && page?.log) readShown(); }, 3000);
  }
  async function openEntry(id) { const found = await api(`/api/logs/${encodeURIComponent(id)}`); entry = found; openPage({entry: id}); }
  /** Read what the open page shows again, unless the owner is marking text in it. */
  async function readShown() {
    if (selectedSession || offline || !getSelection().isCollapsed) return;
    try {
      if (page?.log) await readLog(Math.max(25, log.sessions.length));
      else if (page?.entry && ['working', 'waiting'].includes(entry.outcome)) { const found = await api(`/api/logs/${encodeURIComponent(page.entry)}`); if (found.grant === page?.entry) { entry = found; render(); } }
    } catch (error) { if (error.status === 401 || error.status === 423) await showSignIn(); }  // otherwise the next time
  }
  function renderLog() {
    const box = $('#log-page'), {sessions, next, loading} = log, key = JSON.stringify([sessions, next, loading, state.activityProblems, Math.floor(Date.now() / 60000)]);
    if (box.dataset.drawn === key) return;
    const focused = box.contains(document.activeElement) && document.activeElement.dataset.entry;
    box.dataset.drawn = key; box.replaceChildren(heading('Log'));
    if (state.activityProblems?.length) { const note = make('div', 'caution', make('strong', '', 'Part of the activity log is damaged or missing.')), list = make('ul'); note.setAttribute('role', 'alert'); list.append(...state.activityProblems.map(text => make('li', '', text))); note.append(list); box.append(note); }
    let day = '';
    for (const item of sessions) {
      if (dayName(item.startUtc) !== day) box.append(make('h2', '', day = dayName(item.startUtc)));
      const row = press('', () => action(() => openEntry(item.grant)), 'card'), purpose = make('small', 'start', visibleText(item.purpose || '')); row.dataset.entry = item.grant;
      row.append(...card(who(item), [[facts(item)]], outcomeTag(item)).childNodes); row.firstElementChild.append(purpose, ...(notReviewed(item) ? [make('small', 'caution-text', notReviewed(item))] : [])); box.append(row);
    }
    if (loading) { const note = make('p', 'hint', `Older entries are still being read: ${Math.floor(loading.read / loading.total * 100)}%. They appear here by themselves.`); note.setAttribute('role', 'status'); box.append(note); }
    else if (!sessions.length) box.append(make('p', 'hint', 'Nothing has happened yet.'));
    if (next) { const more = make('div', 'page-actions'); more.append(press('Show older', event => { event.target.disabled = true; action(() => readLog(sessions.length + 25)); })); box.append(more); }
    if (focused) box.querySelector(`[data-entry="${CSS.escape(focused)}"]`)?.focus({preventScroll: true});
  }
  function renderEntry() {
    const box = $('#entry-page'), key = JSON.stringify([entry.grant, entry.events.length, entry.outcome, entry.review?.reviewed_utc, entry.notReviewed, state.reviewSettings.problem]);
    if (box.dataset.drawn === key) return;
    box.dataset.drawn = key; box.replaceChildren(backTo('Log', backToLog));
    const top = make('div', 'page-top'); top.append(heading(''), ...outcomeTag(entry)); write(top.firstChild, who(entry)); box.append(top);
    box.append(make('p', 'hint', `${dayName(entry.startUtc)} · ${facts(entry)}`), make('p', 'entry-purpose', visibleText(entry.purpose || '')));
    if (entry.review || entry.notReviewed) box.append(make('h2', '', 'AI review'), ...(entry.review?.summary ? [make('p', 'entry-purpose', visibleText(entry.review.summary))] : []), ...(notReviewed(entry) ? [make('p', 'caution-text', notReviewed(entry))] : []));
    box.append(make('h2', '', 'What happened'), entryEvents(entry));
  }
  function decoded(values) {
    try { return new TextDecoder().decode(Uint8Array.from(values.map(value => atob(value || '')).join(''), char => char.charCodeAt(0))); } catch { return '[Recorded data could not be decoded]'; }
  }
  function terminalText(values) {
    return decoded(values).replace(/\x1b\][^\x07]*(?:\x07|\x1b\\)/g, '').replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '').replace(/\x1b[()][A-Za-z0-9]/g, '')
      .replace(/\r\n?/g, '\n').replace(/[\x00-\x08\x0b-\x1f\x7f]/g, '');
  }
  function fileContent(value) {
    const text = decoded([value]);
    return !text ? make('p', '', 'Empty file') : /[\x00-\x08\x0b\x0e-\x1f\ufffd]/.test(text) ? make('p', '', `Binary content, ${atob(value).length} bytes`) : make('pre', '', visibleText(text));
  }
  /** Everything that happened in one session, the oldest first. Whatever an agent wrote is shown with visibleText or name. */
  function entryEvents({events, review, ...item}) {
    const list = make('div', 'transcript'), approved = new Map(), files = new Map(), findings = new Map((review?.findings || []).map(finding => [finding.sequence, finding]));
    let ended = false, last = null, output = null;
    const block = (cls, title, ...parts) => { const el = make('section', `event ${cls}`); if (title) el.append(make('h3', '', title)); el.append(...parts.filter(Boolean)); list.append(el); return el; };
    const command = text => make('pre', 'command', visibleText(String(text || ''), true)), said = text => text && make('p', '', visibleText(text));
    const result = code => code === 0 ? 'Finished without an error' : `Ended with ${code == null ? 'an error' : `error ${code}`}`;
    const secrets = data => (data.secrets || []).join(', ') + (data.sudo ? ' with sudo' : ''), covers = data => JSON.stringify([data.secrets, data.command, data.sudo]);
    const APPROVED = {once: ' by you, this once,', hour: ' by you for one hour', permanent: ' by you until you revoke it', standing: ' without asking you'};
    events.forEach(({kind, utc, sequence, data}, index) => {
      data ||= {}; const at = ` at ${clock(utc)}`, before = events[index - 1];
      if (kind === 'terminal_output' && last === kind) { output.values.push(data.base64); output.pre.textContent = visibleText(terminalText(output.values)); }
      else if (kind === 'terminal_output') { const pre = make('pre', '', visibleText(terminalText([data.base64]))); output = {pre, values: [data.base64]}; block('output', '', pre); }
      else if (kind === 'terminal_input_sent') block('', 'Typed' + at, command(terminalText([data.base64])));
      else if (kind === 'human_terminal_input') { if (last !== kind) block('', 'You typed' + at, make('p', '', 'Keystrokes hidden to protect passwords.')); }
      else if (kind === 'sudo_requested') block('', 'Sudo, approved by you' + at, command(data.command), said(data.reason));
      else if (kind === 'sudo_rejected') block('bad', `Sudo, ${data.expired || data.ended ? 'not answered' : 'denied by you' + at}`, command(data.command), said(data.reason));
      else if (kind === 'secret_approved') approved.set(covers(data), at);
      else if (kind === 'secret_requested') { if (!events.slice(index + 1).some(later => ['secret_approved', 'secret_used', 'secret_rejected'].includes(later.kind) && covers(later.data) === covers(data))) block('bad', `${secrets(data)}, not answered`, command(data.command), said(data.purpose)); }
      else if (kind === 'secret_used') block('', `${secrets(data)}, approved by you${approved.get(covers(data)) || at}`, command(data.command), said(data.purpose));
      else if (kind === 'secret_rejected') block('bad', `${secrets(data)}, denied by you${at}`, command(data.command), said(data.purpose));
      else if (kind === 'sudo_output' || kind === 'secret_output') block('output', result(data.exitCode), said(data.error), data.base64 && make('pre', '', visibleText(terminalText([data.base64]))));
      else if (kind === 'secret_hidden') block('', 'Secret hidden' + at, make('p', '', `Hilait replaced the value of ${(data.secrets || []).join(', ')} in ${data.where || 'the output'}.`));
      else if (kind === 'command_refused') block('bad', `Refused by Hilait: ${data.secrets ? `use of ${visibleText(secrets(data))}` : 'sudo command'}${at}`, command(data.command),
        make('p', '', 'This did not run, and you were not asked. The command contains characters that can be misread. They are shown as codes, such as [U+FF03].'), data.reason && said(`Reason given by the agent: ${data.reason}`));
      else if (kind === 'file_request') {
        const box = block('', [`${DONE[data.action] || data.action} `, make('code', '', visibleText(data.path || '', true)), ...(data.destination ? [' to ', make('code', '', visibleText(data.destination, true))] : [])], data.action === 'write' && fileContent(data.base64), make('p', 'answer', 'No answer was recorded.'));
        files.set(data.action + data.path, box);
      } else if (kind === 'file_result' || kind === 'file_error') {
        const box = files.get(data.action + data.path) || block('', [`${DONE[data.action] || data.action} `, make('code', '', visibleText(data.path || '', true))]), found = data.result || {};
        files.delete(data.action + data.path); box.querySelector('.answer')?.remove();
        if (kind === 'file_error') { box.classList.add('bad'); box.append(said(`This did not work: ${data.error || 'unknown error'}`)); }
        else if (found.entries) box.append(said(found.entries.map(one => one.name).join('\n') || 'Empty folder'));
        else if (data.action === 'read') box.append(fileContent(found.base64));
      } else if (kind === 'copy_started') {
        const place = side => data[`${side}Connection`] ? [name(data[`${side}Connection`]), ...(data[`${side}Account`] ? [', ', name(data[`${side}Account`])] : []), ': '] : [];
        files.set(data.copy, block('', ['Copied ', ...place('source'), make('code', '', visibleText(data.path || '', true)), ' to ', ...place('destination'), make('code', '', visibleText(data.destination || '', true))], make('p', 'answer', 'No answer was recorded.')));
      } else if (kind === 'copy_ended') {
        const box = files.get(data.copy); box?.querySelector('.answer')?.remove();
        if (data.error) { box?.classList.add('bad'); box?.append(said(`This did not work: ${data.error}`), ...(data.files ? [said(`${counted(data.files, 'file')} arrived before that.`)] : [])); }
      } else if (kind === 'copy_completed') block('', ['Copied ', make('code', '', visibleText(data.path || '', true)), ' to ', ...(data.destinationConnection ? [name(data.destinationConnection), ...(data.destinationAccount ? [', ', name(data.destinationAccount)] : []), ': '] : []), make('code', '', visibleText(data.destination || '', true))]);
      else if (kind === 'session_error') block('bad', 'The connection had an error' + at, said(data.error));
      else if (kind === 'access_not_opened' || kind === 'automatic_approval_failed' && before?.kind !== 'access_not_opened') block('bad', 'Could not connect' + at, said(data.error));
      else if (kind === 'access_state_changed' && data.state === 'Paused') block('step', 'Paused by you' + at);
      else if (kind === 'access_state_changed' && data.state === 'Approved') { block('step', (approved.has('access') ? 'Continued by you' : `Approved${APPROVED[data.period] || ''}`) + at); approved.set('access', at); }
      else if (kind === 'session_closed' || kind === 'agent_idle_timeout' || kind === 'access_state_changed') { if (!ended && outcome(item)) block(`step ${outcome(item)[1] || ''}`, outcome(item)[0] + at); ended = true; }
      else return;
      last = kind;
      const finding = findings.get(sequence);
      if (finding) { list.append(make('p', 'finding', `AI review: ${finding.label}. ${visibleText(finding.rationale)}`)); last = null; }
    });
    if (!ended && item.outcome === 'restart') block('step', outcome(item)[0]);
    return list;
  }

  // ---- The connection to Hilait. Only an answer counts: on a phone that was asleep, a dead socket still looks open. ----
  const ANSWER_WITHIN = 4000, ASK_EVERY = 4000, TRY_EVERY = 1500;
  // What sends something is off without a connection. What takes access away never is: [data-stops].
  const SENDS = ['.primary', '.danger', '[type="submit"]', '#watch button', '#old-files button', '.waiting-request'].map(part => `${part}:not(:disabled):not([data-stops]):not(.update-overlay *)`).join(',');
  let offline = false, heartbeat = null;
  function switchOff() { document.querySelectorAll(SENDS).forEach(button => { button.disabled = true; button.dataset.offline = ''; }); }
  const buttonsWhileOffline = new MutationObserver(switchOff);
  // The line takes its height from the page below it, and gets higher when the window gets narrower.
  function measureLine() { document.body.style.setProperty('--offline', `${$('#connection-lost').offsetHeight}px`); }
  new ResizeObserver(measureLine).observe($('#connection-lost'));
  function setOffline(now) {
    if (offline === now) return;
    offline = now;
    $('#connection-lost').classList.toggle('hidden', !now); measureLine();
    if (pressed) pressed.waiting = true; else if (state) renderWatch(watched());
    if (now) { switchOff(); buttonsWhileOffline.observe(document.body, {childList: true, subtree: true, attributes: true, attributeFilter: ['disabled']}); return; }
    buttonsWhileOffline.disconnect();
    document.querySelectorAll('[data-offline]').forEach(button => { button.disabled = false; delete button.dataset.offline; });
  }
  function connectionLost() {
    setOffline(true);
    const old = eventsSocket; eventsSocket = null; old?.close();
    clearTimeout(heartbeat); heartbeat = setTimeout(() => { if (token) eventStream(); }, TRY_EVERY);
  }
  /** Ask Hilait for an answer now, or try again now if there is no connection. */
  function askHilait() {
    if (!token || !eventsSocket) { if (offline && token) { clearTimeout(heartbeat); eventStream(); } return; }
    if (eventsSocket.readyState !== 1) return;
    eventsSocket.send(JSON.stringify({type: 'ping'}));
    clearTimeout(heartbeat); heartbeat = setTimeout(connectionLost, ANSWER_WITHIN);
  }
  const awake = () => { if (document.visibilityState === 'visible') askHilait(); };
  document.addEventListener('visibilitychange', awake);
  for (const event of ['online', 'offline', 'pageshow']) window.addEventListener(event, awake);
  function eventStream() {
    const before = eventsSocket; eventsSocket = null; before?.close();
    const socket = new WebSocket(`${location.protocol==='https:'?'wss':'ws'}://${location.host}/ws/events`); eventsSocket = socket;
    clearTimeout(heartbeat); heartbeat = setTimeout(connectionLost, ANSWER_WITHIN);
    socket.onopen = () => socket.send(JSON.stringify({type:'auth', token}));
    socket.onmessage = async event => {
      if (eventsSocket !== socket) return;
      clearTimeout(heartbeat); heartbeat = setTimeout(askHilait, ASK_EVERY);
      const data = JSON.parse(event.data);
      if (data.type === 'pong') return;
      if (data.type === 'state') {
        const back = offline; setOffline(false); state = data.state;
        if (back && selectedConnection() && terminal) { terminalSocket?.close(); terminal.sessionId = null; }  // its connection is gone too: open it again
        if (back || JSON.stringify(state) !== drawn) render();
        if (back) for (const [key, press] of stops) sendStop(key, press);
        return;
      }
      try { await onEvent(data); } catch (error) { if (error.status === 401 || error.status === 423) await showSignIn(); else if (!error.offline) throw error; }
    };
    socket.onclose = event => { if (eventsSocket !== socket) return; if (event.code === 4401) { clearTimeout(heartbeat); eventsSocket = null; setOffline(false); login(); return; } connectionLost(); };
  }
  async function onEvent(data) {
    if (data.type === 'agent_seen') { const agent = state?.agents.find(item => item.id === data.agent); if (agent) { agent.lastSeenUtc = data.utc; showSeen(); } return; }
    await refresh(true); readShown();
  }
  const shownPage=()=>['login','setup','workspace'].some(id=>!$('#'+id).classList.contains('hidden'));
  function showPage(name){for(const id of ['login','setup','workspace'])$('#'+id).classList.toggle('hidden',id!==name);}
  // Sign-in page. Hilait is also unlocked here: after a restart its data cannot be read until a passkey is used.
  async function showSignIn(message=''){
    clearTimeout(heartbeat);const old=eventsSocket;eventsSocket=null;old?.close();
    // A form that is open comes back after the sign-in, without what is secret in it.
    $('#modal-backdrop').classList.add('signed-out');window.HilaitReveal.empty($('#modal'));window.HilaitReveal.empty($('#page'));
    let mode=null;try{mode=await rawApi('/api/auth/mode');}catch(error){
      if(error.offline){if(!shownPage())showPage('login');$('#passkey-login').classList.add('hidden');setOffline(true);heartbeat=setTimeout(()=>showSignIn(message),TRY_EVERY);return;}
      message=error.message;}
    setOffline(false);
    const here=mode?.origins.includes(location.origin),supported=window.HilaitPasskey.supported(),button=$('#passkey-login');
    showPage('login');$('#login-error').textContent=message;button.classList.toggle('hidden',!(mode?.configured&&here&&supported));
    if(!mode)return;
    $('#login-title').textContent=!mode.configured?'Hilait is not set up yet':mode.locked?'Hilait restarted':'Sign in to Hilait';
    $('#login-copy').textContent=!mode.configured?'Open the setup link that Hilait printed on the server when it started. It works for 15 minutes; restart Hilait to get a new one.':
      !here?`Your passkeys work at ${mode.origins.join(' or ')}. Open Hilait there.`:!supported?window.HilaitPasskey.UNSUPPORTED:
      mode.locked?'Unlock it with your passkey, so that agents can ask again. Requests from before the restart are gone. Ask the agent to send them again.':'Use your passkey to continue.';
    button.textContent=mode.locked?'Unlock with passkey':'Sign in with passkey';if(!button.classList.contains('hidden'))button.focus();
  }
  async function login(){
    if(!token){await showSignIn();return;}
    try{await refresh();showPage('workspace');$('#modal-backdrop').classList.remove('signed-out');eventStream();resumeUpdateWatch();if(at<0)arrive();if(pendingPlace)openPendingPlace();}
    catch(error){if(error.offline){setOffline(true);clearTimeout(heartbeat);heartbeat=setTimeout(login,TRY_EVERY);return;}await showSignIn(error.status===401||error.status===423?'':error.message);}
  }
  function openPendingPlace(){
    const place=pendingPlace;pendingPlace=null;
    if(place.watch){const session=state.sessions.find(item=>item.id===place.watch);if(session)openSession(session);return;}
    if(place.request){openRequest(place.request);return;}if(place.settings){openSettings(place.settings==='backup'&&state.canRestore?'restore':place.settings);return;}if(place.agents){openPage(place);return;}
    if(place.log!==undefined){if(place.log)action(()=>openEntry(place.log));else openLog();return;}
    const profile=state.profiles.find(item=>item.id===place.machine);if(!profile)return;
    openPage({machine:profile.id});
  }
  async function signedIn(session){token=session;sessionStorage.setItem('hilait-token',token);await login();}
  $('#passkey-login').onclick=async()=>{$('#login-error').textContent='';const button=$('#passkey-login');button.disabled=true;try{await signedIn((await window.HilaitPasskey.signIn(rawApi)).session);}catch(error){$('#login-error').textContent=error.message;}finally{button.disabled=false;}};
  // Creates a passkey with a one-time link token: the first one, or another for a server that is already set up.
  function showSetup(key,first){
    closeModal();showPage('setup');const form=$('#setup-form'),button=form.querySelector('[type=submit]');
    $('#setup-title').textContent=first?'Create your passkey':'Add a passkey';
    $('#setup-copy').textContent=first?`This is the only way into Hilait, and it encrypts everything you save. The passkey will work only at ${location.origin}, so continue only if this is the address you will always use. There is no recovery if you lose it, so add a second one right after.`:
      `The new passkey will sign in and unlock Hilait at ${location.origin}.`;
    $('#setup-name').value=deviceName();$('#setup-error').textContent=window.HilaitPasskey.supported()?'':window.HilaitPasskey.UNSUPPORTED;$('#setup-status').textContent='You will be asked for your fingerprint, face or PIN twice: to create the passkey and to test it.';
    button.disabled=!window.HilaitPasskey.supported();$('#setup-name').focus();
    form.onsubmit=async event=>{event.preventDefault();$('#setup-error').textContent='';button.disabled=true;
      try{const result=await window.HilaitPasskey.add(rawApi,key,$('#setup-name').value,message=>{$('#setup-status').textContent=message;});await signedIn(result.session);toast('Passkey added');openSettings('passkeys');}
      catch(error){$('#setup-error').textContent=error.message;button.disabled=false;}};
  }
  $('#back-to-list').onclick=()=>openPage(null);
  async function signOut(){window.HilaitReveal.empty(document);await Promise.race([rawApi('/api/auth/logout','POST',{},true).catch(()=>{}),new Promise(done=>setTimeout(done,2000))]);sessionStorage.removeItem('hilait-token');token='';eventsSocket?.close();terminalSocket?.close();location.replace(location.pathname);}
  const GO={machines:()=>openPage(null),agents:()=>openPage({agents:true}),log:openLog,settings:()=>openSettings(true)};
  for(const button of document.querySelectorAll('.nav [data-go]'))button.onclick=()=>state&&GO[button.dataset.go]();
  for(const button of document.querySelectorAll('#new-profile,#first-machine .primary'))button.onclick=addMachine;
  $('#first-restore').onclick=()=>openSettings('restore');$('#old-files button').onclick=()=>action(()=>api('/api/old-files/seen','POST'));
  $('#search-profiles').oninput=()=>state&&renderList();
  document.addEventListener('keydown',e=>{
    if(e.ctrlKey&&e.key.toLowerCase()==='n'&&$('#modal-backdrop').classList.contains('hidden')){e.preventDefault();addMachine();}
    if(e.key==='Escape'&&page&&!e.defaultPrevented&&$('#modal-backdrop').classList.contains('hidden')&&!$('#page').classList.contains('hidden'))$('#page > :not(.hidden) .page-back')?.click();
  });
  if(linkToken)showSetup(linkToken,fragment.has('setup'));else login();
})();
