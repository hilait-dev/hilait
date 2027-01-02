// One request on one page: from a notification, or from "Waiting for you". The page asks Hilait every few seconds
// how the request stands, so it notices a lost connection, a decision on another device and a restart.
(() => {
  'use strict';
  const $ = selector => document.querySelector(selector);
  const {waiting, show, add, write, name, target} = window.HilaitRequests;
  const parts = location.pathname.split('/');
  const id = parts.at(-1), kind = parts.length === 3 ? 'access' : parts[2];
  const CHECK_EVERY = 3000, ANSWER_WITHIN = 4000, DECIDE_WITHIN = 90000;
  let token = sessionStorage.getItem('hilait-token') || '';
  let item = null, update = null;  // the request, and the function that changes its page
  let sending = false, sent = null, lost = false, problem = null, over = false;
  let timer = null, round = 0;

  async function rawApi(path, method = 'GET', body, patience = ANSWER_WITHIN) {
    const headers = {'Accept':'application/json'};
    if (!path.startsWith('/api/auth/')) headers.Authorization = 'Bearer ' + token;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    let response, data;
    try {
      response = await fetch(path, {method, headers, body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(patience)});
      // Only its own failure (500) is not JSON. Any other page is not from Hilait: the sign-in page of a proxy, for example.
      data = await response.json().catch(error => { if (error.name === 'SyntaxError' && response.status === 500) return {}; throw error; });
    } catch {
      throw Object.assign(new Error('No connection to Hilait. Trying again…'), {offline: true});
    }
    if (!response.ok) {
      throw Object.assign(new Error(data.error || data.detail?.message || data.detail || `Request failed (${response.status})`),
        {status: response.status, details: data});
    }
    return data;
  }

  function page(name) {
    for (const section of ['loading','login','request','result']) $('#' + section).classList.toggle('hidden', section !== name);
  }
  function again(task, delay) { clearTimeout(timer); timer = setTimeout(task, delay); }
  function notice(text) { $('#loading').textContent = text; page('loading'); }

  // ---- Signing in ----
  async function showLogin() {
    clearTimeout(timer); item = update = problem = null;
    let mode;
    try { mode = await rawApi('/api/auth/mode'); }
    catch (error) { notice(error.message); again(showLogin, 2000); return; }
    const ready = mode.configured && mode.origins.includes(location.origin) && window.HilaitPasskey.supported();
    $('#login-title').textContent = mode.configured && mode.locked ? 'Hilait restarted' : 'Verify it’s you';
    $('#passkey-login').textContent = mode.locked ? 'Unlock with passkey' : 'Sign in with passkey';
    $('#passkey-login').classList.toggle('hidden', !ready);
    $('#login-description').textContent = !mode.configured ? 'Hilait is not set up yet.' :
      !ready ? `Your passkeys work at ${mode.origins.join(' or ')}. Open Hilait there.` :
      mode.locked ? 'Unlock it with your passkey, so that agents can ask again. Requests from before the restart are gone. Ask the agent to send them again.' :
      'Use your passkey to review this request.';
    page('login');
    if (ready) $('#passkey-login').focus();
  }
  $('#passkey-login').onclick = async () => {
    $('#login-error').textContent = '';
    $('#passkey-login').disabled = true;
    try {
      token = (await window.HilaitPasskey.signIn((path, method, body) => rawApi(path, method, body, 30000))).session;
      sessionStorage.setItem('hilait-token', token);
      await look();
    } catch (error) { $('#login-error').textContent = error.message; }
    finally { $('#passkey-login').disabled = false; }
  };

  // ---- How the request stands ----
  async function look() {
    if (over) return;
    clearTimeout(timer);
    const mine = ++round;
    let next;
    try {
      next = await rawApi((kind === 'access' ? '/api/grants/' : '/api/requests/' + kind + '/') + id);
      if ((next?.access ?? next?.id) !== id) throw Object.assign(new Error('No connection to Hilait. Trying again…'), {offline: true});
    } catch (error) {
      if (mine !== round || over) return;
      if (error.status === 401 || error.status === 423) { await showLogin(); return; }
      if (error.status === 404) { result('This request is over'); return; }
      lost = Boolean(error.offline);
      if (update) paint(); else notice(error.message);
      again(look, lost ? 1000 : CHECK_EVERY);
      return;
    }
    if (mine !== round || over) return;
    lost = false;
    if (next.answer) { await ended(next); return; }
    item = next;
    if (!sending && !next.deciding) sent = null;  // it still waits: the decision did not arrive
    if (!update) { update = show($('#request'), kind, item, decide, () => location.assign('/')); page('request'); }
    paint();
    again(look, CHECK_EVERY);
  }
  function paint() {
    const machine = item.connection;
    const open = {label: 'Open ' + machine, go: () => location.assign(`/#machine=${encodeURIComponent(item.profile)}&account=${encodeURIComponent(item.privilege)}`)};
    const identity = {changed: `You cannot approve this now. ${machine} does not identify itself as before. It was reinstalled, or something else answers at its address. Your password was not sent. If you reinstalled it, open ${machine} and check it. If not, deny.`,
      unchecked: 'Not checked yet. Agents cannot use it until you check the login.'}[item.check];
    const off = lost || sending || item.deciding;
    const stopped = identity || problem?.stops;
    const text = lost ? (sending || sent ? 'No connection to Hilait. Trying again…' : 'No connection to Hilait. Nothing was sent. Trying again…')
      : sending ? '' : identity || problem?.text || '';
    update({off, text, open: stopped ? open : null});
  }

  // ---- Deciding ----
  function request(approved, scope, confirmed) {
    if (kind === 'access') {
      const body = {};
      if (approved && scope === 'hour') body.duration_hours = 1;
      if (approved && scope === 'permanent') body.permanent = true;
      if (approved && confirmed) body.elevated_confirmed = true;
      return [`/api/grants/${id}/${approved ? 'approve' : 'reject'}`, body];
    }
    return [`/api/${kind === 'sudo' ? 'sudo' : 'secret-requests'}/${id}/decide`, {approved, ...(kind === 'secret' && approved ? {scope} : {})}];
  }
  async function decide(approved, scope, confirmed) {
    if (sending || lost) return;
    sending = true; sent = problem = null; paint();
    try {
      const [path, body] = request(approved, scope, confirmed);
      const full = await window.HilaitPasskey.attach(path, 'POST', body, rawApi);
      if (over || !update) return;
      sent = {approved, scope};
      const done = await rawApi(path, 'POST', full, DECIDE_WITHIN);
      if ((done?.access ?? done?.decided) === id) remember();
    } catch (error) {
      // Without an answer nobody knows whether it arrived: look() asks for the state, and nothing is sent twice.
      if (!error.offline) {
        sent = null;
        const code = error.details?.code;
        if (error.cancelled) problem = {text: 'Not approved. Your passkey was not confirmed.'};
        else if (error.details?.reason === 'key_file') problem = {stops: true, text: `You cannot approve this now. Hilait cannot read the private key file of ${item?.connection} on its own server. Open ${item?.connection} to correct it, then come back and approve. A request waits 10 minutes at most.`};
        else if (code === 'login') problem = {stops: true, text: `You cannot approve this now. ${item?.connection} refused the saved login of ${item?.multipleAccounts ? item.account : item?.login}. Open ${item?.connection} to correct the login, then come back and approve. A request waits 10 minutes at most.`};
        else if (code === 'unreachable') problem = {text: `${item?.connection} did not answer. Try again, or deny.`};
        else if (!error.details?.fingerprint) problem = {text: error.message};
      }
    } finally { sending = false; }
    await look();
  }

  // ---- What came of it ----
  const DECIDED = 'hilait-decided';
  function decidedHere() { try { return JSON.parse(localStorage.getItem(DECIDED)) || []; } catch { return []; } }
  function remember() {
    try { localStorage.setItem(DECIDED, JSON.stringify([id, ...decidedHere().filter(other => other !== id)].slice(0, 20))); } catch { /* private window */ }
  }
  async function ended(next) {
    const {answer, agent} = next, approved = answer === 'Approved';
    if (sent && sent.approved === approved && (approved || answer === 'Denied')) {
      remember();
      const scope = {once: 'this once', hour: 'for one hour', permanent: 'until you revoke it'}[sent.scope];
      const working = kind !== 'access' || ['Approved', 'Paused'].includes(next.state);
      if (approved && !working) return result('This request is over');
      return result(answer, kind !== 'access' ? (approved ? 'The command is running.' : 'The command was not run.') :
        approved ? [name(agent), ' can use ', ...target(next), ` now, ${scope}.`] : [name(agent), ' cannot use ', ...target(next), '.'],
        {watch: approved && next.session, more: true});
    }
    if (approved || answer === 'Denied') return result('Already ' + answer.toLowerCase(), decidedHere().includes(id) ? '' : 'You decided this on another device.');
    return result('This request is over', answer === 'Expired' ? ['It waited longer than 10 minutes. ', name(agent), ' can ask again.'] :
      answer === 'Withdrawn' ? [name(agent), ' took it back.'] : '');
  }
  async function result(title, text = '', {watch = null, more = false} = {}) {
    over = true; clearTimeout(timer);
    const box = $('#result');
    box.replaceChildren();
    const heading = add(box, 'h1', title);
    heading.tabIndex = -1;
    if (text) write(add(box, 'p'), [].concat(text));
    const link = (label, url, cls) => { const button = add(box, 'button', label, cls); button.onclick = () => location.assign(url); return button; };
    const first = watch ? link('Watch', '/#watch=' + encodeURIComponent(watch), 'primary') : link('Open Hilait', '/');
    page('result');
    heading.focus();
    if (!more) return;
    try {
      const next = waiting(await rawApi('/api/state')).find(other => other.id !== id);
      if (next) { write(link('Next request: ', next.url, 'next'), next.short); if (!watch) first.remove(); }
    } catch { /* the buttons that are there still work */ }
  }

  // A phone that was asleep asks at once. Back on this page, a login that was refused may have been corrected.
  function awake() { if (document.visibilityState !== 'visible' || !update) return; if (!sending) problem = null; look(); }
  document.addEventListener('visibilitychange', awake);
  window.addEventListener('online', awake);
  window.addEventListener('offline', awake);
  window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });
  look();
})();
