(() => {
  'use strict';
  const $ = selector => document.querySelector(selector);
  const grantId = location.pathname.split('/').at(-1);
  let token = sessionStorage.getItem('hilait-token') || '';
  const kind = location.pathname.split('/').length === 3 ? 'access' : location.pathname.split('/')[2];

  async function api(path, method = 'GET', body) {
    return rawApi(path, method, await window.HilaitPasskey.attach(path, method, body, rawApi));
  }

  async function rawApi(path, method = 'GET', body) {
    const headers = {'Accept':'application/json'};
    if (!path.startsWith('/api/auth/')) headers.Authorization = 'Bearer ' + token;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const response = await fetch(path, {method, headers, body:body === undefined ? undefined : JSON.stringify(body)});
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const error = new Error(data.error || data.detail?.message || data.detail || `Request failed (${response.status})`);
      error.status = response.status;
      error.details = data;
      throw error;
    }
    return data;
  }

  function show(name) {
    for (const id of ['loading','login','request']) $('#' + id).classList.toggle('hidden', id !== name);
  }

  async function showLogin() {
    let mode = null;
    try { mode = await api('/api/auth/mode'); } catch (error) { $('#login-error').textContent = error.message; }
    const ready = mode?.configured && mode.origins.includes(location.origin) && window.HilaitPasskey.supported();
    $('#passkey-login').classList.toggle('hidden', !ready);
    $('#login-description').textContent = !mode ? '' : !mode.configured ? 'Hilait is not set up yet.' :
      ready ? (mode.locked ? 'Hilait restarted and is locked. Requests made before the restart are gone.' : 'Use your passkey to review this request.') :
      `Your passkeys work at ${mode.origins.join(' or ')}. Open Hilait there.`;
    show('login');
    if (ready) $('#passkey-login').focus();
  }

  $('#passkey-login').onclick = async () => {
    $('#login-error').textContent = '';
    $('#passkey-login').disabled = true;
    try {
      token = (await window.HilaitPasskey.signIn(rawApi)).session;
      sessionStorage.setItem('hilait-token', token);
      await load();
    } catch (error) { $('#login-error').textContent = error.message; }
    finally { $('#passkey-login').disabled = false; }
  };

  function message(text) {
    $('#request').replaceChildren();
    $('#loading').textContent = text;
    show('loading');
  }

  async function send(path, payload, approved) {
    try {
      await api(path, 'POST', payload);
      message(approved ? 'Approved.' : 'Denied.');
    } catch (error) {
      if (error.status === 401 || error.status === 423) await showLogin();
      else if (error.status === 404) message('This request is no longer waiting for a decision.');
      else throw error;
    }
  }

  async function load() {
    const endpoint = kind === 'access' ? '/api/grants/' : '/api/requests/' + kind + '/';
    try {
      const item = await api(endpoint + grantId);
      if (kind === 'access' && item.state !== 'Pending') {
        message('This request is ' + item.state.toLowerCase() + '. No further decision is needed.');
        return;
      }
      show('request');
      window.showDecision($('#request'), kind, item, send);
    } catch (error) {
      if (error.status === 401 || error.status === 423) await showLogin();
      else message(error.status === 404 ? 'This request is no longer waiting for a decision.' : error.message);
    }
  }
  window.addEventListener('pageshow', event => { if (event.persisted) load(); });
  load();
})();
