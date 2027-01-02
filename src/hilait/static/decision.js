// The sentences of requests, and the page on which the owner decides one. Shared by the workspace, which lists
// what waits, and the approval page. All agent and machine text is data, never markup.
(() => {
  'use strict';
  const name = value => ({name: String(value ?? '')});
  const target = item => item.multipleAccounts ? ['the account ', name(item.account), ' on ', name(item.connection)] : [name(item.connection)];
  const plain = parts => parts.map(part => part.name ?? part).join('');
  function sentence(kind, item) {
    if (kind === 'agent') return [name(item.name), ' wants to connect'];
    if (kind === 'access') return [name(item.agent), ' wants to use ', ...target(item)];
    const on = item.multipleAccounts ? 'with ' : 'on ';
    if (kind === 'sudo') return [name(item.agent), ' wants to run a sudo command ', on, ...target(item)];
    return [name(item.agent), ' wants to use ', name(item.secrets.map(secret => secret.name).join(', ')),
      !item.sudo ? ' ' + on : item.multipleAccounts ? ' with sudo and ' : ' with sudo on ', ...target(item)];
  }
  /** Everything that waits for the owner, the oldest first. */
  function waiting(state) {
    const entry = (kind, id, since, item, url) => ({kind, id, since: since || '', url, text: plain(sentence(kind, item)),
      short: kind === 'agent' ? item.name : `${item.agent} on ${item.connection}`});
    return [
      ...state.grants.filter(item => item.state === 'Pending').map(item => entry('access', item.access, item.requestedUtc, item, '/approve/' + item.access)),
      ...state.sudoRequests.map(item => entry('sudo', item.id, item.requestedUtc, item, '/approve/sudo/' + item.id)),
      ...state.secretRequests.map(item => entry('secret', item.id, item.requestedUtc, item, '/approve/secret/' + item.id)),
      ...state.tokenRequests.map(item => entry('agent', item.id, item.created_utc, item, '/#settings=agents')),
    ].sort((a, b) => a.since.localeCompare(b.since));
  }
  function asked(since) {
    const minutes = Math.floor((Date.now() - new Date(since)) / 60000);
    return minutes >= 1 ? `Asked ${minutes} minute${minutes === 1 ? '' : 's'} ago` : 'Asked just now';
  }

  function add(parent, tag, text = '', cls = '') {
    const el = document.createElement(tag);
    el.className = cls;
    el.textContent = text;
    parent.append(el);
    return el;
  }
  function choices(body, options) {
    const group = add(body, 'fieldset');
    add(group, 'legend', 'How long');
    for (const [value, title] of options) {
      const label = add(group, 'label');
      const input = add(label, 'input');
      input.type = 'radio';
      input.name = 'scope';
      input.value = value;
      input.checked = value === 'once';
      label.append(title);
    }
  }
  function accessDetails(body, item) {
    add(body, 'small', item.sudoAvailable ? 'Can request sudo through Hilait' : 'Hilait sudo requests unavailable');
    if (item.fileAccess === 'Remote') add(body, 'small', 'Includes file tools on this machine.');
    if (item.fileAccess === 'LocalTransfers') add(body, 'small', 'Includes file tools and a transfer folder on the Hilait server.');
    choices(body, [['once','This once'],['hour','One hour'],['permanent','Until I revoke it']]);
    if (!item.extra_checks) return null;
    const label = add(body, 'label', '', 'caution confirm');
    const confirm = add(label, 'input');
    confirm.type = 'checkbox';
    label.append('I confirm ' + (item.multipleAccounts ? 'the ' + item.account + ' account' : 'this account') + ' for this purpose.');
    return confirm;
  }
  function commandDetails(body, kind, item) {
    const block = add(body, 'div');
    add(block, 'strong', 'Command');
    add(block, 'code', item.command);
    if (kind === 'sudo') {
      if (item.scope === 'once') add(body, 'small', 'Approve runs this command once.');
      else add(body, 'p', 'Approving also allows later sudo commands ' +
        (item.scope === 'approval' ? 'under this access approval' : 'in this connection') + ' without another request.', 'caution');
      return;
    }
    for (const secret of item.secrets) {
      const service = [secret.service, secret.account, secret.description].filter(Boolean).join(' · ');
      if (service) add(body, 'small', secret.name + ' · ' + service);
      if (secret.once) add(body, 'p', 'Hilait deletes ' + secret.name + ' after the command succeeds.', 'caution');
    }
    add(body, 'small', item.agent + ' never sees the secret itself. It sees the result of the command. ' +
      'If this runs a script, you approve its current contents.');
    if (item.exposed.length) add(body, 'p', 'Other users of ' + item.connection + ' may see ' + item.exposed.join(', ') +
      ' while the command runs.', 'caution');
    if (!item.secrets.some(secret => secret.once)) choices(body, [['once','This once'],
      ['connection','This same command until ' + item.agent + ' is finished']]);
  }
  /** Draw one request. decide(approved, scope, confirmed) is called for a press of a button.
   *  Returns update({off, text, open}): both buttons off, a text above them, and a button instead of Approve. */
  function show(container, kind, item, decide, close) {
    container.replaceChildren();
    const panel = add(container, 'section', '', 'decision');
    const body = add(panel, 'div', '', 'decision-body');
    body.tabIndex = 0;
    const title = add(body, 'h1');
    for (const part of sentence(kind, item)) if (part.name === undefined) title.append(part); else add(title, 'bdi', part.name);
    const dismiss = add(body, 'button', '×', 'dismiss');
    dismiss.setAttribute('aria-label', 'Close');
    dismiss.onclick = close;
    const purpose = kind === 'sudo' ? item.reason : item.purpose;
    if (purpose) add(body, 'p', purpose, 'reason');
    const confirm = kind === 'access' ? accessDetails(body, item) : (commandDetails(body, kind, item), null);
    const alert = add(body, 'p', '', 'decision-error');
    alert.setAttribute('role', 'alert');
    const actions = add(panel, 'div', '', 'decision-actions');
    const deny = add(actions, 'button', 'Deny', 'danger');
    const approve = add(actions, 'button', 'Approve', 'primary');
    const instead = add(actions, 'button');
    deny.onclick = () => decide(false);
    approve.onclick = () => decide(true, panel.querySelector('input[type=radio]:checked')?.value || 'once', confirm?.checked);
    function update({off = false, text = '', open = null} = {}) {
      if (alert.textContent !== text) {
        alert.textContent = text;
        if (text) alert.scrollIntoView({block: 'nearest'});
      }
      panel.classList.toggle('blocked', Boolean(open));
      approve.hidden = Boolean(open);
      instead.hidden = !open;
      if (open) { instead.textContent = open.label; instead.onclick = open.go; }
      deny.disabled = instead.disabled = off;
      approve.disabled = off || Boolean(confirm && !confirm.checked);
      if (confirm) confirm.onchange = () => { approve.disabled = off || !confirm.checked; };
    }
    update();
    return update;
  }
  window.HilaitRequests = {waiting, asked, show, add, target: item => plain(target(item))};
})();
