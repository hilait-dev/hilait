// Shared by the workspace and the notification page. Only the request being
// read can be answered. All agent and machine text is data, never markup.
(() => {
  'use strict';
  function add(parent, tag, text = '', cls = '') {
    const el = document.createElement(tag);
    el.className = cls;
    el.textContent = visibleText(text);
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
  function heading(title, kind, item) {
    const name = value => add(title, 'bdi', value);
    name(item.agent);
    if (kind === 'access') {
      if (!item.multipleAccounts) title.append(' wants access to ');
      else {
        title.append(item.usedDefault ? ' wants the default account ' : ' wants the ');
        name(item.account);
        title.append(item.usedDefault ? ' on ' : ' account on ');
      }
    } else {
      if (kind === 'sudo') title.append(' wants to run a command as administrator on ');
      else {
        title.append(' wants to use ');
        name(item.secrets.map(s => s.name).join(', '));
        title.append(item.sudo ? ' as administrator on ' : ' on ');
      }
      if (item.multipleAccounts) {
        title.append('the ');
        name(item.account);
        title.append(' account on ');
      }
    }
    name(item.connection);
    title.append('.');
  }
  function secretDetails(body, item) {
    for (const secret of item.secrets) {
      const service = [secret.service, secret.account, secret.description].filter(Boolean).join(' · ');
      if (service) add(body, 'small', secret.name + ' · ' + service);
      if (secret.once) add(body, 'p', 'Hilait deletes ' + secret.name + ' after the command succeeds.', 'caution');
    }
    const delivery = {stdin:'on its input', env:'as a variable', file:'in a private temporary file, deleted afterwards'};
    add(body, 'small', 'The command receives each secret ' + delivery[item.delivery] + '. ' + item.agent +
      ' sees the result. If this runs a script, you approve its current contents.');
    if (item.exposed.length) add(body, 'p', 'Other users on ' + item.connection + ' may see ' +
      item.exposed.join(', ') + ' in the command arguments.', 'caution');
    if (!item.secrets.some(s => s.once)) choices(body, [['once','This once'],['connection','Same command until disconnect']]);
  }
  function target(kind, id, approve, scope, confirmed) {
    if (kind === 'access') {
      const payload = {};
      if (approve && scope === 'hour') payload.duration_hours = 1;
      if (approve && scope === 'permanent') payload.permanent = true;
      if (approve && confirmed) payload.elevated_confirmed = true;
      return ['/api/grants/' + id + (approve ? '/approve' : '/reject'), payload];
    }
    const payload = {approved:approve};
    if (kind === 'secret' && approve) payload.scope = scope;
    return ['/api/' + (kind === 'sudo' ? 'sudo' : 'secret-requests') + '/' + id + '/decide', payload];
  }
  window.showDecision = (container, kind, item, send, close) => {
    container.replaceChildren();
    const panel = add(container, 'section', '', 'decision');
    const body = add(panel, 'div', '', 'decision-body');
    body.tabIndex = 0;
    const title = add(body, 'h1');
    title.id = 'modal-title';
    heading(title, kind, item);
    if (close) {
      const dismiss = add(body, 'button', '×', 'dismiss');
      dismiss.setAttribute('aria-label', 'Close');
      dismiss.onclick = close;
    }
    const purpose = kind === 'sudo' ? item.reason : item.purpose;
    if (purpose) add(body, 'p', purpose, 'reason');
    const hidden = hiddenCaution(item.agent + '\n' + (purpose || ''), 'Deny');
    if (hidden) add(body, 'p', hidden, 'caution');
    let confirm;
    if (kind === 'access') {
      panel.id = 'request-form';
      panel.dataset.access = item.access;
      add(body, 'small', item.sudoAvailable ? 'Can request sudo through Hilait' : 'Hilait sudo requests unavailable');
      if (item.fileAccess === 'Remote') add(body, 'small', 'Includes file tools on this machine.');
      if (item.fileAccess === 'LocalTransfers') add(body, 'small', 'Includes file tools and a transfer folder on the Hilait server.');
      choices(body, [['once','This once'],['hour','One hour'],['permanent','Until I revoke it']]);
      if (item.extra_checks) {
        const label = add(body, 'label', '', 'caution');
        confirm = add(label, 'input');
        confirm.type = 'checkbox';
        label.append('I confirm ' + (item.multipleAccounts ? 'the ' + item.account + ' account' : 'this account') + ' for this purpose.');
      }
    } else {
      panel.dataset.request = item.id;
      const block = add(body, 'div');
      add(block, 'strong', 'Command');
      add(block, 'code', visibleText(item.command, true));
      if (kind === 'secret') secretDetails(body, item);
      else if (item.scope === 'once') add(body, 'small', 'Only this command will run with sudo. ' + item.agent + ' will have to ask again next time.');
      else add(body, 'p', 'Approving also allows later sudo commands ' +
        (item.scope === 'approval' ? 'under this access approval' : 'in this connection') + ' without another request.', 'caution');
    }
    const alert = add(body, 'p', '', 'decision-error');
    alert.setAttribute('role', 'alert');
    const actions = add(panel, 'div', '', 'decision-actions');
    const deny = add(actions, 'button', 'Deny', 'danger');
    const approve = add(actions, 'button', 'Approve', 'primary');
    if (confirm) {
      confirm.onchange = () => { approve.disabled = !confirm.checked; };
      confirm.onchange();
    }
    let sending = false;
    async function decide(yes) {
      if (sending || !panel.isConnected || (yes && confirm && !confirm.checked)) return;
      const scope = panel.querySelector('input[type=radio]:checked')?.value || 'once';
      const [path, payload] = target(kind, item.access || item.id, yes, scope, confirm?.checked);
      sending = true;
      alert.textContent = '';
      const controls = panel.querySelectorAll('input,button');
      controls.forEach(el => el.disabled = true);
      try { await send(path, payload, yes, panel); }
      catch (error) {
        alert.textContent = error.details?.fingerprint ?
          'Check the identity of ' + item.connection + ' in Machines before approving.' : error.message;
        alert.scrollIntoView({block:'nearest'});
      } finally {
        controls.forEach(el => el.disabled = false);
        confirm?.onchange();
        sending = false;
      }
    }
    deny.onclick = () => decide(false);
    approve.onclick = () => decide(true);
  };
})();
