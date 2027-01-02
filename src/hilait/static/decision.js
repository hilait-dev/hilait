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
  // Approve is possible only after everything in `body` was on the screen. `changed` is called when that is so.
  function reading(panel, body, strip, more, status, changed) {
    let seen = [], read = false, width = 0, last = -1, timer = 0, jump = false;
    function unread() {  // where the first part begins that was not on the screen yet
      let end = 0;
      for (const [from, to] of seen) { if (from > end + 1) break; end = Math.max(end, to); }
      return end;
    }
    function see(from, to) {
      if (read || !width || to <= from) return;  // no width: not judged yet
      seen.push([from, to]);
      seen.sort((a, b) => a[0] - b[0]);
      if (unread() >= body.scrollHeight - 1) finish();
    }
    function finish() {
      const focused = document.activeElement === more;
      read = true;
      if (!strip.hidden) {
        strip.hidden = true;
        if (focused) body.focus({preventScroll:true});
        status.textContent = 'That was everything. You can decide now.';
      }
      changed();
    }
    const seeView = () => see(body.scrollTop, body.scrollTop + body.clientHeight);
    // A jump (Show more, End) counts only where it comes to rest: what flew past on the way was not read.
    function rest() {
      const top = body.scrollTop, still = top === last;
      last = top;
      timer = still ? 0 : setTimeout(rest, 100);
      if (!still) return;
      jump = false;
      seeView();
    }
    function judge() {
      if (read || !body.clientHeight) return;
      if (strip.hidden) {
        if (body.scrollHeight <= body.clientHeight + 1) { finish(); return; }
        strip.hidden = false;  // takes some of the height, so measure only after this
        changed();
      }
      if (!jump) seeView();
    }
    more.onclick = () => {
      const height = body.clientHeight, top = unread() - Math.min(48, height / 3);
      jump = true;
      body.scrollTo({top, behavior:matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth'});
    };
    body.addEventListener('scroll', () => {
      if (!jump) seeView();
      else if (!timer) { last = -1; timer = setTimeout(rest, 100); }
    });
    for (const kind of ['wheel','touchmove','pointerdown']) body.addEventListener(kind, () => { jump = false; }, {passive:true});
    body.addEventListener('keydown', event => {
      jump = ['End','Home'].includes(event.key) || (event.metaKey || event.ctrlKey) && ['ArrowDown','ArrowUp'].includes(event.key);
    });
    // The lines break differently in another width: what was seen before says nothing about them.
    const sized = new ResizeObserver(() => {
      if (read || !panel.isConnected) { sized.disconnect(); return; }
      if (body.offsetWidth !== width) {
        width = body.offsetWidth;
        seen = [];
        strip.hidden = true;
        body.scrollTop = 0;
        jump = false;
      }
      judge();
    });
    // The right font can still make the text longer. Asking for the height lets the page find out which fonts it needs.
    void body.offsetHeight;
    document.fonts.ready.then(() => sized.observe(body));
    return () => read;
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
    const purpose = String((kind === 'sudo' ? item.reason : item.purpose) || '').trim().replace(/\s+/g, ' ');
    if (purpose) add(body, 'p', purpose, 'reason');
    const hidden = hiddenCaution(item.agent + '\n' + purpose, 'Deny');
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
    const status = add(panel, 'span', '', 'decision-status');
    status.setAttribute('role', 'status');
    const strip = add(panel, 'div', '', 'decision-more');
    strip.hidden = true;
    add(strip, 'p', 'There is more to read before you can approve.').id = 'decision-more';
    const more = add(strip, 'button', 'Show more');
    more.type = 'button';
    const actions = add(panel, 'div', '', 'decision-actions');
    const deny = add(actions, 'button', 'Deny', 'danger');
    const approve = add(actions, 'button', 'Approve', 'primary');
    let sending = false, everythingRead = () => false;
    const ready = () => everythingRead() && (!confirm || confirm.checked);
    function update() {
      approve.disabled = sending || !ready();
      if (strip.hidden) approve.removeAttribute('aria-describedby');
      else approve.setAttribute('aria-describedby', 'decision-more');
    }
    if (confirm) confirm.onchange = update;
    update();
    everythingRead = reading(panel, body, strip, more, status, update);
    async function decide(yes) {
      if (sending || !panel.isConnected || (yes && !ready())) return;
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
        sending = false;
        update();
      }
    }
    deny.onclick = () => decide(false);
    approve.onclick = () => decide(true);
  };
})();
