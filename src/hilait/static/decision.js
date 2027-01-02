// The sentences of requests, and the page on which the owner decides one. Shared by the workspace, which lists
// what waits, and the approval page. All agent and machine text is data, never markup.
(() => {
  'use strict';
  const name = value => ({name: String(value ?? '')});
  const target = item => item.multipleAccounts ? ['the account ', name(item.account), ' on ', name(item.connection)] : [name(item.connection)];
  /** "A", "A and B", "A, B and C": one part for each name. */
  const list = (names, last = ', ') => names.flatMap((text, at) => [...(at ? [at === names.length - 1 ? last : ', '] : []), name(text)]);
  /** Write a sentence. Each name stands in a place of its own, so that it cannot look like words of Hilait or move them.
   *  What could end that place, such as a closing isolate, is shown as its number. */
  function write(el, parts) {
    for (const part of parts) {
      if (part.name === undefined) { el.append(part); continue; }
      const own = document.createElement('bdi');
      own.textContent = visibleText(part.name).replace(/\s+/g, ' ');
      el.append(own);
    }
    return el;
  }
  function sentence(kind, item) {
    if (kind === 'agent') return ['A new agent named ', name(item.name), ' wants to connect'];
    if (kind === 'access') return [name(item.agent), ' wants to use ', ...target(item)];
    const on = item.multipleAccounts ? 'with ' : 'on ';
    if (kind === 'sudo') return [name(item.agent), ' wants to run a sudo command ', on, ...target(item)];
    return [name(item.agent), ' wants to use ', ...list(item.secrets.map(secret => secret.name)),
      !item.sudo ? ' ' + on : item.multipleAccounts ? ' with sudo and ' : ' with sudo on ', ...target(item)];
  }
  /** Everything that waits for the owner, the oldest first. */
  function waiting(state) {
    const entry = (kind, id, since, item, url) => ({kind, id, since: since || '', url, parts: sentence(kind, item),
      short: kind === 'agent' ? ['a new agent named ', name(item.name)] : [name(item.agent), ' on ', name(item.connection)]});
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
      write(add(label, 'span'), title);
    }
  }
  /** What the owner has to know about sudo, as [text, class]. */
  const sudoLine = (kind, machine) => ({no: ['Sudo: no'], asks: ['Sudo: only after you approve each command'],
    free: [`Sudo: yes, without asking you. ${machine} allows it without a password.`, 'caution-text'],
    root: [`This account is root. It can change everything on ${machine}.`, 'caution-text']})[kind] || ['Sudo: Hilait has not checked this account yet'];
  function accessDetails(body, item) {
    const [sudo, caution] = sudoLine(item.sudo, item.connection);
    add(body, caution ? 'p' : 'small', sudo, caution && 'caution');
    if (item.fileAccess === 'Remote') add(body, 'small', 'Includes file tools on this machine.');
    if (item.fileAccess === 'LocalTransfers') add(body, 'small', 'Includes file tools and a transfer folder on the Hilait server.');
    choices(body, [['once',['This once']],['hour',['One hour']],['permanent',['Until I revoke it']]]);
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
    add(block, 'code', visibleText(item.command, true));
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
    const names = item.secrets.map(secret => secret.name), one = names.length === 1;
    for (const secret of names) add(body, 'small', `The command gets ${secret} ` + {file: `in a temporary file: $${secret}_FILE.`,
      env: `as a variable: $${secret}.`, stdin: 'as its input.'}[item.delivery]);
    write(add(body, 'p', '', 'caution'), ['This command can give ', ...list(names, ' and '), ' to ', name(item.agent),
      ` or to others. Hilait hides ${one ? 'it' : 'them'} in the output, but not if the command changes ${one ? 'it' : 'them'} first. ` +
      'If you are not sure what the command does, or what is in a script that it runs, deny.']);
    if (item.exposed.length) add(body, 'p', 'Other users of ' + item.connection + ' may see ' + item.exposed.join(', ') +
      ' while the command runs.', 'caution');
    if (!item.secrets.some(secret => secret.once)) choices(body, [['once',['This once']],
      ['connection',['This same command until ', name(item.agent), ' is finished']]]);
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
    const judging = () => !read && body.clientHeight && !panel.classList.contains('blocked');  // blocked: a part is not shown
    const seeView = () => judging() && see(body.scrollTop, body.scrollTop + body.clientHeight);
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
      if (!judging()) return;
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
    function restart() {
      if (read || !width) return;
      seen = [];
      strip.hidden = true;
      body.scrollTop = 0;
      jump = false;
      judge();
    }
    // The lines break differently in another width: what was seen before says nothing about them.
    const sized = new ResizeObserver(() => {
      if (read || !panel.isConnected) { sized.disconnect(); return; }
      if (body.offsetWidth === width) { judge(); return; }
      width = body.offsetWidth;
      restart();
    });
    // The right font can still make the text longer. Asking for the height lets the page find out which fonts it needs.
    void body.offsetHeight;
    document.fonts.ready.then(() => sized.observe(body));
    return {done: () => read, restart};
  }
  /** Draw one request. decide(approved, scope, confirmed) is called for a press of a button.
   *  Returns update({off, text, open}): both buttons off, a text above them, and a button instead of Approve. */
  function show(container, kind, item, decide, close) {
    container.replaceChildren();
    const panel = add(container, 'section', '', 'decision');
    const body = add(panel, 'div', '', 'decision-body');
    body.tabIndex = 0;
    write(add(body, 'h1'), sentence(kind, item));
    const dismiss = add(body, 'button', '×', 'dismiss');
    dismiss.setAttribute('aria-label', 'Close');
    dismiss.onclick = close;
    const purpose = String((kind === 'sudo' ? item.reason : item.purpose) || '').trim().replace(/\s+/g, ' ');
    if (purpose) add(body, 'p', purpose, 'reason');
    const hidden = hiddenCaution(item.agent + '\n' + purpose, 'Deny');
    if (hidden) add(body, 'p', hidden, 'caution');
    const confirm = kind === 'access' ? accessDetails(body, item) : (commandDetails(body, kind, item), null);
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
    const instead = add(actions, 'button');
    let waits = false, everything = null;
    const ready = () => Boolean(everything?.done()) && (!confirm || confirm.checked);
    function paintApprove() {
      approve.disabled = waits || !ready();
      if (strip.hidden) approve.removeAttribute('aria-describedby');
      else approve.setAttribute('aria-describedby', 'decision-more');
    }
    if (confirm) confirm.onchange = paintApprove;
    deny.onclick = () => decide(false);
    approve.onclick = () => { if (ready()) decide(true, panel.querySelector('input[type=radio]:checked')?.value || 'once', confirm?.checked); };
    function update({off = false, text = '', open = null} = {}) {
      if (alert.textContent !== text) {
        alert.textContent = text;
        if (text) alert.scrollIntoView({block: 'nearest'});
      }
      const blocked = panel.classList.contains('blocked');
      panel.classList.toggle('blocked', Boolean(open));
      approve.hidden = Boolean(open);
      instead.hidden = !open;
      if (open) { instead.textContent = open.label; instead.onclick = open.go; }
      waits = deny.disabled = instead.disabled = off;
      if (blocked && !open) everything.restart();
      paintApprove();
    }
    update();
    everything = reading(panel, body, strip, more, status, paintApprove);
    return update;
  }
  window.HilaitRequests = {waiting, asked, show, add, write, name, target, sudoLine};
})();
