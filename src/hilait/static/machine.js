// Keep the same form and File objects mounted across every step of a check.
(() => {
  'use strict';
  function make(tag, text = '', cls = '') {
    const node = document.createElement(tag);
    node.className = cls;
    node.textContent = text;
    return node;
  }
  function button(text, click, cls = '') {
    const node = make('button', text, cls);
    node.type = 'button';
    node.onclick = click;
    return node;
  }
  function group(...children) {
    const box = make('div', '', 'machine-grid');
    box.append(...children);
    return box;
  }
  window.machineEditor = (form, profile, draft, api, done, connectAgent, close) => {
    const find = s => form.querySelector(s);
    const f = form.elements;
    const id = draft?.id || crypto.randomUUID();
    const route = '/api/machine-drafts/' + id;
    const modal = form.closest('#modal');
    modal.classList.add('machine-editor');
    const page = make('div','','machine-page'), stage = make('div','','machine-page');
    const actions = make('div','','machine-actions');
    const feedback = make('div','','machine-feedback');
    feedback.setAttribute('role','status');
    const kept = new Set(draft?.kept);
    const secretField = find('#primary-login-secret');
    const keyBox = find('#primary-key-path');
    const more = make('details'), summary = make('summary','More options');
    const platform = f.platform.closest('label'), port = f.port.closest('label');
    const timeout = f.agent_idle_timeout_minutes.closest('label');
    const groupName = find('#new-group-name');
    const methods = f.auth_method, account = find('#add-account');
    const sudo = find('#single-sudo'), check = f.extra_checks.closest('label');
    const agents = find('#agent-choices'), access = f.agent_access.closest('label');
    const methodLabel = methods.closest('label');
    const name = f.name.closest('label'), host = f.host.closest('label'), user = f.username.closest('label');
    const password = f.secret;
    const warning = make('p','','machine-warning');
    const status = make('p','','machine-progress');
    status.setAttribute('role','status');
    let dirty = false, revision = 0, saving = false, stopped = false, timer, slow, stored = Promise.resolve();
    let verification, fingerprint, offline, fileData, currentFile;
    const hint = (field, text) => field.append(make('small',text,'machine-help'));
    host.firstChild.textContent = 'Address';
    user.firstChild.textContent = 'Username';
    f.name.placeholder = 'Studio';
    f.host.placeholder = 'studio.example.com';
    f.username.placeholder = 'mira';
    hint(name, 'A name you’ll recognize in requests.');
    hint(host, 'You can also paste mira@studio.example.com or an ssh command.');
    hint(user, 'Your login name on this machine.');
    hint(port, 'Usually 22 for SSH.');
    hint(timeout, 'Use 0 to leave idle agents connected.');
    hint(check, 'Use the extra confirmation, passkey policy and separate review limits for this account.');
    check.firstChild.textContent = 'Ask me to confirm this account again';
    check.classList.add('machine-confirm');
    const login = make('div','','machine-login');
    const picker = make('div','','machine-method');
    methodLabel.classList.add('hidden');
    const typed = {};
    function choose(value) {
      if (methods.value !== value) {
        typed[methods.value]=password.value;
        methods.value = value;
        methods.dispatchEvent(new Event('change',{bubbles:true}));
        password.value=typed[value]||'';
        sync();
      }
    }
    const pass = button('Password',()=>choose('password')), key = button('Key',()=>choose('key'));
    picker.append(pass,key);
    login.append(make('strong','Sign in to the machine'),picker);
    const loginHint = make('small','','machine-help');
    secretField.append(loginHint);
    const loginGrid = group(user,secretField);
    more.append(summary,make('h3','Connection'),group(port,platform,f.group_id.closest('label'),timeout),
      groupName,make('h3','Approvals'),make('p','Only the machine can limit what this account does.','machine-help'),check,sudo);
    if (account) more.append(account);
    page.append(group(name,host),login,loginGrid,methodLabel,keyBox,more,feedback);
    const selection = make('div','','machine-selection');
    const agentOptions = make('details');
    const everyone = make('p','','machine-warning');
    agentOptions.append(make('summary','More options'),access);
    selection.append(agents,everyone,agentOptions);
    const offlineButton = button('Save without connecting',()=>start(true),'text-button');
    const test = button('Check connection',()=>start(false),'primary');
    const discard = button('Cancel',async()=>{
      if (saving) return;
      stopped = true;
      clearTimeout(timer);
      await stored;
      try { await api(route,'DELETE'); close(); }
      catch { stopped=false; feedback.textContent='Couldn’t discard the draft. Try again when connected.'; }
    });
    const footer = () => actions.replaceChildren(discard,offlineButton,test);
    form.replaceChildren(page,stage,selection,actions);
    form.autocomplete='off';
    function show(node, visible) { node.classList.toggle('hidden',!visible); }
    const role = name => f.namedItem(name);
    function sync() {
      const isKey = methods.value === 'key';
      pass.setAttribute('aria-pressed',String(!isKey));
      key.setAttribute('aria-pressed',String(isKey));
      const generating = isKey && f.key_source.value==='generate' &&
        (!profile.private_key_info?.generated || f.generate_key?.checked);
      show(test,!generating);
      offlineButton.className=generating?'primary':'text-button';
      offlineButton.textContent=generating?'Save and set up key':'Save without connecting';
      password.closest('label').firstChild.textContent=isKey?'Private-key passphrase':'Password';
      if (isKey && f.key_source.value==='generate') password.value='';
      const saved = kept.has('secret') || (profile.has_saved_secret && methods.value===profile.auth_method && !f.private_key_file.files.length);
      password.placeholder = saved?'Saved · Leave blank to keep':isKey?'If the key is encrypted':'Machine password';
      loginHint.textContent = saved?'Enter a new value only to replace it.':isKey?'Use the passphrase that unlocks the key.':'Use the same password you use to sign in to this machine.';
      show(f.sudo_policy.closest('label'),!!(profile.has_saved_sudo_secret || f.sudo_secret.value || kept.has('sudo_secret')) && !f.clear_sudo_secret?.checked);
      if (kept.has('private_key_upload')) {
        f.private_key_file.required=false;
        f.private_key_file.closest('label').firstChild.textContent='Private key in draft · choose a file only to replace it';
      }
      if (kept.has('sudo_secret')) f.sudo_secret.placeholder='Saved in draft';
      if (f.port.value!=='22') more.open=true;
      if(profile.unverified && account) show(account,false);
    }
    function edit() {
      delete form.dataset.checking;
      clearTimeout(slow);
      revision++;
      verification = null;
      show(page,true);show(stage,false);show(selection,false);
      footer();sync();modal.scrollTop=0;
    }
    function error(field, message) {
      if (!form.isConnected) return;
      edit();
      const input = field==='private_key' ? (f.key_source.value==='upload'?f.private_key_file:f.private_key) : role(field);
      const label = input?.closest('label');
      if (label && !label.closest('.hidden')) {
        if (more.contains(label)) more.open=true;
        const msg=make('small',message,'machine-error');
        msg.setAttribute('role','alert');
        label.append(msg);
        input.setAttribute('aria-invalid','true');
        input.focus();
      } else {feedback.textContent=message;feedback.scrollIntoView({block:'nearest'});}
    }
    function errorsOff() {
      form.querySelectorAll('.machine-error').forEach(n=>n.remove());
      form.querySelectorAll('[aria-invalid]').forEach(n=>n.removeAttribute('aria-invalid'));
    }
    function selected() {
      return f.agent_access.value==='all'?null:[...agents.querySelectorAll('input:checked')].map(el=>el.value);
    }
    async function data() {
      const obj = Object.fromEntries(new FormData(form));
      delete obj.private_key_file;
      delete obj.agent_access;
      const file=f.private_key_file.files[0];
      if (obj.auth_method==='key' && obj.key_source==='upload' && file) {
        if(file.size>32768) throw new Error('Choose a private key file no larger than 32 KiB.');
        if(file!==currentFile) {fileData=await file.text();currentFile=file;}
        obj.private_key_upload=fileData;
      }
      if(obj.group_id!=='new') delete obj.group_name; else delete obj.group_id;
      for(const name of kept) if (!obj[name]) delete obj[name];
      if (obj.platform==='windows') {
        delete obj.sudo_policy;
        delete obj.sudo_secret;
        delete obj.clear_sudo_secret;
      }
      return {...obj, id:profile.id, draft:id, reuse:[...kept], port:Number(obj.port),
        agent_idle_timeout_minutes:Number(obj.agent_idle_timeout_minutes), allowed_agent_ids:selected(),
        extra_checks:f.extra_checks.checked,generate_key:!!f.generate_key?.checked};
    }
    function remember() {
      clearTimeout(timer);
      if(stopped || saving || !form.isConnected) return;
      if(!dirty)return;
      const snapshot=data();
      dirty=false;
      feedback.textContent='Saving draft…';
      window.pendingMachineDraft=stored=stored.then(async()=>{
        await api(route,'PUT',await snapshot);
        feedback.textContent='Draft saved in Hilait for 24 hours.';
      }).catch(()=>{dirty=true;feedback.textContent='Draft hasn’t reached Hilait. Keep this window open and reconnect.';});
    }
    function changed(e) {
      if (!form.isConnected) return;
      dirty=true;
      const name=e.target.name;
      if(name==='host' || name==='port')fingerprint=null;
      if(name==='clear_sudo_secret'&&e.target.checked)kept.delete('sudo_secret');
      if (name==='private_key_file') kept.delete('private_key_upload');
      else if (e.target.value) kept.delete(name);
      if (['host','port','username','auth_method','key_source','private_key'].includes(name)) kept.clear();
      errorsOff();sync();clearTimeout(timer);
      timer=setTimeout(remember,300);
      if(!page.classList.contains('hidden')) revision++;
      else if (!selection.classList.contains('hidden')) updateAgents();
    }
    form.addEventListener('input',changed);
    form.addEventListener('change',changed);
    const onHide=()=>{if (form.isConnected) remember();};
    form.addEventListener('closing',onHide);
    window.addEventListener('pagehide',onHide);
    const onVisibility=()=>{if(document.hidden)onHide();};
    document.addEventListener('visibilitychange',onVisibility);
    window.addEventListener('online',onHide);
    const cleanup = new MutationObserver(()=>{
      if (form.isConnected) return;
      window.removeEventListener('pagehide',onHide);
      document.removeEventListener('visibilitychange',onVisibility);
      window.removeEventListener('online',onHide);
      cleanup.disconnect();
      clearTimeout(timer);clearTimeout(slow);
      if (!stopped && !saving && form.dataset.checking) api(route+'/stop','POST',{}).catch(()=>{});
    });
    cleanup.observe(modal,{childList:true});
    async function address() {
      const raw=f.host.value;
      if(!raw.trim()) return;
      const item=await api('/api/machine-address','POST',{address:raw});
      if(f.host.value!==raw || !form.isConnected) return;
      if(item.username && f.username.value && item.username!==f.username.value) throw new Error('The pasted username differs. Clear Username or correct the address.');
      if(item.port && f.port.value!=='22' && item.port!==Number(f.port.value)) throw new Error('The pasted port differs. Check the port in More options.');
      f.host.value=item.host;
      if(item.username) f.username.value=item.username;
      if(item.port) f.port.value=item.port;
      if (raw!==item.host) {dirty=true;clearTimeout(timer);timer=setTimeout(remember,300);}
      sync();
    }
    // On blur only fill pasted details. A late error must never take focus
    // from the next field. Check connection and offline save report it.
    f.host.onchange=()=>address().catch(()=>{});
    function stop() {
      edit();
      delete form.dataset.checking;
      api(route+'/stop','POST',{}).catch(()=>{});
      feedback.textContent='Stopped. Your details are still here.';
    }
    function waiting(message) {
      show(page,false);show(stage,true);show(selection,false);
      status.textContent=message;
      stage.replaceChildren(status);
      actions.replaceChildren(button('Stop',stop,'danger'));
      modal.scrollTop=0;
    }
    async function start(skip) {
      if (saving || form.dataset.checking) return;
      errorsOff();
      const version=++revision;
      offline=skip;
      try { await address(); } catch(e) {
        if(version===revision) error('host',e.message);
        return;
      }
      if(version!==revision || !form.isConnected) return;
      for (const input of [f.name,f.host,f.username,f.port,f.agent_idle_timeout_minutes,f.group_name]) {
        if (!input.checkValidity() || (input.required && !input.value.trim())) {
          error(input.name, input===f.port?'Enter a port from 1 to 65535.':'Check this field. '+input.validationMessage);return;
        }
      }
      if (methods.value==='key'&&f.key_source.value==='path'&&!f.private_key.value.trim()) {
        error('private_key','Enter the path to the key on the Hilait server.');return;
      }
      if(!test.classList.contains('hidden') && methods.value==='key' && f.key_source.value==='upload' &&
         !f.private_key_file.files.length && !profile.has_uploaded_key && !kept.has('private_key_upload')) {
        error('private_key','Choose a private key file.');return;
      }
      remember();
      if(skip) {ask();return;}
      form.dataset.checking='true';
      waiting(fingerprint?'Checking the login…':'Connecting to '+f.host.value+'…');
      slow=setTimeout(()=>{status.textContent='Still waiting for '+f.host.value+'. You can stop and keep your details.';},5000);
      try {
        const body=await data();
        if(version!==revision) return;
        const check=await api('/api/profiles','POST',{...body,check_only:true,fingerprint});
        if(version!==revision || !form.isConnected)return;
        if(!check.verified){done(check);return;}
        verification=check.verification;
        ask();
      } catch(e) {
        if(version!==revision || !form.isConnected)return;
        const key=e.details;
        if(key?.fingerprint) {
          stage.replaceChildren(make('h2','Is this '+f.name.value+'?'),
            make('p','Reached '+f.host.value+' on port '+f.port.value,'machine-success'),
            make('p','Check this fingerprint against the one in your server’s control panel or ask the person who set it up.'),
            make('code',key.fingerprint));
          if(key.previous)stage.append(make('p','The fingerprint changed. Previously trusted '+key.previous,'machine-error'));
          stage.append(make('p','Only continue if they match. Hilait will then send your login to '+f.name.value+'.','machine-warning'));
          actions.replaceChildren(button('Back',edit), button('It matches · Check login',()=>{fingerprint=key.fingerprint;start(false);},'primary'));
        } else error(key?.field||(/key|passphrase/i.test(e.message)?'private_key':'host'),e.message);
      } finally {
        if(version===revision){clearTimeout(slow);delete form.dataset.checking;}
      }
    }
    const save=button('Save machine',finish,'primary');
    function updateAgents(){
      const all=selected()===null;
      const names=[...agents.querySelectorAll('label')].map(l=>l.textContent.trim());
      everyone.textContent='All agents, including future agents, can ask.'+(names.length?' This includes '+names.join(', ')+'.':'');
      show(everyone,all);
      const none=!names.length || selected()?.length===0;
      warning.textContent='No agent can ask to use '+f.name.value+' yet.';
      show(warning,none);
      save.textContent=none?'Save for myself':'Save machine';
    }
    function ask() {
      show(page,false);show(stage,true);show(selection,true);
      const statusLine=offline?'Agents can’t connect until you verify the machine and its login.':'Connected to '+f.name.value+' as '+f.username.value;
      agentOptions.open=f.agent_access.value==='all';
      stage.replaceChildren(make('p',statusLine,offline?'machine-warning':'machine-success'),
        make('h2','Which agents may ask to use '+f.name.value+'?'),
        make('p','Each agent needs your approval before it can connect.'));
      if (!agents.querySelector('input')) {
        stage.append(button('Connect an agent',async()=>{remember();await stored;connectAgent();}));
      }
      selection.append(warning);
      updateAgents();
      actions.replaceChildren(button('Back',edit),save);
      modal.scrollTop=0;
    }
    async function finish() {
      if(saving) return;
      remember();
      saving=true;save.disabled=true;
      clearTimeout(timer);
      try {
        await stored;
        const body=await data();
        if(!form.isConnected)return;
        const saved=await api('/api/profiles','POST',{...body,offline,verification,fingerprint});
        stopped=true;
        done(saved);
      } catch(e){error(e.details?.field,e.message);}
      finally{saving=false;save.disabled=false;}
    }
    form.onsubmit=event=>{event.preventDefault();if(!page.classList.contains('hidden'))start(test.classList.contains('hidden'));};
    if(draft) {
      for(const [name,value] of Object.entries(draft.values)){
        const el=role(name);
        if(!el || el.type==='file')continue;
        if(el.type==='checkbox')el.checked=!!value;else el.value=value;
      }
      const ids=draft.values.allowed_agent_ids;
      f.agent_access.value=ids===null?'all':'selected';
      agents.querySelectorAll('input').forEach(el=>el.checked=ids?.includes(el.value)||false);
      if(draft.values.group_name)f.group_id.value='new';
      for(const input of [f.platform,f.group_id,f.key_source,f.agent_access])input.onchange?.();
      feedback.textContent='Draft restored. Check your details before connecting.';
    }
    edit();
  };
})();
