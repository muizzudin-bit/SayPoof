'use strict';
// SayPoof client. All encryption happens here, in the browser.
// password --PBKDF2(600k, SHA-256)--> 512 bits: first half = AES-GCM key, second half = auth token.
// The server only stores SHA-256(auth token), so it can check access but cannot decrypt anything.

(() => {
  const ITER = 600000;
  const PART_SIZE = 20 * 1024 * 1024;
  const PREVIEW_MAX = 25 * 1024 * 1024;
  const POLL_MS = 3000;
  const POLL_HIDDEN_MS = 15000;
  const IMAGE_TYPES = ['image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/avif', 'image/bmp'];

  const WORDS = ('tiger coffee sand river mango storm pixel rocket lemon cloud forest ocean candle garden ' +
    'planet silver orange window bridge jungle castle marble shadow thunder panda falcon cactus anchor ' +
    'meteor violet copper dragon lantern harbor pepper willow comet saffron glacier bamboo canyon ' +
    'coconut desert ember feather galaxy hammer island jasmine kettle lagoon magnet nectar orbit ' +
    'pebble quartz rattan sunset tunnel umbrella velvet walnut yogurt zephyr acorn breeze cobalt ' +
    'durian echo fossil ginger hazel indigo jigsaw kiwi lotus mosaic nimbus onyx papaya quill radar ' +
    'sapphire tulip ukulele vortex wombat yarn zebra almond biscuit cinder domino eclipse fjord ' +
    'gecko hornet ivory jetty koala lychee mantis nutmeg otter parrot quokka rhino salmon tamarind ' +
    'urchin vapor wasabi badger cobra dolphin eagle ferret gopher heron iguana jaguar lynx moose ' +
    'newt osprey puffin raven sparrow toucan viper walrus').split(' ');
  const COLORS = ['Blue', 'Orange', 'Purple', 'Green', 'Pink', 'Teal', 'Amber', 'Silver', 'Coral', 'Indigo'];

  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const $ = (s) => document.querySelector(s);

  // ---------- state ----------
  const S = {
    cfg: { needCode: false, maxFile: 100 * 1024 * 1024 },
    clientId: randomId(16),
    room: null,          // { id, expires, name }
    keys: null,          // { key, token, aad }
    nick: '',
    lastSeq: 0,
    rendered: new Set(),
    blobs: new Map(),    // seq -> { url, name }
    pollTimer: null,
    polling: false,
    queue: Promise.resolve(),
    justCreated: false,
    joinInfo: null,
    ws: null,           // live WebSocket, when connected
    wsLive: false,      // true once the room accepted our token over the socket
    wsRetry: 0,
    wsRetryTimer: null,
    pingTimer: null,
    pollAgain: false,
  };

  // ---------- helpers ----------
  function randomId(n) {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
    const out = [];
    while (out.length < n) out.push(chars[randInt(chars.length)]);
    return out.join('');
  }
  function randInt(max) {
    const x = new Uint32Array(1);
    const limit = Math.floor(0x100000000 / max) * max;
    do crypto.getRandomValues(x); while (x[0] >= limit);
    return x[0] % max;
  }
  const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
  function b64enc(buf) {
    const b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
    return btoa(s);
  }
  function b64dec(str) {
    const s = atob(str);
    const b = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i);
    return b;
  }
  const b64url = (buf) => b64enc(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const hex = (buf) => [...new Uint8Array(buf)].map((x) => x.toString(16).padStart(2, '0')).join('');

  function fmtBytes(n) {
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1024 * 1024 * 1024) return (n / 1024 / 1024).toFixed(1).replace(/\.0$/, '') + ' MB';
    return (n / 1024 / 1024 / 1024).toFixed(2) + ' GB';
  }
  function fmtRemain(ms) {
    if (ms <= 0) return 'now';
    const m = Math.floor(ms / 60000);
    const d = Math.floor(m / 1440), h = Math.floor((m % 1440) / 60), mm = m % 60;
    if (d) return `${d}d ${h}h`;
    if (h) return `${h}h ${mm}m`;
    return `${Math.max(1, mm)}m`;
  }
  const fmtTime = (ts) => new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }
  function icon(name, cls) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('class', 'ic' + (cls ? ' ' + cls : ''));
    svg.setAttribute('aria-hidden', 'true');
    const use = document.createElementNS(ns, 'use');
    use.setAttribute('href', '#i-' + name);
    svg.appendChild(use);
    return svg;
  }
  let toastTimer;
  function toast(msg) {
    const t = $('#toast');
    t.textContent = msg;
    t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { t.hidden = true; }, 3500);
  }
  function showError(sel, msg) {
    const e = $(sel);
    e.textContent = msg || '';
    e.hidden = !msg;
  }
  function randomNick() {
    return COLORS[randInt(COLORS.length)] + ' Guest';
  }
  function nickClass(nick) {
    let h = 0;
    for (const c of nick) h = (h * 31 + c.charCodeAt(0)) >>> 0;
    return 'n' + (h % 5);
  }
  function safeName(name) {
    return String(name || 'file').replace(/[\\/:*?"<>|\u0000-\u001f]/g, '_').slice(0, 180) || 'file';
  }
  function extOf(name) {
    const m = /\.([A-Za-z0-9]{1,5})$/.exec(name || '');
    return m ? m[1].toLowerCase() : 'file';
  }

  // ---------- crypto ----------
  async function deriveKeys(password, saltB64, iter, roomId) {
    const base = await crypto.subtle.importKey('raw', enc.encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
    const bits = new Uint8Array(await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: b64dec(saltB64), iterations: iter, hash: 'SHA-256' }, base, 512));
    const key = await crypto.subtle.importKey('raw', bits.slice(0, 32), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
    const token = b64url(bits.slice(32));
    const verifier = hex(await crypto.subtle.digest('SHA-256', enc.encode(token)));
    bits.fill(0);
    return { key, token, verifier, aad: enc.encode('saypoof:' + roomId) };
  }
  async function encryptJSON(obj, keys = S.keys) {
    const iv = rand(12);
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: keys.aad }, keys.key, enc.encode(JSON.stringify(obj)));
    return { iv: b64enc(iv), ct: b64enc(ct) };
  }
  async function decryptJSON(ivB64, ctB64, keys = S.keys) {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64dec(ivB64), additionalData: keys.aad }, keys.key, b64dec(ctB64));
    return JSON.parse(dec.decode(pt));
  }

  // ---------- network ----------
  async function api(path, opts = {}) {
    const headers = { 'X-Client': S.clientId };
    if (S.keys) headers.Authorization = 'Bearer ' + S.keys.token;
    let body;
    if (opts.json !== undefined) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(opts.json);
    }
    const r = await fetch(path, { method: opts.method || 'GET', headers, body, cache: 'no-store' });
    let data = null;
    try { data = await r.json(); } catch (_) {}
    if (!r.ok) {
      const e = new Error((data && data.error) || 'http_' + r.status);
      e.status = r.status;
      e.data = data || {};
      throw e;
    }
    return data;
  }
  function xhr(method, url, body, onProgress, responseType) {
    return new Promise((resolve, reject) => {
      const x = new XMLHttpRequest();
      x.open(method, url);
      x.setRequestHeader('Authorization', 'Bearer ' + S.keys.token);
      x.setRequestHeader('X-Client', S.clientId);
      if (responseType) x.responseType = responseType;
      const target = method === 'GET' ? x : x.upload;
      target.onprogress = (e) => { if (e.lengthComputable && onProgress) onProgress(e.loaded, e.total); };
      x.onload = () => {
        if (x.status >= 200 && x.status < 300) {
          resolve(responseType === 'arraybuffer' ? x.response : JSON.parse(x.responseText || '{}'));
        } else {
          const e = new Error('http_' + x.status);
          e.status = x.status;
          reject(e);
        }
      };
      x.onerror = () => reject(new Error('network'));
      x.send(body);
    });
  }

  // ---------- router ----------
  const VIEWS = ['home', 'create', 'join', 'room', 'gone'];
  function show(name) {
    for (const v of VIEWS) $('#view-' + v).hidden = v !== name;
    window.scrollTo(0, 0);
  }
  function go(path, replace) {
    if (replace) history.replaceState(null, '', path);
    else history.pushState(null, '', path);
    route();
  }
  function route() {
    const p = location.pathname;
    const m = p.match(/^\/r\/([A-Za-z0-9]{10})\/?$/);
    if (S.room && (!m || m[1] !== S.room.id)) leaveRoom(true);
    if (p === '/new' || p === '/new/') return showCreate();
    if (m) {
      if (S.room && S.room.id === m[1] && S.keys) return enterRoom();
      return showJoin(m[1]);
    }
    showHome();
  }
  window.addEventListener('popstate', route);
  document.addEventListener('click', (e) => {
    const a = e.target.closest('a[data-nav]');
    if (a && !e.metaKey && !e.ctrlKey) {
      e.preventDefault();
      go(a.getAttribute('href'));
    }
  });

  // ---------- home ----------
  function showHome() {
    show('home');
    $('#home-join').hidden = true;
    showError('#home-join-error', '');
  }
  $('#home-join-toggle').addEventListener('click', () => {
    const f = $('#home-join');
    f.hidden = !f.hidden;
    if (!f.hidden) $('#home-join-input').focus();
  });
  $('#home-join').addEventListener('submit', (e) => {
    e.preventDefault();
    const v = $('#home-join-input').value.trim();
    const m = v.match(/(?:\/r\/)?([A-Za-z0-9]{10})\/?$/);
    if (!m) return showError('#home-join-error', 'That does not look like a room link.');
    go('/r/' + m[1]);
  });

  // ---------- create ----------
  function genPassword() {
    const w = () => WORDS[randInt(WORDS.length)];
    return `${w()}-${w()}-${String(randInt(10000)).padStart(4, '0')}-${w()}`;
  }
  function updateMeter() {
    const pw = $('#c-pw').value;
    let score = Math.min(60, pw.length * 3);
    if (/[a-z]/.test(pw)) score += 8;
    if (/[A-Z]/.test(pw)) score += 8;
    if (/[0-9]/.test(pw)) score += 12;
    if (/[^A-Za-z0-9]/.test(pw)) score += 12;
    score = Math.min(100, score);
    const ok = pw.length >= 10;
    const label = !ok ? 'Too short (min 10)' : score >= 80 ? 'Strong' : score >= 55 ? 'Okay' : 'Weak';
    $('#c-meter').style.width = (ok ? score : Math.min(score, 30)) + '%';
    $('#c-meter-label').textContent = label;
    $('#c-meter').parentElement.parentElement.classList.toggle('weak', !ok || score < 55);
  }
  function showCreate() {
    show('create');
    $('#code-field').hidden = !S.cfg.needCode;
    $('#c-max').textContent = fmtBytes(S.cfg.maxFile);
    $('#c-pw').value = genPassword();
    $('#c-name').value = '';
    showError('#c-error', '');
    $('#c-submit').disabled = false;
    $('#c-submit').textContent = 'Create and enter room';
    updateMeter();
  }
  $('#c-gen').addEventListener('click', () => { $('#c-pw').value = genPassword(); updateMeter(); });
  $('#c-pw').addEventListener('input', updateMeter);
  $('#create-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const pw = $('#c-pw').value;
    const name = $('#c-name').value.trim();
    const ttl = (document.querySelector('input[name="ttl"]:checked') || {}).value || '24h';
    if (pw.length < 10) return showError('#c-error', 'Use a password with at least 10 characters.');
    if (S.cfg.needCode && !$('#c-code').value) return showError('#c-error', 'Enter the access code.');
    showError('#c-error', '');
    const btn = $('#c-submit');
    btn.disabled = true;
    btn.textContent = 'Creating secure room…';
    try {
      let created = null;
      for (let attempt = 0; attempt < 3 && !created; attempt++) {
        const id = randomId(10);
        const salt = b64enc(rand(16));
        const keys = await deriveKeys(pw, salt, ITER, id);
        const nameEnc = name ? await encryptJSON({ name }, keys) : null;
        try {
          const res = await api('/api/rooms', {
            method: 'POST',
            json: { id, salt, iter: ITER, verifier: keys.verifier, ttl, name: nameEnc, code: $('#c-code').value || undefined },
          });
          created = { id, expires: res.expires, name, keys };
        } catch (err) {
          if (err.status !== 409) throw err;
        }
      }
      if (!created) throw new Error('could_not_create');
      S.room = { id: created.id, expires: created.expires, name: created.name };
      S.keys = created.keys;
      S.nick = randomNick();
      S.justCreated = true;
      $('#c-code').value = '';
      go('/r/' + created.id);
    } catch (err) {
      btn.disabled = false;
      btn.textContent = 'Create and enter room';
      const msg = err.message === 'bad_code' ? 'Wrong access code.'
        : err.status === 413 ? 'Request too large.'
        : 'Could not create the room. Check your connection and try again.';
      showError('#c-error', msg);
    }
  });

  // ---------- join ----------
  async function showJoin(id) {
    show('join');
    S.joinInfo = null;
    $('#j-pw').value = '';
    $('#j-pw').type = 'password';
    $('#j-nick').value = randomNick();
    $('#j-expiry').textContent = 'Checking room…';
    showError('#j-error', '');
    $('#j-submit').disabled = true;
    $('#j-submit').textContent = 'Open room';
    try {
      const info = await api(`/api/r/${id}/info`);
      S.joinInfo = { id, ...info };
      $('#j-expiry').textContent = 'Deletes in ' + fmtRemain(info.expires - Date.now());
      $('#j-submit').disabled = false;
      $('#j-pw').focus();
    } catch (err) {
      if (err.status === 404 || err.status === 410) return show('gone');
      $('#j-expiry').textContent = 'Could not reach the room. Refresh to try again.';
    }
  }
  $('#j-show').addEventListener('click', () => {
    const i = $('#j-pw');
    i.type = i.type === 'password' ? 'text' : 'password';
    $('#j-show').setAttribute('aria-label', i.type === 'password' ? 'Show password' : 'Hide password');
  });
  $('#join-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const info = S.joinInfo;
    const pw = $('#j-pw').value;
    if (!info || !pw) return;
    const btn = $('#j-submit');
    btn.disabled = true;
    btn.textContent = 'Unlocking…';
    showError('#j-error', '');
    try {
      const keys = await deriveKeys(pw, info.salt, info.iter, info.id);
      S.keys = keys;
      const res = await api(`/api/r/${info.id}/check`);
      let name = '';
      if (res.name) {
        try { name = (await decryptJSON(res.name.iv, res.name.ct, keys)).name; } catch (_) {}
      }
      S.room = { id: info.id, expires: res.expires, name };
      S.nick = $('#j-nick').value.trim().slice(0, 24) || randomNick();
      S.justCreated = false;
      $('#j-pw').value = '';
      enterRoom();
    } catch (err) {
      S.keys = null;
      btn.disabled = false;
      btn.textContent = 'Open room';
      if (err.status === 401) {
        const left = err.data.left;
        showError('#j-error', 'Wrong password.' + (typeof left === 'number' ? ` ${left} attempt${left === 1 ? '' : 's'} left.` : ''));
      } else if (err.status === 429) {
        const mins = Math.ceil((err.data.retryAfter || 600) / 60);
        showError('#j-error', `Too many wrong attempts. Try again in ${mins} minute${mins === 1 ? '' : 's'}.`);
      } else if (err.status === 404 || err.status === 410) {
        show('gone');
      } else {
        showError('#j-error', 'Could not open the room. Check your connection.');
      }
    }
  });

  // ---------- room ----------
  function enterRoom() {
    show('room');
    S.lastSeq = 0;
    S.lastSeqRendered = undefined;
    S.rendered.clear();
    const box = $('#r-msgs');
    while (box.children.length > 1) box.lastChild.remove();
    $('#r-name').textContent = S.room.name || 'Untitled room';
    $('#r-link').textContent = `${location.origin}/r/${S.room.id}`;
    $('#s-name').textContent = S.room.name || 'Untitled room';
    $('#s-link').textContent = `${location.origin}/r/${S.room.id}`;
    $('#s-files').replaceChildren();
    $('#s-empty').hidden = false;
    $('#s-count').textContent = '';
    $('#r-share').hidden = !S.justCreated;
    $('#r-menu').hidden = true;
    S.online = 1;
    updateSub();
    startPolling();
    connectWS();
    $('#r-text').focus();
  }
  function updateSub() {
    if (!S.room) return;
    const left = S.room.expires - Date.now();
    if (left <= 0) return gone();
    const n = Math.max(1, S.online || 1);
    $('#r-sub').textContent = `${n} in room · deletes in ${fmtRemain(left)}`;
    $('#s-sub').textContent = `${n} online now · deletes in ${fmtRemain(left)}`;
  }
  setInterval(updateSub, 20000);

  function leaveRoom(silent) {
    stopPolling();
    closeWS();
    for (const b of S.blobs.values()) URL.revokeObjectURL(b.url);
    S.blobs.clear();
    S.rendered.clear();
    S.room = null;
    S.keys = null;
    S.lastSeq = 0;
    closeLightbox();
    const box = $('#r-msgs');
    while (box.children.length > 1) box.lastChild.remove();
    if (!silent) go('/');
  }
  function gone() {
    leaveRoom(true);
    history.replaceState(null, '', location.pathname);
    show('gone');
  }
  window.addEventListener('pagehide', () => { for (const b of S.blobs.values()) URL.revokeObjectURL(b.url); });

  function startPolling() {
    stopPolling();
    poll();
  }
  function stopPolling() {
    clearTimeout(S.pollTimer);
    S.pollTimer = null;
  }
  function schedule(ms) {
    clearTimeout(S.pollTimer);
    S.pollTimer = setTimeout(poll, ms);
  }
  document.addEventListener('visibilitychange', () => {
    if (document.hidden || !S.room) return;
    if (S.wsLive) return;
    schedule(0);
    if (!S.ws) { clearTimeout(S.wsRetryTimer); connectWS(); }
  });

  // ---------- live updates (WebSocket, with polling as fallback) ----------
  function connectWS() {
    if (!S.room || !S.keys || S.ws || !('WebSocket' in window)) return;
    const roomId = S.room.id;
    const token = S.keys.token;
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    let ws;
    try { ws = new WebSocket(`${proto}//${location.host}/api/r/${roomId}/ws`); }
    catch (_) { return retryWS(); }
    S.ws = ws;
    ws.onopen = () => ws.send(JSON.stringify({ type: 'auth', token, cid: S.clientId }));
    ws.onmessage = async (ev) => {
      if (S.ws !== ws || !S.room) return;
      let d;
      try { d = JSON.parse(ev.data); } catch (_) { return; } // "pong"
      if (d.type === 'hello') {
        S.wsLive = true;
        S.wsRetry = 0;
        S.room.expires = d.expires;
        S.online = d.online;
        updateSub();
        clearTimeout(S.pollTimer);
        clearInterval(S.pingTimer);
        S.pingTimer = setInterval(() => { try { ws.send('ping'); } catch (_) {} }, 30000);
        poll(); // catch up on anything sent while connecting
      } else if (d.type === 'msg' && d.msg) {
        if (S.rendered.has(d.msg.seq)) return;
        if (d.msg.seq === S.lastSeq + 1 && !S.polling) {
          S.lastSeq = d.msg.seq;
          const box = $('#r-msgs');
          const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 120;
          await renderMsg(d.msg);
          if (nearBottom) box.scrollTop = box.scrollHeight;
        } else {
          poll();
        }
      } else if (d.type === 'presence') {
        S.online = d.online;
        updateSub();
      } else if (d.type === 'gone') {
        gone();
      }
    };
    ws.onclose = (ev) => {
      if (S.ws !== ws) return;
      S.ws = null;
      S.wsLive = false;
      clearInterval(S.pingTimer);
      if (!S.room) return;
      if (ev.code === 4004) return gone();
      if (ev.code === 4003) {
        toast('Access lost. Enter the password again.');
        const id = S.room.id;
        leaveRoom(true);
        return go('/r/' + id, true);
      }
      schedule(0);   // fall back to polling until the socket is back
      retryWS();
    };
  }
  function retryWS() {
    clearTimeout(S.wsRetryTimer);
    const delay = Math.min(60000, 2000 * Math.pow(2, S.wsRetry++));
    S.wsRetryTimer = setTimeout(connectWS, delay);
  }
  function closeWS() {
    clearTimeout(S.wsRetryTimer);
    clearInterval(S.pingTimer);
    S.wsRetry = 0;
    S.wsLive = false;
    const ws = S.ws;
    S.ws = null;
    if (ws) { try { ws.close(1000, 'leave'); } catch (_) {} }
  }

  async function poll() {
    if (!S.room) return;
    if (S.polling) { S.pollAgain = true; return; }
    S.polling = true;
    const roomId = S.room.id;
    let next = document.hidden ? POLL_HIDDEN_MS : POLL_MS;
    try {
      const d = await api(`/api/r/${roomId}/messages?after=${S.lastSeq}`);
      if (!S.room || S.room.id !== roomId) return;
      S.online = d.online;
      S.room.expires = d.expires;
      const box = $('#r-msgs');
      const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 120;
      for (const m of d.msgs) {
        S.lastSeq = Math.max(S.lastSeq, m.seq);
        await renderMsg(m);
      }
      if (d.msgs.length && (nearBottom || S.lastSeqRendered === undefined)) box.scrollTop = box.scrollHeight;
      S.lastSeqRendered = S.lastSeq;
      if (d.more) next = 0;
      updateSub();
    } catch (err) {
      if (err.status === 404 || err.status === 410) { S.polling = false; return gone(); }
      if (err.status === 401) { S.polling = false; toast('Access lost. Enter the password again.'); const id = S.room.id; leaveRoom(true); return go('/r/' + id, true); }
    } finally {
      S.polling = false;
    }
    if (S.pollAgain) { S.pollAgain = false; return poll(); }
    if (S.room && S.room.id === roomId && !S.wsLive) schedule(next);
  }

  function msgShell(meta, ts, mine) {
    const wrap = el('div', 'msg' + (mine ? ' mine' : ''));
    const who = el('div', 'who');
    const nick = meta ? String(meta.nick || 'Guest').slice(0, 24) : 'Unknown';
    const nameSpan = el('span', nickClass(nick), mine ? `You (${nick})` : nick);
    const time = el('time', null, fmtTime(ts));
    who.append(nameSpan, time);
    wrap.appendChild(who);
    return wrap;
  }

  async function renderMsg(m) {
    if (S.rendered.has(m.seq)) return;
    S.rendered.add(m.seq);
    let meta = null;
    try { meta = await decryptJSON(m.iv, m.ct); } catch (_) {}
    const mine = !!(meta && meta.from === S.clientId);
    const wrap = msgShell(meta, m.ts, mine);
    wrap.dataset.seq = m.seq;
    const box = $('#r-msgs');

    if (!meta) {
      wrap.appendChild(el('div', 'bubble bad', 'Could not decrypt this message.'));
    } else if (m.kind === 'text') {
      wrap.appendChild(el('div', 'bubble', String(meta.text || '')));
    } else if (m.kind === 'file') {
      const isImage = IMAGE_TYPES.includes(meta.mime) && meta.size <= PREVIEW_MAX;
      wrap.appendChild(isImage ? photoBubble(m, meta) : fileBubble(m, meta));
      addSideFile(m, meta);
    }
    // keep order by seq (uploads can finish out of order relative to polls)
    const after = [...box.querySelectorAll('.msg[data-seq]')].find((x) => Number(x.dataset.seq) > m.seq);
    if (after) box.insertBefore(wrap, after);
    else box.appendChild(wrap);
  }

  function addSideFile(m, meta) {
    const list = $('#s-files');
    const li = el('li', 'side-file');
    const ext = extOf(meta.name);
    const badge = el('div', 'file-badge' + (ext === 'pdf' ? ' pdf' : ''), ext.slice(0, 4));
    const info = el('div', 'file-info');
    const name = el('span', 'file-name', String(meta.name || 'file'));
    name.title = String(meta.name || '');
    const size = el('span', 'file-size', `${fmtBytes(meta.size || 0)} · ${String(meta.nick || 'Guest').slice(0, 24)}`);
    info.append(name, size);
    const btn = el('button', 'icon-btn ghost');
    btn.type = 'button';
    btn.setAttribute('aria-label', 'Download ' + (meta.name || 'file'));
    btn.appendChild(icon('down', 'sm'));
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      try {
        const blob = await getFile(m, meta, (p) => { size.textContent = `Downloading · ${Math.round(p * 100)}%`; });
        saveBlob(blob.url, meta.name);
      } catch (_) { toast('Download failed.'); }
      finally {
        btn.disabled = false;
        size.textContent = `${fmtBytes(meta.size || 0)} · ${String(meta.nick || 'Guest').slice(0, 24)}`;
      }
    });
    li.append(badge, info, btn);
    list.appendChild(li);
    $('#s-empty').hidden = true;
    $('#s-count').textContent = `(${list.children.length})`;
  }

  function fileBubble(m, meta) {
    const b = el('div', 'bubble file');
    const ext = extOf(meta.name);
    const badge = el('div', 'file-badge' + (ext === 'pdf' ? ' pdf' : ''), ext.slice(0, 4));
    const info = el('div', 'file-info');
    const name = el('span', 'file-name', String(meta.name || 'file'));
    name.title = String(meta.name || '');
    const size = el('span', 'file-size', fmtBytes(meta.size || 0));
    info.append(name, size);
    const btn = el('button', 'icon-btn');
    btn.type = 'button';
    btn.setAttribute('aria-label', 'Download ' + (meta.name || 'file'));
    btn.appendChild(icon('down'));
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      try {
        const blob = await getFile(m, meta, (p) => { size.textContent = `Downloading · ${Math.round(p * 100)}%`; });
        size.textContent = fmtBytes(meta.size || 0);
        saveBlob(blob.url, meta.name);
      } catch (_) {
        size.textContent = 'Download failed. Tap to retry.';
      } finally {
        btn.disabled = false;
      }
    });
    b.append(badge, info, btn);
    return b;
  }

  function photoBubble(m, meta) {
    const b = el('div', 'bubble photo');
    const btn = el('button', 'photo-btn');
    btn.type = 'button';
    btn.setAttribute('aria-label', 'View ' + (meta.name || 'image'));
    const loading = el('div', 'photo-loading', 'Decrypting image…');
    btn.appendChild(loading);
    const row = el('div', 'photo-meta');
    const sz = el('span', null, `${String(meta.name || 'image')} · ${fmtBytes(meta.size || 0)}`);
    const dl = el('button', null);
    dl.type = 'button';
    dl.append(icon('down', 'sm'), document.createTextNode('Save'));
    row.append(sz, dl);
    b.append(btn, row);

    const load = () => getFile(m, meta, (p) => { loading.textContent = `Loading · ${Math.round(p * 100)}%`; });
    load().then((blob) => {
      const img = new Image();
      img.alt = String(meta.name || 'image');
      img.onload = () => {
        const box = $('#r-msgs');
        const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 400;
        loading.replaceWith(img);
        if (nearBottom) box.scrollTop = box.scrollHeight;
      };
      img.onerror = () => { loading.textContent = 'Could not show this image.'; };
      img.src = blob.url;
    }).catch(() => { loading.textContent = 'Could not load image.'; });

    btn.addEventListener('click', async () => {
      try { const blob = await load(); openLightbox(blob.url, meta.name); } catch (_) {}
    });
    dl.addEventListener('click', async () => {
      try { const blob = await load(); saveBlob(blob.url, meta.name); } catch (_) { toast('Download failed.'); }
    });
    return b;
  }

  const inflight = new Map();
  function getFile(m, meta, onProgress) {
    if (S.blobs.has(m.seq)) return Promise.resolve(S.blobs.get(m.seq));
    if (inflight.has(m.seq)) return inflight.get(m.seq);
    const keys = S.keys;
    const p = (async () => {
      const ct = await xhr('GET', `/api/r/${S.room.id}/file/${m.seq}`, null,
        (l, t) => onProgress && onProgress(l / t), 'arraybuffer');
      const pt = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: b64dec(meta.fileIv), additionalData: keys.aad }, keys.key, ct);
      const type = IMAGE_TYPES.includes(meta.mime) ? meta.mime : 'application/octet-stream';
      const url = URL.createObjectURL(new Blob([pt], { type }));
      const entry = { url, name: meta.name };
      if (S.keys === keys) S.blobs.set(m.seq, entry);
      else URL.revokeObjectURL(url);
      return entry;
    })();
    inflight.set(m.seq, p);
    p.finally(() => inflight.delete(m.seq));
    return p;
  }

  function saveBlob(url, name) {
    const a = document.createElement('a');
    a.href = url;
    a.download = safeName(name);
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  // ---------- sending ----------
  $('#r-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const input = $('#r-text');
    const text = input.value.trim();
    if (!text || !S.room) return;
    input.value = '';
    try {
      const body = await encryptJSON({ from: S.clientId, nick: S.nick, text: text.slice(0, 4000) });
      await api(`/api/r/${S.room.id}/msg`, { method: 'POST', json: body });
      if (!S.wsLive) schedule(0);
    } catch (err) {
      input.value = text;
      if (err.status === 410 || err.status === 404) return gone();
      toast(err.message === 'room_full' ? 'This room has reached its message limit.' : 'Message not sent. Try again.');
    }
  });

  function pendingBubble(file) {
    const wrap = msgShell({ nick: S.nick }, Date.now(), true);
    wrap.classList.add('pending');
    const b = el('div', 'bubble file');
    b.classList.add('col');
    const ext = extOf(file.name);
    const badge = el('div', 'file-badge' + (ext === 'pdf' ? ' pdf' : ''), ext.slice(0, 4));
    const info = el('div', 'file-info');
    const name = el('span', 'file-name', file.name);
    const status = el('span', 'file-size', 'Waiting…');
    const bar = el('div', 'bar');
    const fill = el('div');
    bar.appendChild(fill);
    info.append(name, status, bar);
    b.append(badge, info);
    wrap.appendChild(b);
    const box = $('#r-msgs');
    box.appendChild(wrap);
    box.scrollTop = box.scrollHeight;
    return {
      status: (t) => { status.textContent = t; },
      progress: (p) => { fill.style.width = Math.round(p * 100) + '%'; status.textContent = `Encrypted · uploading ${Math.round(p * 100)}%`; },
      fail: (t) => { status.textContent = t; status.classList.add('error'); setTimeout(() => wrap.remove(), 6000); },
      done: () => wrap.remove(),
    };
  }

  function queueFiles(files) {
    for (const f of files) S.queue = S.queue.then(() => sendFile(f)).catch(() => {});
  }

  async function sendFile(file) {
    if (!S.room) return;
    if (file.size === 0) return toast(`"${file.name}" is empty.`);
    if (file.size > S.cfg.maxFile) return toast(`"${file.name}" is too large. Max ${fmtBytes(S.cfg.maxFile)}.`);
    const roomId = S.room.id;
    const pend = pendingBubble(file);
    let uploadId = null;
    try {
      pend.status('Encrypting…');
      const fileIv = rand(12);
      const ct = new Uint8Array(await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: fileIv, additionalData: S.keys.aad }, S.keys.key, await file.arrayBuffer()));
      const init = await api(`/api/r/${roomId}/upload/init`, { method: 'POST', json: { size: ct.byteLength } });
      uploadId = init.uploadId;
      const parts = [];
      let sent = 0;
      for (let off = 0, n = 1; off < ct.byteLength; off += PART_SIZE, n++) {
        const chunk = ct.subarray(off, Math.min(off + PART_SIZE, ct.byteLength));
        const r = await xhr('PUT', `/api/r/${roomId}/upload/part?uid=${encodeURIComponent(uploadId)}&n=${n}`, chunk,
          (loaded) => pend.progress((sent + loaded) / ct.byteLength));
        parts.push({ partNumber: r.partNumber, etag: r.etag });
        sent += chunk.byteLength;
      }
      const meta = await encryptJSON({
        from: S.clientId, nick: S.nick, name: file.name.slice(0, 200), mime: file.type || '', size: file.size, fileIv: b64enc(fileIv),
      });
      await api(`/api/r/${roomId}/upload/complete`, { method: 'POST', json: { uid: uploadId, parts, iv: meta.iv, ct: meta.ct } });
      pend.done();
      if (!S.wsLive) schedule(0);
    } catch (err) {
      if (uploadId) api(`/api/r/${roomId}/upload/abort`, { method: 'POST', json: { uid: uploadId } }).catch(() => {});
      if (err.status === 410 || err.status === 404) { pend.done(); return gone(); }
      pend.fail(err.message === 'room_storage_full' ? 'Room storage is full (500 MB).' : 'Upload failed.');
    }
  }

  $('#r-img-btn').addEventListener('click', () => $('#r-img').click());
  $('#r-file-btn').addEventListener('click', () => $('#r-file').click());
  for (const id of ['#r-img', '#r-file']) {
    $(id).addEventListener('change', (e) => { queueFiles([...e.target.files]); e.target.value = ''; });
  }
  document.addEventListener('paste', (e) => {
    if (!S.room || $('#view-room').hidden) return;
    const files = [...(e.clipboardData ? e.clipboardData.files : [])];
    if (files.length) { e.preventDefault(); queueFiles(files); }
  });
  let dragDepth = 0;
  const roomView = $('#view-room');
  roomView.addEventListener('dragenter', (e) => { if (e.dataTransfer && [...e.dataTransfer.types].includes('Files')) { dragDepth++; $('#r-drop').hidden = false; } });
  roomView.addEventListener('dragleave', () => { dragDepth = Math.max(0, dragDepth - 1); if (!dragDepth) $('#r-drop').hidden = true; });
  roomView.addEventListener('dragover', (e) => { e.preventDefault(); });
  roomView.addEventListener('drop', (e) => {
    e.preventDefault();
    dragDepth = 0;
    $('#r-drop').hidden = true;
    if (e.dataTransfer && e.dataTransfer.files.length) queueFiles([...e.dataTransfer.files]);
  });

  // ---------- room menu ----------
  function setMenu(open) {
    $('#r-menu').hidden = !open;
    $('#r-menu-btn').setAttribute('aria-expanded', String(open));
  }
  $('#r-menu-btn').addEventListener('click', (e) => { e.stopPropagation(); setMenu($('#r-menu').hidden); });
  document.addEventListener('click', (e) => { if (!e.target.closest('#r-menu')) setMenu(false); });
  $('#r-share-btn').addEventListener('click', () => { setMenu(false); $('#r-share').hidden = false; });
  $('#r-share-close').addEventListener('click', () => { $('#r-share').hidden = true; });
  async function copyLink() {
    try { await navigator.clipboard.writeText($('#r-link').textContent); toast('Link copied.'); }
    catch (_) { toast('Copy failed. Select the link and copy it manually.'); }
  }
  $('#r-copy').addEventListener('click', copyLink);
  $('#s-copy').addEventListener('click', copyLink);
  $('#r-leave').addEventListener('click', () => leaveRoom(false));
  $('#r-leave-top').addEventListener('click', () => leaveRoom(false));
  $('#s-leave').addEventListener('click', () => leaveRoom(false));
  $('#s-delete').addEventListener('click', deleteRoom);
  $('#r-delete').addEventListener('click', deleteRoom);
  async function deleteRoom() {
    setMenu(false);
    if (!S.room) return;
    if (!window.confirm('Delete this room now for everyone? All messages and files will be wiped.')) return;
    try {
      await api(`/api/r/${S.room.id}/room`, { method: 'DELETE' });
    } catch (_) {}
    gone();
  }

  // ---------- lightbox ----------
  let lbName = '';
  function openLightbox(url, name) {
    lbName = name;
    $('#lb-img').src = url;
    $('#lb-img').alt = String(name || 'image');
    $('#lb-name').textContent = String(name || '');
    $('#lightbox').hidden = false;
    $('#lb-close').focus();
  }
  function closeLightbox() {
    $('#lightbox').hidden = true;
    $('#lb-img').removeAttribute('src');
  }
  $('#lb-close').addEventListener('click', closeLightbox);
  $('#lb-down').addEventListener('click', () => saveBlob($('#lb-img').src, lbName));
  $('#lightbox').addEventListener('click', (e) => { if (e.target.id === 'lightbox') closeLightbox(); });
  $('#lightbox').addEventListener('keydown', (e) => { if (e.key === 'Escape') closeLightbox(); });

  // ---------- start ----------
  (async () => {
    try { S.cfg = await api('/api/config'); } catch (_) {}
    route();
  })();
})();
