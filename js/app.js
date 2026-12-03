(() => {
"use strict";
const $ = id => document.getElementById(id);
let idleTimer = null, lockTimer = null, lastActivitySent = 0;
const IDLE = 5 * 60 * 1000;

const normalize = value => value.normalize('NFKC').trim().replace(/\s+/g, ' ').toLowerCase();
const nameOk = value => /^\p{L}[\p{L}\s.'’-]{1,59}$/u.test(value.trim());
const checks = password => ({
  len: password.length >= 12,
  case: /[a-z]/.test(password) && /[A-Z]/.test(password),
  sym: /[^A-Za-z0-9\s]/.test(password),
  num: /\d/.test(password)
});

function message(id, text, ok = false) {
  const element = $(id);
  element.textContent = text;
  element.className = 'msg' + (ok ? ' ok' : '');
}

function show(view) {
  ['login', 'register', 'otp', 'forgot'].forEach(name => {
    $('v-' + name).classList.toggle('hide', name !== view);
  });
  $('sub').textContent = {
    login: 'Student portal',
    register: 'Create your student account',
    otp: 'Two-step verification',
    forgot: 'Password help'
  }[view];
  ['m-login', 'm-reg', 'm-otp'].forEach(id => message(id, ''));
}

async function api(path, body) {
  let response;
  try {
    response = await fetch(path, {
      method: body === undefined ? 'GET' : 'POST',
      headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: 'include'
    });
  } catch {
    throw new Error('Unable to connect to the Python server. Make sure it is running and try again.');
  }

  let result;
  try {
    result = await response.json();
  } catch {
    throw new Error('The server returned an invalid response. Please try again.');
  }
  if (!response.ok) {
    const error = new Error(result.message || 'The request could not be completed.');
    error.data = result;
    throw error;
  }
  return result;
}

async function endSession(text) {
  clearTimeout(idleTimer);
  try {
    await api('/api/logout', {});
  } catch (error) {
    $('d-sess').textContent = error.message + ' Please try logging out again.';
    bumpIdleTimer();
    return;
  }
  $('auth').classList.remove('hide');
  $('dash').classList.add('hide');
  show('login');
  ['l-name', 'l-father', 'l-pass'].forEach(id => { $(id).value = ''; });
  if (text) message('m-login', text, true);
}

function bumpIdleTimer() {
  clearTimeout(idleTimer);
  idleTimer = setTimeout(() => {
    endSession('You were signed out due to inactivity.');
  }, IDLE);
}

function render(data) {
  const authenticated = data.authenticated === true;
  $('auth').classList.toggle('hide', authenticated);
  $('dash').classList.toggle('hide', !authenticated);
  $('admin-audit').classList.toggle('hide', !authenticated || data.role !== 'admin');
  if (!authenticated) {
    clearTimeout(idleTimer);
    show('login');
    if (data.expired) {
      message('m-login', 'You were signed out due to inactivity.');
    }
    return;
  }

  $('d-hello').textContent = 'Welcome, ' + data.name;
  $('d-meta').textContent = 'Son/daughter of ' + data.father + ' • ' +
    (data.role === 'admin' ? 'Administrator' : 'Student');
  $('d-sess').textContent = 'You signed in at ' +
    new Date(data.signedInAt).toLocaleTimeString() +
    '. You will be signed out automatically after 5 minutes of inactivity.';
  lastActivitySent = Date.now();
  bumpIdleTimer();
  if (data.role === 'admin') loadAuditLogs();
}

async function loadAuditLogs() {
  const status = $('audit-status');
  status.textContent = 'Loading security events...';
  try {
    const result = await api('/api/admin/audit-logs?limit=100');
    const rows = $('audit-rows');
    rows.replaceChildren();
    result.events.forEach(event => {
      const row = document.createElement('tr');
      const values = [
        new Date(event.created_at * 1000).toLocaleString(),
        event.event,
        event.user_id === null ? '—' : String(event.user_id),
        event.account_hash || '—',
        event.ip_hash || '—'
      ];
      values.forEach(value => {
        const cell = document.createElement('td');
        cell.textContent = value;
        row.append(cell);
      });
      rows.append(row);
    });
    status.textContent = result.events.length
      ? 'Showing up to 100 events. Logs are retained for ' + result.retentionDays + ' days.'
      : 'No security events in the retention window.';
  } catch (error) {
    status.textContent = error.message;
  }
}

function showLock(seconds) {
  clearInterval(lockTimer);
  lockTimer = null;
  const until = Date.now() + seconds * 1000;
  const tick = () => {
    const remaining = Math.ceil((until - Date.now()) / 1000);
    if (remaining <= 0) {
      clearInterval(lockTimer);
      lockTimer = null;
      $('b-login').disabled = false;
      message('m-login', 'You can try again now.', true);
      return;
    }
    $('b-login').disabled = true;
    message('m-login', 'Too many failed attempts. Try again in ' + remaining + 's.');
  };
  tick();
  lockTimer = setInterval(tick, 500);
}

$('r-pass').addEventListener('input', event => {
  const currentChecks = checks(event.target.value);
  document.querySelectorAll('#rules li').forEach(item => {
    item.classList.toggle('on', currentChecks[item.dataset.r]);
  });
});

document.addEventListener('click', event => {
  const go = event.target.closest('[data-go]');
  if (go) {
    event.preventDefault();
    show(go.dataset.go);
  }
  const eye = event.target.closest('[data-eye]');
  if (eye) {
    const input = $(eye.dataset.eye);
    const showing = input.type === 'password';
    input.type = showing ? 'text' : 'password';
    eye.textContent = showing ? 'Hide' : 'Show';
  }
});

document.addEventListener('keydown', event => {
  if (event.key !== 'Enter') return;
  const buttons = { 'v-login': 'b-login', 'v-register': 'b-reg', 'v-otp': 'b-otp' };
  for (const view in buttons) {
    if (!$(view).classList.contains('hide')) {
      $(buttons[view]).click();
      break;
    }
  }
});

$('b-reg').onclick = async () => {
  const name = $('r-name').value;
  const father = $('r-father').value;
  const password = $('r-pass').value;
  if (!nameOk(name) || !nameOk(father)) {
    return message('m-reg', 'Enter valid names using letters, spaces, apostrophes, periods or hyphens only.');
  }
  const currentChecks = checks(password);
  if (!Object.values(currentChecks).every(Boolean)) {
    return message('m-reg', 'Your password does not meet all the requirements above.');
  }
  const firstName = normalize(name).split(' ')[0];
  if (firstName.length > 2 && normalize(password).includes(firstName)) {
    return message('m-reg', 'Your password must not contain your name.');
  }
  if (password !== $('r-pass2').value) return message('m-reg', 'Passwords do not match.');
  if (!$('r-agree').checked) return message('m-reg', 'You must accept the policy to create an account.');

  $('b-reg').disabled = true;
  try {
    await api('/api/register', {
      name, father, password,
      passwordConfirm: $('r-pass2').value,
      agree: $('r-agree').checked
    });
    ['r-name', 'r-father', 'r-pass', 'r-pass2'].forEach(id => { $(id).value = ''; });
    $('r-agree').checked = false;
    document.querySelectorAll('#rules li').forEach(item => item.classList.remove('on'));
    show('login');
    message('m-login', 'Account created. You can log in now.', true);
  } catch (error) {
    message('m-reg', error.message);
  } finally {
    $('b-reg').disabled = false;
  }
};

$('b-login').onclick = async () => {
  const name = $('l-name').value;
  const father = $('l-father').value;
  const password = $('l-pass').value;
  if (!name.trim() || !father.trim() || !password) return message('m-login', 'Fill in all fields.');
  if (!nameOk(name) || !nameOk(father)) return message('m-login', 'Invalid student name or password.');

  $('b-login').disabled = true;
  try {
    const result = await api('/api/login', { name, father, password });
    $('demo').textContent = result.demoMessage;
    $('o-code').value = '';
    show('otp');
  } catch (error) {
    if (error.data && error.data.lockSeconds) {
      showLock(error.data.lockSeconds);
    } else {
      message('m-login', error.message);
      $('l-pass').value = '';
    }
  } finally {
    if (!lockTimer) $('b-login').disabled = false;
  }
};

$('b-otp').onclick = async () => {
  $('b-otp').disabled = true;
  try {
    const result = await api('/api/verify', { code: $('o-code').value });
    $('l-pass').value = '';
    render(result);
  } catch (error) {
    if (error.data && error.data.resetLogin) {
      show('login');
      message('m-login', error.message);
    } else {
      message('m-otp', error.message);
    }
  } finally {
    $('b-otp').disabled = false;
  }
};

['click', 'keydown', 'touchstart', 'mousemove'].forEach(eventName => {
  addEventListener(eventName, () => {
    if ($('dash').classList.contains('hide')) return;
    bumpIdleTimer();
    if (Date.now() - lastActivitySent < 30_000) return;
    lastActivitySent = Date.now();
    api('/api/activity', {}).then(result => {
      if (!result.authenticated) endSession('You were signed out due to inactivity.');
    }).catch(error => {
      $('d-sess').textContent = error.message;
    });
  }, { passive: true });
});

$('logout').onclick = () => {
  endSession('You have been logged out safely.');
};

$('b-audit-refresh').onclick = loadAuditLogs;

api('/api/session').then(render).catch(error => {
  $('auth').classList.remove('hide');
  $('dash').classList.add('hide');
  message('m-login', error.message);
});
})();
