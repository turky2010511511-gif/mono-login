const $ = (id) => document.getElementById(id);
let mode = 'login';
let consentAccepted = false;
const CONSENT_VERSION = '2026-12-16-v1';
const consentCheckbox = $('consent-checkbox');
const consentAccept = $('consent-accept');
consentCheckbox.addEventListener('change', () => { consentAccept.disabled = !consentCheckbox.checked; });
consentAccept.addEventListener('click', () => {
  if (!consentCheckbox.checked) return;
  consentAccepted = true;
  $('consent-gate').classList.add('hidden');
  $('app-shell').setAttribute('aria-hidden', 'false');
});
$('consent-decline').addEventListener('click', () => {
  $('consent-message').textContent = 'You cannot register or log in without accepting this notice. You may close this page now.';
  $('auth-form').classList.add('hidden');
});
const authForm = $('auth-form');
function setMessage(id, text, kind = '') { const el = $(id); el.textContent = text; el.className = `message ${kind}`; }
function setMode(next) {
  mode = next;
  $('login-tab').classList.toggle('active', mode === 'login'); $('register-tab').classList.toggle('active', mode === 'register');
  $('login-tab').setAttribute('aria-selected', String(mode === 'login')); $('register-tab').setAttribute('aria-selected', String(mode === 'register'));
  $('heading').textContent = mode === 'login' ? 'مرحباً بعودتك' : 'أنشئ حسابك';
  $('submit').innerHTML = mode === 'login' ? 'دخول إلى حسابي <span aria-hidden="true">←</span>' : 'إنشاء الحساب <span aria-hidden="true">←</span>';
  $('password').autocomplete = mode === 'login' ? 'current-password' : 'new-password'; setMessage('message', '');
}
$('login-tab').addEventListener('click', () => setMode('login'));
$('register-tab').addEventListener('click', () => setMode('register'));
authForm.addEventListener('submit', async (event) => {
  event.preventDefault(); const button = $('submit'); button.disabled = true; setMessage('message', 'جارٍ المعالجة…');
  try {
    const response = await fetch(`/api/${mode}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: $('username').value, password: $('password').value, consentAccepted, consentVersion: CONSENT_VERSION }) });
    const result = await response.json(); if (!response.ok) throw new Error(result.error || 'تعذر إكمال العملية.');
    $('password').value = ''; setMessage('message', mode === 'login' ? 'تم تسجيل الدخول بنجاح.' : 'تم إنشاء الحساب وتسجيل الدخول.', 'success');
  } catch (error) { setMessage('message', error.message, 'error'); }
  finally { button.disabled = false; }
});
$('show-admin').addEventListener('click', () => $('admin-form').classList.toggle('hidden'));
$('admin-form').addEventListener('submit', async (event) => {
  event.preventDefault(); setMessage('admin-message', 'جارٍ التحقق…');
  try {
    const response = await fetch('/api/admin/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: $('admin-password').value }) });
    const result = await response.json(); if (!response.ok) throw new Error(result.error || 'تعذر الدخول.');
    $('admin-password').value = ''; $('dashboard').classList.remove('hidden'); await loadUsers();
  } catch (error) { setMessage('admin-message', error.message, 'error'); }
});
async function loadUsers() {
  const response = await fetch('/api/admin/users'); const data = await response.json(); if (!response.ok) throw new Error(data.error || 'تعذر تحميل الحسابات.');
  const list = $('users-list'); list.replaceChildren();
  if (!data.users.length) { list.textContent = 'لا توجد حسابات حتى الآن.'; return; }
  for (const user of data.users) {
    const row = document.createElement('div'); row.className = 'user-row';
    const name = document.createElement('strong'); name.textContent = user.username;
    const date = document.createElement('span'); date.textContent = `آخر دخول: ${new Date(user.lastLoginAt).toLocaleString('ar')}`;
    const consent = document.createElement('small'); consent.className = 'consent-date'; consent.textContent = user.consentAcceptedAt ? `وافق على الشروط: ${new Date(user.consentAcceptedAt).toLocaleString('ar')}` : 'لم يسجل وقت الموافقة';
    row.append(name, date, consent); list.append(row);
  }
}
$('logout').addEventListener('click', async () => { await fetch('/api/logout', { method: 'POST' }); $('dashboard').classList.add('hidden'); $('admin-form').classList.remove('hidden'); setMessage('admin-message', 'تم تسجيل الخروج.'); });
