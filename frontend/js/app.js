const $ = s => document.querySelector(s);
const TN = { Critical: 'r', Declined: 'r', Failed: 'r', Blocked: 'r', High: 'a', Degraded: 'a', Waiting: 'a', Escalated: 'a', Medium: 'b', Investigating: 'b', Open: 'b', Resolved: 'g', Approved: 'g', Running: 'g', Success: 'g', Low: 'n' };
const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const chip = s => `<span class="c t-${TN[s] || 'n'}">${esc(s)}</span>`, sh = u => esc(u || 'Unknown').slice(0, 8);
const I = d => `<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${d}"/></svg>`;
const NV = [['home', 'Home', 'M3 11l9-8 9 8v10h-6v-6H9v6H3z'], ['threats', 'Threats', 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z'], ['approvals', 'Approvals', 'M12 21a9 9 0 100-18 9 9 0 000 18zM8 12l3 3 5-6'], ['people', 'People', 'M16 20v-1a4 4 0 00-4-4H8a4 4 0 00-4 4v1M10 11a3.5 3.5 0 100-7 3.5 3.5 0 000 7zM20 20v-1a3 3 0 00-2-2.8'], ['activity', 'Activity', 'M12 21a9 9 0 100-18 9 9 0 000 18zM12 7v5l3 2'], ['setup', 'Setup', 'M4 7h10M18 7h2M4 17h2M10 17h10M14 10h4M12 7h.5v5h2.5M5 7h1.5M18 17h2M20 12h-4M8 17h2M8 7h2M14 10h4M12 17h2M14 10h4M8 10h2M15 12.5l2 2 3-4']];

let U = [], A = [], R = [], AU = [], AD = [], SV = [], currentProfile = null;
let role = 'User', S = { f: 'open', q: '', o: null };
const ro = () => !['Admin', 'Security Analyst'].includes(role);
const unas = () => A.filter(a => !a.acknowledged && !a.resolved);
const mine = () => [];
const F = [['open', 'Unresolved'], ['closed', 'Resolved']];
const formatTime = value => value ? new Date(value).toLocaleString() : 'Time not recorded';
const mapAlert = row => ({
    id: row.id,
    ti: row.threat_type || row.title || 'Security alert',
    u: row.user_id || '',
    sev: row.severity || 'Low',
    t: formatTime(row.timestamp),
    adm: row.acknowledged_by || 'Unassigned',
    st: row.resolved ? 'Resolved' : row.acknowledged ? 'Investigating' : 'Open',
    sc: row.metadata?.risk_score ?? row.metadata?.anomaly_score ?? '—',
    why: row.description ? [row.description] : (row.metadata?.anomalies || []),
    log: [],
    acknowledged: Boolean(row.acknowledged),
    resolved: Boolean(row.resolved)
});
async function loadConsoleData(uid) {
    const analyst = ['Admin', 'Security Analyst'].includes(role);
    const load = (name, ownOnly = false) => getFirebaseCollection(name, ownOnly ? { field: 'user_id', value: uid } : null);
    U = []; A = []; AU = []; AD = []; SV = [];
    const [alerts, threats, users, events, behavior, audit, settings] = await Promise.all([
        load('alerts', !analyst),
        analyst ? load('threats') : Promise.resolve([]),
        role === 'Admin' ? load('users') : Promise.resolve([{ ...currentProfile, id: uid }]),
        load('login_events', !analyst),
        analyst ? load('behaviour_logs') : Promise.resolve([]),
        role === 'Admin' ? load('audit_logs') : Promise.resolve([]),
        role === 'Admin' ? load('security_settings') : Promise.resolve([])
    ]);
    U = users;
    A = [...alerts, ...threats].map(mapAlert);
    AD = users.map(user => ({
        name: user.display_name || user.email || user.uid || user.id,
        role: user.role || 'User',
        status: user.status || 'unknown'
    }));
    AU = [
        ...audit.map(item => ({ actor: item.user_id || 'System', action: item.action || 'Audit event', at: item.timestamp || item.created_at, state: item.severity || 'Low' })),
        ...events.filter(item => item.anomaly_score > 0 || item.anomalies?.length).map(item => ({ actor: item.user_id || 'Account', action: (item.anomalies || []).join(', ') || 'Login anomaly', at: item.timestamp, state: item.severity || 'Medium' })),
        ...behavior.map(item => ({ actor: item.user_id || 'Account', action: item.event_type || item.description || 'Behavior event', at: item.timestamp, state: item.severity || 'Low' })),
        ...alerts.map(item => ({ actor: item.user_id || 'Account', action: item.threat_type || item.description || 'Security alert', at: item.timestamp, state: item.severity || 'Low' }))
    ].sort((a, b) => String(b.at || '').localeCompare(String(a.at || '')));
    SV = settings;
}
function tlist() {
    const q = S.q.toLowerCase(), resolved = S.f === 'closed';
    const rows = A.filter(a => a.resolved === resolved && (a.id + a.ti + a.u).toLowerCase().includes(q));
    return rows.length ? rows.map(a => `<button class="r" onclick="openA('${esc(a.id)}')"><span>${chip(a.sev)}</span><span class="t"><b>${esc(a.ti)}</b><small>${esc(a.id)}, account ${sh(a.u)}, detected ${esc(a.t)}</small></span><span>${chip(a.st)}<br><small>${esc(a.adm)}</small></span></button>`).join('') : '<p style="padding:24px;color:var(--mu)">No Firestore alerts match this filter.</p>'
}
const fl = () => $('#tl').innerHTML = tlist();
const P = {
    home() {
        const open = A.filter(a => !a.resolved).length, resolved = A.filter(a => a.resolved).length;
        return `<div class="ed"><div><h1 class="hero">Security overview</h1><p class="sub">Live records from your configured Firebase project.</p>
<div class="kp" aria-label="Threat totals"><a href="#threats" onclick="S.f='open'"><b>${open}</b><span>Unresolved alerts</span></a><a href="#threats" onclick="S.f='closed'"><b>${resolved}</b><span>Resolved alerts</span></a><a href="#people"><b>${U.length}</b><span>Visible profiles</span></a></div>
${unas().slice(0, 4).map(a => `<button class="at ${esc(a.sev)}" onclick="openA('${esc(a.id)}')"><span>${chip(a.sev)}</span><b>${esc(a.ti)}</b><small>Account ${sh(a.u)}, detected ${esc(a.t)}.</small><span class="go">Review alert</span></button>`).join('') || '<div class="card">No unresolved alerts are present in the records available to this account.</div>'}
</div><aside class="mg" aria-label="Signed-in profile"><div class="st"><div><b>${esc(currentProfile?.display_name || currentProfile?.email || 'User')}</b><span>${esc(role)}</span></div></div><p><small>Counts include only records this account is permitted to read.</small></p></aside></div>
<h2>Recent activity</h2><div class="l">${AU.slice(0, 5).map(a => `<div class="r s"><span class="t"><b>${esc(a.actor)}: ${esc(a.action)}</b><small>${esc(formatTime(a.at))}</small></span>${chip(a.state)}</div>`).join('') || '<p class="card">No activity records are available.</p>'}</div>`
    },
    threats() { return `<h1>Alerts</h1><p class="sub">Read-only alert and threat records from Firestore. Updates are managed through the authenticated backend API.</p><div class="tb"><input type="search" placeholder="Search by ID, type or account" oninput="S.q=this.value;fl()" aria-label="Search alerts"><div class="ch" role="group" aria-label="Filter alerts">${F.map(f => `<button class="${S.f == f[0] ? 'on' : ''}" aria-pressed="${S.f == f[0]}" onclick="S.f='${f[0]}';S.q='';render()">${f[1]}</button>`).join('')}</div></div><div class="l" id="tl">${tlist()}</div>` },
    approvals() { return `<h1>Approvals</h1><p class="sub">Approval requests are not implemented in the backend yet, so there are no live approval records or actions to show.</p><div class="card">No approval-request collection or API endpoint is currently configured.</div>` },
    people() { return `<h1>People</h1><p class="sub">Profiles visible under the current Firestore security rules.</p><div class="l">${AD.map(user => `<div class="r s"><span class="t"><b>${esc(user.name)}</b><small>${esc(user.role)}</small></span>${chip(user.status)}</div>`).join('') || '<p class="card">No user profiles are available to this account.</p>'}</div>` },
    activity() { return `<h1>Activity</h1><p class="sub">Recent records available to the signed-in account.</p><div class="l">${AU.map(a => `<div class="r s"><span class="t"><b>${esc(a.actor)}: ${esc(a.action)}</b><small>${esc(formatTime(a.at))}</small></span>${chip(a.state)}</div>`).join('') || '<p class="card">No activity records are available.</p>'}</div>` },
    setup() {
        return `<h1>Setup</h1><p class="sub">Firestore security settings visible to your account. Configuration changes must be made through a trusted backend.</p><div class="l">${SV.map(setting => `<div class="r s"><span class="t"><b>${esc(setting.id || setting.name || 'Setting')}</b><small>${esc(JSON.stringify(setting))}</small></span></div>`).join('') || '<p class="card">No security settings are configured or available to this account.</p>'}</div>`
    }
};
function panel() {
    const a = A.find(x => x.id == S.o), p = $('#pn'); p.hidden = $('#sc').hidden = !a; if (!a) return;
    p.innerHTML = `<button class="x" id="cl" onclick="closeP()" aria-label="Close">×</button><div>${chip(a.sev)} ${chip(a.st)}</div><h1 style="margin-top:12px;font-size:24px">${esc(a.ti)}</h1><small>${esc(a.id)}, account ${sh(a.u)}, ${esc(a.adm)}</small>
<h2>Details</h2><p>${a.why.map(esc).join('<br>') || 'No description was included in this Firestore record.'}</p><p><small>This view is read-only; any state changes must use the backend alert API.</small></p>`; $('#cl').focus()
}
function openA(id) { S.o = id; panel() } function closeP() { S.o = null; panel() }
addEventListener('keydown', e => { if (e.key == 'Escape' && S.o) closeP() });
/* scroll reveal + count-up for the dashboard */
function reveal() {
    if (matchMedia('(prefers-reduced-motion:reduce)').matches || !('IntersectionObserver' in window)) return;
    const io = new IntersectionObserver(es => es.forEach(e => { if (!e.isIntersecting) return; io.unobserve(e.target); e.target.classList.add('in'); const b = e.target.querySelector('b[data-n]'); if (b) { const n = +b.dataset.n; if (n > 0) { let i = 0; const s = setInterval(() => { b.textContent = ++i; if (i >= n) clearInterval(s) }, Math.max(60, 600 / n)) } } }), { threshold: .15 });
    document.querySelectorAll('#v .kp a,#v .at,#v .ed~h2,#v .ed~.card,#v .ed~.l').forEach((el, i) => { el.style.animation = 'none'; el.classList.add('rv'); el.style.transitionDelay = (i % 3) * 90 + 'ms'; const b = el.querySelector('b[data-n]'); if (b) b.textContent = 0; io.observe(el) })
}
function render() {
    const h = location.hash.slice(1), v = P[h] ? h : 'home'; $('#v').innerHTML = P[v](); if (v == 'home') reveal(); document.querySelectorAll('.n').forEach(n => { const on = n.dataset.k == v; n.classList.toggle('on', on); on ? n.setAttribute('aria-current', 'page') : n.removeAttribute('aria-current') });
    [['threats', unas().length], ['approvals', mine().length]].forEach(x => { const e = $('#b-' + x[0]); e.textContent = x[1]; e.hidden = !x[1] })
}
addEventListener('hashchange', () => { closeP(); render(); scrollTo(0, 0) });
function mkNav() { $('#nav').innerHTML = `<div class="logo">${I('M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z')}<b>SecureID Shield</b></div>` + NV.map(n => `<a class="n" data-k="${n[0]}" href="#${n[0]}">${I(n[2])}<span>${n[1]}</span><em class="bd" id="b-${n[0]}" hidden></em></a>`).join('') + `<div class="me"><b>${esc(currentProfile?.display_name || currentProfile?.email || 'Signed-in user')}</b><small>${esc(role)}</small><button onclick="logout()">Sign out</button></div>` }
function auth(s) {
    $('#app').hidden = true; closeP(); const a = $('#au'); a.hidden = false; const L = `<div class="logo">${I('M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z')}<b>SecureID Shield</b></div>`;
    a.innerHTML = `<form class="card" onsubmit="return login(event)">${L}<h1 style="font-size:24px">Sign in</h1><p class="sub" style="margin-bottom:20px">Use your SecureID Shield account.</p><label>Email<input id="em" type="email" autocomplete="username" required></label><label>Password<input id="pw" type="password" autocomplete="current-password" required></label><p class="err" id="loginError" role="alert"></p><button class="p" id="loginSubmit" style="width:100%">Continue</button><p class="hint">Sign in with an account enabled in Firebase Authentication.</p></form>`;
    const f = $('#pw'); f && f.focus()
}
let activeUid = null;
function displayLoginError(message) {
    auth('login');
    $('#loginError').textContent = message;
}
function firebaseErrorMessage(error) {
    const messages = {
        'auth/invalid-email': 'Enter a valid email address.',
        'auth/operation-not-allowed': 'Email/password sign-in is disabled in Firebase Console.',
        'auth/user-disabled': 'This account has been disabled. Contact an administrator.',
        'auth/user-not-found': 'No Firebase Authentication account was found for that email.',
        'auth/wrong-password': 'The email or password is incorrect.',
        'auth/invalid-credential': 'The email or password is incorrect.',
        'auth/too-many-requests': 'Too many sign-in attempts. Try again later.',
        'auth/network-request-failed': 'Could not reach Firebase. Check your connection and extension network policy.'
    };
    return messages[error.code] || error.message || 'Firebase sign-in failed.';
}
async function activateUser(user) {
    if (activeUid === user.uid) return;
    activeUid = user.uid;
    let profile;
    try {
        profile = await getFirebaseUserProfile(user.uid);
    } catch (error) {
        console.error('Could not load the Firebase user profile:', error);
        role = 'Auditor';
        $('#au').hidden = true;
        $('#app').hidden = false;
        mkNav();
        render();
        toast('Profile lookup failed. Read-only access is enabled.');
        return;
    }
    if (profile && profile.status !== 'active') {
        activeUid = null;
        await signOutUser();
        displayLoginError('This account is not active. Contact an administrator.');
        return;
    }
    if (!profile) {
        activeUid = null;
        await signOutUser();
        displayLoginError(`No Firestore profile exists at users/${user.uid}. Create it as described in FIREBASE_SETUP.md, then sign in again.`);
        return;
    }
    currentProfile = profile;
    role = ['Admin', 'Security Analyst', 'User'].includes(profile.role) ? profile.role : 'User';
    try {
        await loadConsoleData(user.uid);
    } catch (error) {
        console.error('Could not load Firebase console data:', error);
        activeUid = null;
        await signOutUser();
        displayLoginError(`Could not load Firestore data: ${error.message}`);
        return;
    }
    $('#au').hidden = true;
    $('#app').hidden = false;
    mkNav();
    location.hash = 'home';
    render();
}
async function login(e) {
    e.preventDefault();
    const error = $('#loginError'), button = $('#loginSubmit');
    error.textContent = '';
    button.disabled = true;
    try {
        await signInAndGetToken($('#em').value.trim(), $('#pw').value);
        const user = getCurrentFirebaseUser();
        if (!user) throw new Error('Firebase sign-in completed without an authenticated user.');
        await activateUser(user);
    } catch (err) {
        console.error('Firebase sign-in failed:', err);
        error.textContent = firebaseErrorMessage(err);
    } finally {
        if (button.isConnected) button.disabled = false;
    }
    return false;
}
async function logout() {
    try {
        await signOutUser();
        activeUid = null;
        auth('login');
    } catch (error) {
        console.error('Firebase sign-out failed:', error);
        toast(firebaseErrorMessage(error));
    }
}
function startFirebaseAuth() {
    auth('login');
    try {
        onFirebaseAuthStateChanged(user => {
            if (!user) {
                activeUid = null;
                auth('login');
                return;
            }
            activateUser(user).catch(error => {
                activeUid = null;
                console.error('Could not activate the Firebase user:', error);
                displayLoginError(firebaseErrorMessage(error));
            });
        }, error => {
            console.error('Firebase authentication state failed:', error);
            displayLoginError(firebaseErrorMessage(error));
        });
    } catch (error) {
        displayLoginError(firebaseErrorMessage(error));
    }
}
startFirebaseAuth();
