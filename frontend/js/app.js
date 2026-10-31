const $ = s => document.querySelector(s);
const TN = { Critical: 'r', Declined: 'r', Failed: 'r', Blocked: 'r', High: 'a', Degraded: 'a', Waiting: 'a', Escalated: 'a', Medium: 'b', Investigating: 'b', Open: 'b', Resolved: 'g', Approved: 'g', Running: 'g', Success: 'g', Low: 'n' };
const chip = s => `<span class="c t-${TN[s] || 'n'}">${s}</span>`, sh = u => u.slice(0, 8);
const I = d => `<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${d}"/></svg>`;
const NV = [['home', 'Home', 'M3 11l9-8 9 8v10h-6v-6H9v6H3z'], ['threats', 'Threats', 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z'], ['approvals', 'Approvals', 'M12 21a9 9 0 100-18 9 9 0 000 18zM8 12l3 3 5-6'], ['people', 'People', 'M16 20v-1a4 4 0 00-4-4H8a4 4 0 00-4 4v1M10 11a3.5 3.5 0 100-7 3.5 3.5 0 000 7zM20 20v-1a3 3 0 00-2-2.8'], ['activity', 'Activity', 'M12 21a9 9 0 100-18 9 9 0 000 18zM12 7v5l3 2'], ['setup', 'Setup', 'M4 7h10M18 7h2M4 17h2M10 17h10M14 10h4M12 7h.5v5h2.5M5 7h1.5M18 17h2M20 12h-4M8 17h2M8 7h2M14 10h4M12 17h2M14 10h4M8 10h2M15 12.5l2 2 3-4']];

const U = ['USR-7F3A9C21', 'USR-91C2B07E', 'USR-33AB5D18', 'USR-C04E7712', 'USR-5D19FA63', 'USR-A8821B9C'];
const A = [['AL-2041', 'Fake “Commander” message asking for a password', U[0], 'Critical', '09:12', 'Unassigned', 'Open', 95, ['The sender name says Commander, but the domain is a lookalike (gov-in.co)', 'The message urges the person to enter credentials right away', 'The link’s domain was registered 2 days ago']],
['AL-2040', 'Sign-in from a new country', U[1], 'High', '08:47', 'M. Iyer', 'Investigating', 81, ['Sign-in at 03:12 from a country never used before', 'New device', '4 failed attempts before it worked']],
['AL-2039', 'Unusual mass file download', U[2], 'High', '08:20', 'Unassigned', 'Open', 76, ['212 files downloaded in 5 minutes', 'Files are outside this person’s role']],
['AL-2038', 'Impossible travel between sessions', U[3], 'Medium', '07:55', 'S. Khan', 'Escalated', 58, ['Two sessions too far apart to be the same person']],
['AL-2037', 'Repeated credential check failures', U[4], 'Medium', '07:30', 'M. Iyer', 'Investigating', 52, ['Several failed credential proofs in a row']],
['AL-2036', 'Reported link was a newsletter', U[5], 'Low', '06:58', 'A. Rao', 'Resolved', 31, ['The link is a known harmless newsletter']],
['AL-2035', 'Known user signing in while travelling', U[0], 'Low', '06:10', 'S. Khan', 'Resolved', 28, ['Travel is normal for this person and the one-time code passed']]].map(a => ({ id: a[0], ti: a[1], u: a[2], sev: a[3], t: a[4], adm: a[5], st: a[6], sc: a[7], why: a[8], log: ['Event detected', 'Analysis completed', 'Alert created'] }));
A[1].bl = A[3].bl = 1; const R = [{ id: 'IR-311', u: U[0], by: 'Meera Iyer', why: 'Confirmed credential theft. We need the account owner to start recovery.', inc: 'AL-2041', ap: [{ n: 'Sana Khan', d: 'Approved' }, { n: 'Arjun Rao', d: 'Pending' }, { n: 'Leo Dsouza', d: 'Pending' }] },
{ id: 'IR-309', u: U[2], by: 'Sana Khan', why: 'Review of suspected insider data theft.', inc: 'AL-2039', ap: [{ n: 'Arjun Rao', d: 'Approved' }, { n: 'Leo Dsouza', d: 'Rejected' }, { n: 'Priya Nair', d: 'Pending' }] }];
const rs = r => r.ap.some(a => a.d == 'Rejected') ? 'Declined' : r.ap.every(a => a.d == 'Approved') ? 'Approved' : 'Waiting';
const AU = [['S. Khan', 'approved IR-311', '10:02', 'Success'], ['M. Iyer', 'created request IR-311', '09:40', 'Success'], ['S. Khan', 'escalated AL-2038', '09:15', 'Success'], ['Unknown', 'failed sign-in attempt', '08:59', 'Failed'], ['L. Dsouza', 'declined IR-309', 'Yesterday', 'Success']];
const AD = [['Arjun Rao', 'Identity approver', '09:58'], ['Meera Iyer', 'Security admin', '09:40'], ['Sana Khan', 'Identity approver', '09:10'], ['Leo Dsouza', 'Identity approver', 'Yesterday'], ['Priya Nair', 'Read-only auditor', 'Yesterday']];
const SV = [['Sign-in service', 'Running', '12 ms'], ['Database', 'Running', '28 ms'], ['Threat monitoring', 'Running', 'last event 4 s ago'], ['Notifications', 'Degraded', 'delayed 3 min']];
let role = 'Approver', S = { f: 'todo', q: '', o: null };
const ro = () => role == 'Auditor', unas = () => A.filter(a => a.adm == 'Unassigned' && a.st != 'Resolved'), mine = () => ro() ? [] : R.filter(r => rs(r) == 'Waiting' && r.ap.some(a => a.n == 'Arjun Rao' && a.d == 'Pending')), cnt = r => r.ap.filter(a => a.d == 'Approved').length;
const F = [['todo', 'Needs action'], ['mine', 'Assigned to me'], ['open', 'All open'], ['closed', 'Closed'], ['blocked', 'Blocked']];
function tlist() {
    const q = S.q.toLowerCase(), f = { todo: a => a.adm == 'Unassigned' && a.st != 'Resolved', mine: a => a.adm == 'A. Rao' && a.st != 'Resolved', open: a => a.st != 'Resolved', closed: a => a.st == 'Resolved', blocked: a => a.bl }[S.f];
    const rows = A.filter(a => f(a) && (a.id + a.ti + a.u).toLowerCase().includes(q));
    return rows.length ? rows.map(a => `<button class="r" onclick="openA('${a.id}')"><span>${chip(a.sev)}</span><span class="t"><b>${a.ti}</b><small>${a.id}, account ${sh(a.u)}, detected ${a.t}</small></span><span>${a.adm == 'Unassigned' ? chip('Open') : chip(a.st)}<br><small>${a.adm}</small></span></button>`).join('') : '<p style="padding:24px;color:var(--mu)">No threats match. Try a different filter.</p>'
}
const fl = () => $('#tl').innerHTML = tlist();
const P = {
    home() {
        const t = unas(), m = mine(), n = t.length + m.length, op = A.filter(a => a.st != 'Resolved').length, bk = A.filter(a => a.bl).length, rsv = A.filter(a => a.st == 'Resolved').length;
        return `<div class="ed"><div><h1 class="hero">Good morning, Arjun.</h1><p class="sub">${n ? `${n} thing${n > 1 ? 's' : ''} need${n > 1 ? '' : 's'} you right now.` : 'Nothing needs you right now.'}</p>
<div class="kp" aria-label="Threat totals"><a href="#threats" onclick="S.f='open'"><b data-n="${op}">${op}</b><span>Unresolved</span><small>Still open</small></a><a href="#threats" onclick="S.f='blocked'"><b data-n="${bk}">${bk}</b><span>Blocked</span><small>Sessions stopped</small></a><a href="#threats" onclick="S.f='closed'"><b data-n="${rsv}">${rsv}</b><span>Resolved</span><small>Cases closed</small></a></div>${t.map(a => `<button class="at ${a.sev}" onclick="openA('${a.id}')"><span>${chip(a.sev)}</span><b>${a.ti}</b><small>Account ${sh(a.u)}, detected ${a.t}. Nobody is handling this yet.</small><span class="go">Review threat</span></button>`).join('')}
${m.map(r => `<button class="at w" onclick="location.hash='approvals'"><span>${chip('Waiting')}</span><b>Request ${r.id} needs your decision</b><small>${r.by} wants to reveal account ${sh(r.u)}. ${cnt(r)} of 3 admins have approved.</small><span class="go">Open request</span></button>`).join('')}
${n ? '' : '<div class="card">You’re all caught up. New threats will appear here.</div>'}
</div><aside class="mg" aria-label="At a glance"><div class="st"><div><b>1,284</b><span>protected accounts</span></div></div><p><small>A note: threats marked Open have no one on them yet.</small></p></aside></div>
<h2>Quick check</h2><div class="card"><h3>Got a suspicious link or message?</h3><small>Paste it in and get a plain-language verdict.</small><div class="acts"><button class="p" onclick="scanner()">Check a link or message</button></div></div>
<h2>Latest activity</h2><div class="l">${AU.slice(0, 4).map(a => `<div class="r s"><span class="t"><b>${a[0]} ${a[1]}</b><small>${a[2]}</small></span>${chip(a[3])}</div>`).join('')}</div><p><small>${chip('Degraded')} Notifications are running about 3 minutes late. All other systems are fine.</small></p>`
    },
    threats() { return `<h1>Threats</h1><p class="sub">Select a threat to see why it was flagged and what you can do.</p><div class="tb"><input type="search" placeholder="Search by ID, type or account" oninput="S.q=this.value;fl()" aria-label="Search threats"><div class="ch" role="group" aria-label="Filter threats">${F.map(f => `<button class="${S.f == f[0] ? 'on' : ''}" aria-pressed="${S.f == f[0]}" onclick="S.f='${f[0]}';S.q='';render()">${f[1]}</button>`).join('')}</div></div><div class="l" id="tl">${tlist()}</div>` },
    approvals() {
        return `<h1>Approvals</h1><p class="sub">Seeing a real identity takes approval from all 3 admins. One decline stops the request, and you can’t approve your own.</p>` + R.map(r => {
            const s = rs(r), me = !ro() && s == 'Waiting' && r.ap.some(a => a.n == 'Arjun Rao' && a.d == 'Pending'), ix = r.ap.findIndex(a => a.n == 'Arjun Rao');
            return `<div class="card"><div style="display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap"><h3>Reveal account ${sh(r.u)}</h3>${chip(s)}</div><small>${r.id}, asked by ${r.by}, linked to ${r.inc}</small><p>${r.why}</p><div class="stp">${r.ap.map(a => `<div><b>${a.n}</b>${chip(a.d == 'Pending' ? 'Waiting' : a.d)}</div>`).join('')}</div>${me ? `<div class="acts"><button class="p" onclick="decide('${r.id}',${ix},'Approved')">Approve request</button><button class="dn" onclick="decide('${r.id}',${ix},'Rejected')">Decline request</button></div>` : s == 'Approved' ? '<small>All three approved. The secure backend handles the reveal. Nothing is disclosed in this demo.</small>' : ''}</div>`
        }).join('')
    },
    people() { const D = ['Windows', 'iPhone', 'Linux', 'Mac']; return `<h1>People</h1><p class="sub">Accounts are shown by code name. Real identities stay hidden unless three admins approve.</p><div class="l">${U.slice(0, 4).map((u, i) => `<div class="r s"><span class="t"><b>Account ${sh(u)}</b><small>${D[i]}, signed in ${i + 1}h ago</small></span><button class="dn" ${ro() ? 'disabled' : ''} onclick="ask('Sign this device out?','The person will have to sign in again. This is saved to the activity log.',()=>{AU.unshift(['A. Rao','signed out ${sh(u)}','now','Success']);toast('Device signed out')},1)">Sign out device</button></div>`).join('')}</div>` },
    activity() { return `<h1>Activity</h1><p class="sub">Everything admins have done, newest first.</p><div class="l">${AU.map(a => `<div class="r s"><span class="t"><b>${a[0]} ${a[1]}</b><small>${a[2]}</small></span>${chip(a[3])}</div>`).join('')}</div>` },
    setup() {
        return `<h1>Setup</h1><p class="sub">Detection rules, your team and system status.</p>
<div class="card"><h3>Detection</h3><small>Changes apply to new events only.</small><div style="margin-top:14px"><label>Flag as high risk at a score of<input id="c1" type="number" min="0" max="100" value="70" ${ro() ? 'disabled' : ''}></label><label>Sign out after this many idle minutes<input id="c2" type="number" min="1" value="15" ${ro() ? 'disabled' : ''}></label></div><button class="p" ${ro() ? 'disabled' : ''} onclick="const v=+$('#c1').value;if(!(v>=0&&v<=100))return toast('Enter a score from 0 to 100');ask('Save detection settings?','New rules apply to future events.',()=>toast('Settings saved'))">Save changes</button>${ro() ? '<p><small>Your role is read-only, so these are locked.</small></p>' : ''}</div>
<h2>Admin team</h2><div class="l">${AD.map(a => `<div class="r s"><span class="t"><b>${a[0]}</b><small>${a[1]}</small></span><small>last seen ${a[2]}</small></div>`).join('')}</div>
<h2>System status</h2><div class="l">${SV.map(s => `<div class="r s"><span class="t"><b>${s[0]}</b><small>${s[2]}</small></span>${chip(s[1])}</div>`).join('')}</div>
<p><small>This is a demo. Data is made up and actions are simulated in your browser.</small></p>`}
};
const AC = [['Take this case', 'You’ll be listed as the investigator.', a => { a.adm = 'A. Rao'; a.st = 'Investigating' }], ['Escalate', 'Senior admins will be notified.', a => { a.st = 'Escalated' }], ['Block session', 'The account holder is signed out right away.', a => { a.bl = 1 }, 1], ['Mark as not a threat', 'The case closes as a false alarm.', a => { a.st = 'Resolved' }], ['Mark resolved', 'The case closes.', a => { a.st = 'Resolved' }]];
function panel() {
    const a = A.find(x => x.id == S.o), p = $('#pn'); p.hidden = $('#sc').hidden = !a; if (!a) return;
    const b = (i, c) => `<button class="${c || ''}" onclick="act('${a.id}',${i})">${AC[i][0]}</button>`, done = a.st == 'Resolved';
    p.innerHTML = `<button class="x" id="cl" onclick="closeP()" aria-label="Close">×</button><div>${chip(a.sev)} ${chip(a.st)} ${a.bl ? chip('Blocked') : ''}</div><h1 style="margin-top:12px;font-size:24px">${a.ti}</h1><small>${a.id}, account ${a.u}, risk score ${a.sc} of 100, ${a.adm == 'Unassigned' ? 'not assigned yet' : 'assigned to ' + a.adm}</small>
<div class="acts">${ro() ? '<small>Read-only role: you can look but not change.</small>' : done ? '<small>This case is closed.</small>' : (a.adm == 'Unassigned' ? b(0, 'p') : b(4, 'p')) + (a.st != 'Escalated' ? b(1) : '') + b(3) + (a.bl ? '' : b(2, 'dn'))}</div>
<h2>Why it was flagged</h2><ul>${a.why.map(w => `<li>${w}</li>`).join('')}</ul><h2>What happened</h2><div class="tl">${a.log.map(l => `<div>${l}</div>`).join('')}</div>
<p><small>The person’s real identity is hidden. To see it, ask for approval under Approvals.</small></p>`; $('#cl').focus()
}
function openA(id) { S.o = id; panel() } function closeP() { S.o = null; panel() }
addEventListener('keydown', e => { if (e.key == 'Escape' && S.o) closeP() });
function act(id, i) { const a = A.find(x => x.id == id), c = AC[i]; ask(c[0] + '?', c[1] + ' This is saved to the activity log.', () => { c[2](a); a.log.push(c[0] + ' by A. Rao'); AU.unshift(['A. Rao', c[0].toLowerCase() + ' ' + id, 'now', 'Success']); toast(c[0] + ': done'); render(); panel() }, c[3]) }
function decide(id, i, d) { ask(d == 'Approved' ? 'Approve this request?' : 'Decline this request?', 'Your decision is final and saved to the activity log.', () => { const r = R.find(x => x.id == id); r.ap[i].d = d; AU.unshift(['A. Rao', (d == 'Approved' ? 'approved ' : 'declined ') + id, 'now', 'Success']); toast(d == 'Approved' ? 'Request approved' : 'Request declined'); render() }, d == 'Rejected') }
function scanner() { const d = $('#dg'); d.innerHTML = `<h2>Check a link or message</h2><p><small>Paste anything that looks suspicious.</small></p><textarea id="si" rows="4" aria-label="Link or message"></textarea><div id="sr" style="margin:12px 0"></div><div class="acts" style="justify-content:flex-end"><button onclick="dg.close()">Close</button><button class="p" onclick="scan()">Check</button></div>`; d.showModal() }
function scan() {
    const t = $('#si').value.trim(); if (!t) return $('#sr').innerHTML = '<span class="err">Paste a link or message first.</span>'; const f = []; if (/@|\d{3,}|-in\.|login|verify|urgent|password/i.test(t)) f.push('Uses wording or a web address often seen in phishing'); if (/^http:/i.test(t)) f.push('Doesn’t use a secure (HTTPS) connection');
    $('#sr').innerHTML = f.length ? `${chip('High')} <b>Looks suspicious</b><ul>${f.map(x => `<li>${x}</li>`).join('')}</ul>` : `${chip('Medium')} <b>Nothing known found</b><br><small>That doesn’t prove it’s safe.</small>`
}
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
function mkNav() { $('#nav').innerHTML = `<div class="logo">${I('M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z')}<b>SecureID Shield</b></div>` + NV.map(n => `<a class="n" data-k="${n[0]}" href="#${n[0]}">${I(n[2])}<span>${n[1]}</span><em class="bd" id="b-${n[0]}" hidden></em></a>`).join('') + `<div class="me"><b>${role == 'Auditor' ? 'Read-only user' : 'Identity approver'}</b><small>${role == 'Auditor' ? 'Read-only access' : 'Identity approver'}</small><button onclick="logout()">Sign out</button></div>` }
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
    role = profile && ['Admin', 'Security Analyst'].includes(profile.role) ? 'Approver' : 'Auditor';
    $('#au').hidden = true;
    $('#app').hidden = false;
    mkNav();
    location.hash = 'home';
    render();
    if (!profile) toast('No Firestore profile found. Read-only access is enabled.');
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
