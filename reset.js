// בחירת סיסמה חדשה (שלב 11). הקישור במייל האיפוס מגיע לכאן מ-Supabase, וההתחברות הזמנית
// (recovery) נמצאת בסוף הכתובת: #access_token=...&refresh_token=...&type=recovery.
// אם הקישור פג תוקף: #error=...&error_code=otp_expired.
//
// הדף עובד מול מסד הפיתוח ומול הייצור. הפרויקט נקבע לפי הטוקן עצמו (השדה iss), והמפתחות כאן
// הם המפתחות הציבוריים (publishable) בלבד, אותם מפתחות שנמצאים בתוך האפליקציה.
// הטוקן נמחק מהכתובת מיד, ולא נשמר בדפדפן.
'use strict';

const PROJECTS = {
  // ייצור
  ucjdemdhfgbsjzvtantf: 'sb_publishable_OXw41Nm-KIJD_Wn42LRv6w_x-qkyKzg',
  // פיתוח (לבדיקות)
  vbdzyvunaravfmsardby: 'sb_publishable_d3wapWlccunnJV0tMfMozA_ABLjmNoT',
};

/** חייב להתאים להגדרה ב-Supabase ולאפליקציה (MIN_PASSWORD_LENGTH ב-src/lib/auth.ts). */
const MIN_PASSWORD_LENGTH = 8;

const TEXT = {
  missing: 'צריך להזין סיסמה.',
  differ: 'הסיסמאות לא זהות.',
  same: 'הסיסמה החדשה זהה לנוכחית.',
  pwned: 'הסיסמה הזאת הופיעה בדליפת מידע. כדאי לבחור סיסמה אחרת.',
  weak: 'הסיסמה חלשה מדי. כדאי לבחור סיסמה אחרת.',
  length: `הסיסמה צריכה להיות לפחות ${MIN_PASSWORD_LENGTH} תווים.`,
  offline: 'אין חיבור לאינטרנט. בדוק את החיבור ונסה שוב.',
  generic: 'משהו השתבש. נסה שוב.',
  busy: 'מעדכן…',
  submit: 'עדכן סיסמה',
};

const $ = (id) => document.getElementById(id);

function show(view) {
  for (const id of ['form-view', 'done-view', 'expired-view']) $(id).hidden = id !== view;
}

/** הפרמטרים מסוף הכתובת (ולפעמים מה-query), ומחיקה שלהם מהכתובת ומההיסטוריה. */
function readParams() {
  const params = new URLSearchParams(location.hash.replace(/^#/, ''));
  for (const [key, value] of new URLSearchParams(location.search)) if (!params.has(key)) params.set(key, value);
  if (location.hash || location.search) history.replaceState(null, '', location.pathname);
  return params;
}

/** הפרויקט שהטוקן שייך לו, מתוך iss: https://<ref>.supabase.co/auth/v1 */
function projectOf(accessToken) {
  try {
    const payload = accessToken.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    const claims = JSON.parse(atob(payload));
    const ref = new URL(claims.iss).hostname.split('.')[0];
    const key = PROJECTS[ref];
    return key && !key.startsWith('__') ? { url: `https://${ref}.supabase.co`, key } : null;
  } catch {
    return null;
  }
}

/** הודעה בעברית לתשובת שגיאה מ-Supabase Auth. null = הקישור כבר לא תקף. */
function errorMessage(status, body) {
  const code = body && (body.error_code || (typeof body.code === 'string' ? body.code : ''));
  if (status === 401 || status === 403 || code === 'bad_jwt' || code === 'session_not_found' || code === 'session_expired') {
    return null;
  }
  if (code === 'same_password') return TEXT.same;
  if (code === 'weak_password') {
    const reasons = (body.weak_password && body.weak_password.reasons) || [];
    if (reasons.includes('pwned')) return TEXT.pwned;
    if (reasons.includes('length')) return TEXT.length;
    return TEXT.weak;
  }
  return TEXT.generic;
}

function start() {
  const params = readParams();
  const accessToken = params.get('access_token');
  const project = accessToken ? projectOf(accessToken) : null;
  if (params.get('error') || params.get('type') !== 'recovery' || !project) {
    show('expired-view');
    return;
  }
  show('form-view');

  const form = $('form');
  const password = $('password');
  const confirm = $('confirm');
  const hint = $('password-hint');
  const confirmError = $('confirm-error');
  const formError = $('form-error');
  const submit = $('submit');

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    confirmError.textContent = '';
    formError.textContent = '';
    hint.classList.remove('alert');

    // אותן בדיקות כמו במסך שינוי הסיסמה באפליקציה.
    if (!password.value) {
      formError.textContent = TEXT.missing;
      return;
    }
    if (password.value.length < MIN_PASSWORD_LENGTH) {
      hint.classList.add('alert');
      return;
    }
    if (password.value !== confirm.value) {
      confirmError.textContent = TEXT.differ;
      return;
    }

    submit.disabled = true;
    submit.textContent = TEXT.busy;
    try {
      const headers = {
        apikey: project.key,
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
      };
      const res = await fetch(`${project.url}/auth/v1/user`, {
        method: 'PUT',
        headers,
        body: JSON.stringify({ password: password.value }),
      });
      if (res.ok) {
        // מסיימים את ההתחברות הזמנית של האיפוס. אם זה נכשל, היא פגה לבד תוך שעה.
        fetch(`${project.url}/auth/v1/logout?scope=local`, { method: 'POST', headers }).catch(() => {});
        password.value = '';
        confirm.value = '';
        show('done-view');
        return;
      }
      const body = await res.json().catch(() => null);
      const message = errorMessage(res.status, body);
      if (message === null) {
        show('expired-view');
        return;
      }
      if (message === TEXT.same) confirmError.textContent = message;
      else formError.textContent = message;
    } catch {
      formError.textContent = TEXT.offline;
    } finally {
      submit.disabled = false;
      submit.textContent = TEXT.submit;
    }
  });
}

start();
