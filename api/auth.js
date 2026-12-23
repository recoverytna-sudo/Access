const crypto = require('crypto');
const { google } = require('googleapis');

const MODULE_COLUMNS = [
  'KPI Calculation',
  'Unreconciled',
  'Matrix Portal',
  'MRC Calculator',
  'Links',
  'File Converter',
  'Duty Calendar',
  'Feedback'
];

const SESSION_TTL_SEC = 12 * 60 * 60; // 12 Hours
const YANGON_OFFSET_MS = 6.5 * 60 * 60 * 1000; // UTC+6:30
const LOG_SHEET_NAME = 'Login_Logs';

let logSheetReady = false;

function getYangonTimestamp() {
  const shifted = new Date(Date.now() + YANGON_OFFSET_MS);
  return shifted.toISOString().slice(0, 19).replace('T', ' ');
}

function getSessionSecret() {
  if (process.env.SESSION_SECRET) return process.env.SESSION_SECRET;
  const fallbackSeed = `${process.env.GOOGLE_PRIVATE_KEY || ''}|${process.env.GOOGLE_CLIENT_ID || ''}`;
  return crypto.createHash('sha256').update(fallbackSeed).digest('hex');
}

function createSessionToken(user) {
  const payload = {
    email: user.email,
    picture: user.picture || '',
    gName: user.name || '',
    exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SEC
  };
  const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', getSessionSecret()).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifySessionToken(token) {
  try {
    const parts = String(token || '').split('.');
    if (parts.length !== 2) return null;
    const [data, sig] = parts;
    const expected = crypto.createHmac('sha256', getSessionSecret()).update(data).digest('base64url');
    if (sig.length !== expected.length) return null;
    if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;

    const payload = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
    return {
      email: String(payload.email || '').toLowerCase().trim(),
      name: payload.gName || '',
      picture: payload.picture || ''
    };
  } catch (e) {
    return null;
  }
}

async function verifyGoogleIdToken(idToken) {
  const clientId = process.env.GOOGLE_CLIENT_ID;
  if (!clientId) throw new Error('GOOGLE_CLIENT_ID မထည့်ရသေးပါ။');

  try {
    const oauthClient = new google.auth.OAuth2(clientId);
    const ticket = await oauthClient.verifyIdToken({
      idToken,
      audience: clientId
    });
    const payload = ticket.getPayload();
    if (!payload || !payload.email_verified) return null;

    return {
      email: String(payload.email).toLowerCase().trim(),
      name: payload.name || '',
      picture: payload.picture || ''
    };
  } catch (e) {
    return null;
  }
}

// Read + Write scope (Login_Logs ရေးမှတ်နိုင်ရန် spreadsheets အပြည့်ပေးထားသည်)
function getSheetsClient() {
  const email = process.env.GOOGLE_SERVICE_ACCOUNT_EMAIL;
  const rawKey = process.env.GOOGLE_PRIVATE_KEY;
  if (!email || !rawKey) {
    throw new Error('Google Service Account Environment Variables မပြည့်စုံပါ။');
  }

  const auth = new google.auth.JWT({
    email,
    key: rawKey.replace(/\\n/g, '\n'),
    scopes: ['https://www.googleapis.com/auth/spreadsheets']
  });

  return google.sheets({ version: 'v4', auth });
}

function normalizeHeader(str) {
  return String(str || '').trim().toLowerCase();
}

function isAllowValue(val) {
  return String(val || '').trim().toLowerCase() === 'allow';
}

function isExplicitDeny(val) {
  const v = String(val || '').trim().toLowerCase();
  return ['deny', 'no', 'block', 'false', 'off', 'disallow', 'lock'].includes(v);
}

// Login_Logs Tab မရှိသေးပါက အလိုအလျောက် တည်ဆောက်ရန်
async function ensureLoginLogSheet(sheets, spreadsheetId) {
  if (logSheetReady) return;

  const meta = await sheets.spreadsheets.get({
    spreadsheetId,
    fields: 'sheets.properties.title'
  });

  const existing = (meta.data.sheets || []).map((s) => s.properties.title);
  if (!existing.includes(LOG_SHEET_NAME)) {
    try {
      await sheets.spreadsheets.batchUpdate({
        spreadsheetId,
        requestBody: {
          requests: [{ addSheet: { properties: { title: LOG_SHEET_NAME } } }]
        }
      });
      await sheets.spreadsheets.values.update({
        spreadsheetId,
        range: `${LOG_SHEET_NAME}!A1:H1`,
        valueInputOption: 'RAW',
        requestBody: {
          values: [[
            'Timestamp',
            'Gmail',
            'Google_Name',
            'Staff_Name',
            'Staff_ID',
            'Status',
            'Login_Type',
            'Device_Info'
          ]]
        }
      });
    } catch (e) {
      // Tab already created concurrently
    }
  }

  logSheetReady = true;
}

// ဝင်လာသမျှ Gmail များကို Login_Logs တွင် သိမ်းဆည်းခြင်း
async function recordLoginLog(sheets, spreadsheetId, entry) {
  try {
    await ensureLoginLogSheet(sheets, spreadsheetId);
    await sheets.spreadsheets.values.append({
      spreadsheetId,
      range: `${LOG_SHEET_NAME}!A:H`,
      valueInputOption: 'RAW',
      insertDataOption: 'INSERT_ROWS',
      requestBody: {
        values: [[
          getYangonTimestamp(),
          entry.email || '',
          entry.googleName || '',
          entry.staffName || '-',
          entry.staffId || '-',
          entry.status || '',
          entry.loginType || 'Google Sign-In',
          entry.deviceInfo || ''
        ]]
      }
    });
  } catch (err) {
    // Log ရေးမရလည်း Portal Login မရပ်သွားအောင် Error ကို Console မှာသာ မှတ်မည်
    console.error('Login Log Write Warning:', err.message);
  }
}

async function lookupStaffAccess(sheets, spreadsheetId, email) {
  const sheetName = process.env.SHEET_NAME || 'Sheet1';

  const res = await sheets.spreadsheets.values.get({
    spreadsheetId,
    range: `${sheetName}!A1:Z2000`
  });

  const rows = res.data.values || [];
  if (rows.length < 2) {
    return { found: false, allowed: false, staff: null, modules: {} };
  }

  const headerMap = {};
  rows[0].forEach((h, idx) => {
    const key = normalizeHeader(h);
    if (key) headerMap[key] = idx;
  });

  const gmailIdx = headerMap['gmail'] !== undefined ? headerMap['gmail'] : 0;
  const nameIdx = headerMap['name'] !== undefined ? headerMap['name'] : 1;
  const idIdx = headerMap['id'] !== undefined ? headerMap['id'] : 2;
  const portalIdx = headerMap['finance ops portal'] !== undefined ? headerMap['finance ops portal'] : 3;

  const targetEmail = email.toLowerCase().trim();

  for (let i = 1; i < rows.length; i++) {
    const r = rows[i] || [];
    const rowEmail = String(r[gmailIdx] || '').toLowerCase().trim();
    if (rowEmail === targetEmail) {
      const portalAllowed = isAllowValue(r[portalIdx]);

      const rawModules = {};
      let hasAnyAllowInModules = false;

      MODULE_COLUMNS.forEach((modName) => {
        const idx = headerMap[normalizeHeader(modName)];
        const cellVal = idx !== undefined ? String(r[idx] || '').trim() : '';
        rawModules[modName] = cellVal;
        if (isAllowValue(cellVal)) hasAnyAllowInModules = true;
      });

      const modules = {};
      MODULE_COLUMNS.forEach((modName) => {
        const val = rawModules[modName];
        if (hasAnyAllowInModules) {
          modules[modName] = isAllowValue(val);
        } else {
          modules[modName] = !isExplicitDeny(val);
        }
      });

      return {
        found: true,
        allowed: portalAllowed,
        staff: {
          email: targetEmail,
          name: String(r[nameIdx] || '').trim(),
          staffId: String(r[idIdx] || '').trim()
        },
        modules
      };
    }
  }

  return { found: false, allowed: false, staff: null, modules: {} };
}

function getShortDevice(req) {
  const ua = String(req.headers['user-agent'] || '');
  const ip = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  let os = 'Desktop';
  if (/Android/i.test(ua)) os = 'Android';
  else if (/iPhone|iPad|iPod/i.test(ua)) os = 'iOS';
  else if (/Windows/i.test(ua)) os = 'Windows';
  else if (/Mac OS/i.test(ua)) os = 'macOS';
  return ip ? `${os} (${ip})` : os;
}

module.exports = async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');

  if (req.method === 'OPTIONS') return res.status(200).end();
  if (req.method !== 'POST') {
    return res.status(405).json({ ok: false, error: 'Method not allowed' });
  }

  try {
    const spreadsheetId = process.env.SPREADSHEET_ID;
    if (!spreadsheetId) {
      return res.status(500).json({ ok: false, error: 'SPREADSHEET_ID မထည့်ရသေးပါ။' });
    }

    const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
    const { idToken, sessionToken } = body;

    let googleUser = null;
    let newSessionToken = null;
    let isFreshSignIn = false;

    if (idToken) {
      googleUser = await verifyGoogleIdToken(idToken);
      if (!googleUser) {
        return res.status(200).json({
          ok: false,
          code: 'INVALID_GOOGLE_TOKEN',
          error: 'Google Account အတည်ပြုမရပါ။ ပြန်လည်ဝင်ရောက်ပေးပါ။'
        });
      }
      newSessionToken = createSessionToken(googleUser);
      isFreshSignIn = true;
    } else if (sessionToken) {
      googleUser = verifySessionToken(sessionToken);
      if (!googleUser) {
        return res.status(200).json({
          ok: false,
          code: 'SESSION_EXPIRED',
          error: 'Session သက်တမ်းကုန်သွားပါပြီ။ Google ဖြင့် ပြန်လည်ဝင်ရောက်ပေးပါ။'
        });
      }
    } else {
      return res.status(200).json({
        ok: false,
        code: 'AUTH_REQUIRED',
        error: 'Google ဖြင့် ဝင်ရောက်ပေးပါ။'
      });
    }

    const sheets = getSheetsClient();
    const access = await lookupStaffAccess(sheets, spreadsheetId, googleUser.email);
    const deviceInfo = getShortDevice(req);

    // ခွင့်ပြုချက်မရှိသူများ ဝင်စမ်းပါက Denied အဖြစ် Log မှတ်မည်
    if (!access || !access.allowed) {
      const denyStatus = access && access.found ? 'Denied (No Allow)' : 'Denied (Not in Sheet)';
      if (isFreshSignIn) {
        await recordLoginLog(sheets, spreadsheetId, {
          email: googleUser.email,
          googleName: googleUser.name,
          staffName: access && access.staff ? access.staff.name : '-',
          staffId: access && access.staff ? access.staff.staffId : '-',
          status: denyStatus,
          loginType: 'Google Sign-In',
          deviceInfo
        });
      }

      return res.status(200).json({
        ok: true,
        allowed: false,
        email: googleUser.email,
        picture: googleUser.picture,
        reason: access && access.found
          ? 'ဤ Gmail အတွက် Finance Ops Portal တွင် Allow ခွင့်ပြုချက် မပေးထားပါ။'
          : 'ဤ Gmail သည် Finance Ops Access Management စာရင်းထဲတွင် မရှိပါ။'
      });
    }

    // ဝင်ခွင့်ရသွားသော ဝန်ထမ်းများကို Allowed အဖြစ် Log မှတ်မည်
    if (isFreshSignIn) {
      await recordLoginLog(sheets, spreadsheetId, {
        email: googleUser.email,
        googleName: googleUser.name,
        staffName: access.staff.name || googleUser.name,
        staffId: access.staff.staffId || '-',
        status: 'Allowed',
        loginType: 'Google Sign-In',
        deviceInfo
      });
    }

    return res.status(200).json({
      ok: true,
      allowed: true,
      sessionToken: newSessionToken || sessionToken,
      staff: {
        email: googleUser.email,
        name: access.staff.name || googleUser.name || 'Finance Ops Staff',
        staffId: access.staff.staffId || '-',
        picture: googleUser.picture || ''
      },
      modules: access.modules
    });
  } catch (err) {
    console.error('Finance Ops Auth Error:', err);
    const msg = String(err.message || '');
    if (msg.includes('caller does not have permission')) {
      return res.status(403).json({
        ok: false,
        error: 'Google Sheet ကို Service Account Email ဖြင့် Editor Share မပေးရသေးပါ (သို့မဟုတ် SPREADSHEET_ID မှားနေပါသည်)။'
      });
    }
    return res.status(500).json({ ok: false, error: msg || 'Server error' });
  }
};
