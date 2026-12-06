// Vercel Serverless Function: /api/analyze.js
// Ultra-Fast Parallel-Racing Multi-Model Gemini AI Engine (1-3s target)
// + Server-Side IP-Safe Link Tracer + Anti-Spam Rate Limiter

const rateMap = new Map();
const WINDOW_MS = 60 * 1000;
const MAX_REQ_PER_MIN = 20;

// Verified fast-first priority pool (no cold-start blocking delay!)
const FAST_PRIORITY_MODELS = [
  'gemini-2.5-flash',
  'gemini-3.5-flash-lite',
  'gemini-3.1-flash-lite',
  'gemini-3.8-flash',
  'gemini-3.5-flash',
  'gemini-3.7-flash',
  'gemini-3.6-flash',
  'gemini-3-flash-preview',
  'gemini-2.5-flash-lite',
  'gemini-2.0-flash'
];

let cachedModels = null;
let cachedModelsAt = 0;
let lastFastModel = null;
const MODEL_CACHE_MS = 15 * 60 * 1000;

const TRUSTED_DOMAINS = [
  'gov.in', 'nic.in', 'rbi.org.in', 'sbi.co.in', 'onlinesbi.sbi',
  'hdfcbank.com', 'icicibank.com', 'axisbank.com', 'npci.org.in',
  'uidai.gov.in', 'incometax.gov.in', 'parivahan.gov.in', 'cybercrime.gov.in',
  'joinindianarmy.nic.in', 'ssc.gov.in', 'upsc.gov.in', 'nta.ac.in',
  'google.com', 'youtube.com', 'youtu.be', 'instagram.com', 'whatsapp.com',
  'amazon.in', 'flipkart.com', 'paytm.com', 'phonepe.com', 'irctc.co.in',
  'wikipedia.org', 'github.com', 'vercel.app'
];

function isRateLimited(ip) {
  const now = Date.now();
  const entry = rateMap.get(ip) || [];
  const recent = entry.filter(ts => now - ts < WINDOW_MS);
  if (recent.length >= MAX_REQ_PER_MIN) return true;
  recent.push(now);
  rateMap.set(ip, recent);
  return false;
}

function getHostname(rawUrl) {
  try {
    const normalized = /^https?:\/\//i.test(rawUrl) ? rawUrl : 'https://' + rawUrl;
    return new URL(normalized).hostname.toLowerCase().replace(/^www\./, '');
  } catch {
    return '';
  }
}

function isTrustedDomain(host) {
  if (!host) return false;
  return TRUSTED_DOMAINS.some(d => host === d || host.endsWith('.' + d));
}

async function safeTraceUrl(rawUrl) {
  const normalized = /^https?:\/\//i.test(rawUrl) ? rawUrl : 'https://' + rawUrl;
  let current = normalized;
  const hops = [current];
  try {
    for (let i = 0; i < 3; i++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 1600);
      const res = await fetch(current, {
        method: 'HEAD',
        redirect: 'manual',
        signal: controller.signal,
        headers: { 'User-Agent': 'AIScamShield-SafeInspector/1.0' }
      });
      clearTimeout(timer);
      const loc = res.headers.get('location');
      if (loc && res.status >= 300 && res.status < 400) {
        current = new URL(loc, current).toString();
        hops.push(current);
      } else {
        break;
      }
    }
  } catch {
    // Non-fatal
  }
  return {
    initial_host: getHostname(normalized),
    final_url: current,
    final_host: getHostname(current),
    redirect_count: hops.length - 1,
    is_https: current.startsWith('https://'),
    is_trusted_final: isTrustedDomain(getHostname(current))
  };
}

// Discover live models (used for ?health=1 and background refresh, never blocks normal scans)
async function discoverLiveModels(apiKey) {
  if (process.env.GEMINI_MODELS) {
    const custom = process.env.GEMINI_MODELS.split(',').map(m => m.trim()).filter(Boolean);
    if (custom.length > 0) return { models: custom, keyError: null };
  }

  if (cachedModels && Date.now() - cachedModelsAt < MODEL_CACHE_MS) {
    return { models: cachedModels, keyError: null };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4000);
    const resp = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models?key=${encodeURIComponent(apiKey)}`,
      { signal: controller.signal }
    );
    clearTimeout(timer);

    if (resp.status === 400 || resp.status === 401 || resp.status === 403) {
      const errBody = await resp.text().catch(() => '');
      return { models: [], keyError: `API Key Rejected (${resp.status}): ${errBody.slice(0, 120)}` };
    }

    if (resp.ok) {
      const data = await resp.json();
      const all = (data.models || [])
        .filter(m => Array.isArray(m.supportedGenerationMethods) && m.supportedGenerationMethods.includes('generateContent'))
        .map(m => m.name.replace(/^models\//, ''))
        .filter(name => /^gemini-/i.test(name) && !/(embedding|aqa|tts|image|audio|robotics|computer-use)/i.test(name));

      // Score for SPEED + ACCURACY: flash-lite & 2.5-flash first!
      const scoreModel = (name) => {
        let s = 0;
        if (/flash-lite/i.test(name)) s += 70;
        else if (/2\.5-flash$/i.test(name)) s += 68;
        else if (/flash/i.test(name)) s += 55;
        if (/3\./i.test(name)) s += 20;
        else if (/2\.5/i.test(name)) s += 18;
        else if (/2\.0/i.test(name)) s += 10;
        if (/preview|exp/i.test(name)) s -= 10;
        return s;
      };
      all.sort((a, b) => scoreModel(b) - scoreModel(a));

      if (all.length > 0) {
        cachedModels = all.slice(0, 8);
        cachedModelsAt = Date.now();
        return { models: cachedModels, keyError: null };
      }
    }
  } catch {
    // Fall back to static fast pool
  }

  return { models: FAST_PRIORITY_MODELS, keyError: null };
}

function getFastModelPool() {
  const base = cachedModels && cachedModels.length > 0 ? [...cachedModels] : [...FAST_PRIORITY_MODELS];
  if (lastFastModel) {
    const idx = base.indexOf(lastFastModel);
    if (idx > 0) {
      base.splice(idx, 1);
      base.unshift(lastFastModel);
    } else if (idx === -1) {
      base.unshift(lastFastModel);
    }
  }
  return base;
}

const SYSTEM_PROMPT = `You are "AI Scam Shield", India's most accurate, balanced cyber-safety analyst.
RULE #1: BE FAIR AND ACCURATE. NEVER falsely flag a legitimate real message, normal personal chat, genuine bank debit/credit SMS (without phishing link), real delivery OTP, official website, or safe PDF/photo as a scam!
At the same time, catch EVERY real Indian scam tactic (Hindi, Hinglish, or English):
- WhatsApp .APK malware disguised as Shaadi Card, Traffic Challan, RTO, PM Kisan, KYC, Bank App
- Fake Part-Time / YouTube Like / Telegram Prepaid Task scams
- Fake Electricity ("bijli kat jayegi"), Gas, or SIM block panic threats with personal mobile numbers
- Digital Arrest / Fake Police / CBI / Customs / FedEx parcel video-call threats
- Fake Govt / Indian Army / Agniveer / SSC / Railway selection or registration fee demands
- Bank KYC / PAN block / UPI PIN collect request ("enter PIN to receive money") / AnyDesk / QuickSupport traps
- Fake payment screenshots, lottery/KBC, crypto/paisa-double schemes, phishing domains (.xyz, .top, lookalike bank URLs)

Scoring calibration:
- 0 to 25 => verdict: "SAFE"
- 26 to 64 => verdict: "SUSPICIOUS"
- 65 to 99 => verdict: "SCAM"

Return ONLY raw JSON (no markdown, no extra text):
{
  "risk_score": 10,
  "verdict": "SAFE",
  "category": "Normal Chat",
  "hindi_summary": "1-2 crisp sentences in simple Hinglish explaining WHY it is Safe, Suspicious, or Scam",
  "reasons": [
    {"level": "safe", "text": "short clear point in simple Hinglish"}
  ],
  "safe_action": "1 short practical next step in simple Hinglish"
}`;

function smartFallback(mode, content, linkMeta, fileMeta) {
  const t = (content || '').toLowerCase();
  let score = 0;
  const reasons = [];

  if (mode === 'link' && linkMeta) {
    if (linkMeta.is_trusted_final && linkMeta.is_https) {
      return {
        risk_score: 3,
        verdict: 'SAFE',
        category: 'Verified Official Link',
        hindi_summary: `Ye link official trusted domain (${linkMeta.final_host}) par jata hai aur HTTPS secure hai. Tumhara IP 100% safe raha.`,
        reasons: [
          { level: 'safe', text: `Verified trusted domain: ${linkMeta.final_host}` },
          { level: 'safe', text: 'HTTPS encryption active aur koi malicious redirect nahi mila.' }
        ],
        safe_action: 'Ye safe lag raha hai, phir bhi kabhi apna OTP ya UPI PIN share mat karna.'
      };
    }
    if (/\.(xyz|top|click|tk|ml|vip|icu|buzz|online)(\/|$)/i.test(linkMeta.final_url)) {
      score += 50;
      reasons.push({ level: 'danger', text: `High-risk sasta domain (${linkMeta.final_host}) — asli bank ya govt site aise domain par nahi hoti.` });
    }
    if (/(\.apk|\.exe|\.zip|\.scr)(\?|$)/i.test(linkMeta.final_url)) {
      score += 65;
      reasons.push({ level: 'danger', text: 'Direct .APK / executable file download link — virus hone ka high khatra!' });
    }
    if (linkMeta.redirect_count > 0) {
      score += 25;
      reasons.push({ level: 'warn', text: `Ye link ${linkMeta.redirect_count} baar redirect hokar ${linkMeta.final_host} par ja raha hai.` });
    }
    if (!linkMeta.is_https) {
      score += 20;
      reasons.push({ level: 'warn', text: 'Unsecured HTTP link (SSL lock missing).' });
    }
    if (score === 0) {
      score = 12;
      reasons.push({ level: 'safe', text: `Domain (${linkMeta.final_host || 'checked'}) mein koi known phishing signature nahi mila.` });
    }
  } else if (mode === 'apk') {
    const isApk = /\.apk$|\.xapk$/i.test(t) || (fileMeta && fileMeta.isZipApk);
    if (isApk) {
      score += 75;
      reasons.push({ level: 'danger', text: 'Ye koi photo ya PDF nahi, ek Android App (.APK) hai — WhatsApp se aaye .APK banking OTP chura sakte hain!' });
      if (/(shaadi|wedding|challan|rto|kyc|bank|pm.?kisan|aadhaar|bijli|parivahan)/i.test(t)) {
        score += 22;
        reasons.push({ level: 'danger', text: 'Known Indian WhatsApp Trojan lure naam detect hua (Shaadi Card / Challan / KYC).' });
      }
    } else if (/\.(pdf|jpg|jpeg|png|webp|docx|mp4)$/i.test(t)) {
      score = 6;
      reasons.push({ level: 'safe', text: 'Normal document/media file format hai (.apk virus nahi).' });
      if (fileMeta && fileMeta.magicMismatch) {
        score = 92;
        reasons.push({ level: 'danger', text: 'ALERT: File ka naam PDF/Image rakha hai, par andar se ye disguised ZIP/APK malware hai!' });
      }
    } else {
      score = 18;
      reasons.push({ level: 'warn', text: 'File ka poora naam extension ke saath daalein (jaise .apk ya .pdf).' });
    }
  } else {
    const patterns = [
      { re: /(\.apk|shaadi.*card|rto.*challan)/i, pts: 55, text: 'Fake .APK file lure detect hua.' },
      { re: /(youtube.*like|part.?time.*job|ghar baithe|telegram.*task|prepaid task)/i, pts: 48, text: 'Fake Task / Part-Time Job scam pattern.' },
      { re: /(bijli.*kat|electricity.*disconnect|bill.*not.*updated)/i, pts: 52, text: 'Fake Bijli Bill disconnection panic threat.' },
      { re: /(digital\s*arrest|cbi|customs.*parcel|police.*video\s*call)/i, pts: 58, text: 'Fake Digital Arrest / Police impersonation scam.' },
      { re: /(registration\s*fee|joining\s*fee|processing\s*fee|upi\s*pin|anydesk|quicksupport)/i, pts: 48, text: 'Fee / UPI PIN / Remote Access app demand — 100% fraud red flag.' },
      { re: /(paisa\s*double|guaranteed\s*return|lottery|kbc|lucky\s*draw)/i, pts: 44, text: 'Fake lottery ya guaranteed profit ka lalach.' }
    ];
    patterns.forEach(p => {
      if (p.re.test(t)) {
        score += p.pts;
        reasons.push({ level: 'danger', text: p.text });
      }
    });
    if (score === 0) {
      score = 6;
      reasons.push({ level: 'safe', text: 'Koi known scam pattern, fraud link ya fee demand nahi mila — message normal/safe lag raha hai.' });
    }
  }

  score = Math.min(99, score);
  const verdict = score >= 65 ? 'SCAM' : score >= 30 ? 'SUSPICIOUS' : 'SAFE';
  return {
    risk_score: score,
    verdict,
    category: verdict === 'SCAM' ? 'High Risk Scam' : verdict === 'SUSPICIOUS' ? 'Needs Caution' : 'Likely Safe',
    hindi_summary:
      verdict === 'SCAM'
        ? 'KHATRA! Ismein pakke fraud signals mile hain. Is par click, payment ya install bilkul MAT karna.'
        : verdict === 'SUSPICIOUS'
        ? 'Savdhaan raho — ismein kuch shak wale signs hain. Official source se verify kiye bina action mat lo.'
        : 'Ye safe aur normal lag raha hai — koi scam trap nahi mila. Phir bhi OTP/PIN kabhi share mat karna.',
    reasons,
    safe_action: verdict === 'SCAM' ? 'Turant delete/block karo aur 1930 par report karo.' : 'Normal savdhani rakho aur personal OTP kisi ko mat do.'
  };
}

function extractJsonObject(text) {
  const cleaned = text.replace(/^```json\s*/i, '').replace(/```$/i, '').trim();
  const start = cleaned.indexOf('{');
  const end = cleaned.lastIndexOf('}');
  if (start === -1 || end === -1) throw new Error('No JSON');
  return JSON.parse(cleaned.slice(start, end + 1));
}

async function querySingleModel(apiKey, modelName, userParts, timeoutMs, externalSignal) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const onExternalAbort = () => controller.abort();
  if (externalSignal) {
    if (externalSignal.aborted) {
      clearTimeout(timer);
      throw new Error('Aborted');
    }
    externalSignal.addEventListener('abort', onExternalAbort, { once: true });
  }

  try {
    const generationConfig = {
      temperature: 0.1,
      maxOutputTokens: 380,
      responseMimeType: 'application/json'
    };

    // Disable hidden thinking delay on 2.5-flash models so they answer in ~1s instead of ~12s!
    if (/^gemini-2\.5-flash/i.test(modelName)) {
      generationConfig.thinkingConfig = { thinkingBudget: 0 };
    }

    const resp = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(modelName)}:generateContent?key=${encodeURIComponent(apiKey)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          systemInstruction: { parts: [{ text: SYSTEM_PROMPT }] },
          contents: [{ role: 'user', parts: userParts }],
          generationConfig
        })
      }
    );

    if (!resp.ok) {
      const errText = await resp.text().catch(() => '');
      const err = new Error(`${modelName}:${resp.status}`);
      if ((resp.status === 400 || resp.status === 401 || resp.status === 403) && /API_KEY_INVALID|API key not valid/i.test(errText)) {
        err.fatalKey = true;
      }
      throw err;
    }

    const data = await resp.json();
    const rawText = data?.candidates?.[0]?.content?.parts?.[0]?.text || '';
    if (!rawText) throw new Error(`${modelName}:empty`);

    const parsed = extractJsonObject(rawText);
    return { parsed, usedModel: modelName };
  } finally {
    clearTimeout(timer);
    if (externalSignal) externalSignal.removeEventListener('abort', onExternalAbort);
  }
}

// Race models in parallel batches of 2 => first valid JSON response wins in 1-3 seconds!
async function callGeminiFastRace(apiKey, userParts, isImageMode) {
  const pool = getFastModelPool();
  const batchTimeout = isImageMode ? 7500 : 5000;
  let lastError = null;

  for (let i = 0; i < Math.min(pool.length, 6); i += 2) {
    const batch = pool.slice(i, i + 2);
    const raceCancel = new AbortController();

    try {
      const winner = await Promise.any(
        batch.map(m => querySingleModel(apiKey, m, userParts, batchTimeout, raceCancel.signal))
      );
      raceCancel.abort(); // Cancel the slower sibling immediately
      lastFastModel = winner.usedModel;
      return winner;
    } catch (aggErr) {
      raceCancel.abort();
      const errs = aggErr?.errors || [aggErr];
      if (errs.some(e => e?.fatalKey)) {
        return { errorHint: 'Invalid GEMINI_API_KEY in Vercel' };
      }
      lastError = errs.map(e => e?.message).filter(Boolean).join(', ');
    }
  }

  return { errorHint: lastError ? `Models Busy (${lastError.slice(0, 60)})` : 'Models Timeout' };
}

export default async function handler(req, res) {
  const apiKey = (process.env.GEMINI_API_KEY || '').trim();
  const startedAt = Date.now();

  // Health Check: GET /api/analyze?health=1
  if (req.method === 'GET') {
    if (!apiKey) {
      return res.status(200).json({ ok: false, keyConfigured: false, message: 'GEMINI_API_KEY not found in Vercel Environment Variables. Add it & Redeploy!' });
    }
    const { models, keyError } = await discoverLiveModels(apiKey);
    return res.status(200).json({
      ok: !keyError && models.length > 0,
      keyConfigured: true,
      activeModels: models,
      fastestCached: lastFastModel,
      keyError
    });
  }

  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const ip = (req.headers['x-forwarded-for'] || 'unknown').split(',')[0].trim();
  if (isRateLimited(ip)) {
    return res.status(429).json({ error: 'Thoda ruko bhai! 1 minute mein max 20 scans allowed hain.' });
  }

  try {
    const { mode = 'message', content = '', imageBase64 = null, imageMime = 'image/jpeg', fileMeta = null } = req.body || {};
    if (!content && !imageBase64) {
      return res.status(400).json({ error: 'Koi message, link, file ya photo toh daalo!' });
    }

    let linkMeta = null;
    if (mode === 'link' && content) {
      linkMeta = await safeTraceUrl(content.trim());
    }

    if (!apiKey) {
      return res.status(200).json({
        ...smartFallback(mode, content, linkMeta, fileMeta),
        engine: 'Backup Shield (Add GEMINI_API_KEY in Vercel & Redeploy)'
      });
    }

    const userParts = [];
    if (mode === 'photo' && imageBase64) {
      userParts.push({ inlineData: { mimeType: imageMime, data: imageBase64 } });
      userParts.push({
        text: `Analyze this Indian screenshot/photo. Read all text (Hindi, Hinglish, English) and accurately judge if it is REAL/SAFE (normal chat, genuine bill, real order, real bank SMS) OR a SCAM (fake job, fake payment screenshot, WhatsApp .apk, Digital Arrest, phishing QR/link). Return strict JSON.`
      });
    } else if (mode === 'link') {
      userParts.push({
        text: `Analyze this URL for an Indian user.\nRaw URL: ${content}\nSafe Trace Metadata: ${JSON.stringify(linkMeta)}\nJudge accurately if it is a REAL legitimate website (SAFE, 0-20) or PHISHING/MALWARE/IP-GRABBER. Return strict JSON.`
      });
    } else if (mode === 'apk') {
      userParts.push({
        text: `Analyze this file/APK for an Indian user.\nFilename/Details: ${content}\nMagic-Byte Metadata: ${JSON.stringify(fileMeta || {})}\nJudge accurately if SAFE normal document OR dangerous WhatsApp .APK/disguised malware. Return strict JSON.`
      });
    } else {
      userParts.push({
        text: `Analyze this message for an Indian user:\n"""${content.slice(0, 2500)}"""\nAccurately judge if REAL/SAFE (normal chat, genuine bank alert without phishing link, real OTP) OR SCAM/FRAUD. Return strict JSON.`
      });
    }

    const aiResult = await callGeminiFastRace(apiKey, userParts, mode === 'photo');
    const sec = ((Date.now() - startedAt) / 1000).toFixed(1);

    if (!aiResult || !aiResult.parsed) {
      return res.status(200).json({
        ...smartFallback(mode, content, linkMeta, fileMeta),
        engine: `Backup Shield (${aiResult?.errorHint || 'AI Unavailable'} • ${sec}s)`
      });
    }

    const { parsed, usedModel } = aiResult;
    return res.status(200).json({
      risk_score: Math.max(0, Math.min(99, Number(parsed.risk_score ?? 10))),
      verdict: parsed.verdict || 'SUSPICIOUS',
      category: parsed.category || 'AI Analysis',
      hindi_summary: parsed.hindi_summary || '',
      reasons: Array.isArray(parsed.reasons) ? parsed.reasons : [],
      safe_action: parsed.safe_action || 'Hamesha official source se verify karein.',
      link_meta: linkMeta,
      engine: `Real-Time AI (${usedModel} • ${sec}s)`
    });
  } catch {
    const { mode = 'message', content = '', fileMeta = null } = req.body || {};
    return res.status(200).json({
      ...smartFallback(mode, content, null, fileMeta),
      engine: 'Backup Shield Engine'
    });
  }
}