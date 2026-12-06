// Vercel Serverless Function: /api/analyze.js
// Multi-Model Resilient Gemini AI Engine + Server-Side IP-Safe Link Tracer + Anti-Spam Rate Limiter

const rateMap = new Map();
const WINDOW_MS = 60 * 1000;
const MAX_REQ_PER_MIN = 12;

// Automatic Model Fallback Chain:
// Agar pehla model busy (429/503) ya unavailable (404) ho, toh automatically agla model try hoga!
const DEFAULT_MODELS = [
  'gemini-2.5-flash',
  'gemini-2.5-flash-lite',
  'gemini-2.0-flash',
  'gemini-2.0-flash-lite',
  'gemini-1.5-flash'
];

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
    for (let i = 0; i < 4; i++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 2800);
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

const SYSTEM_PROMPT = `You are "AI Scam Shield", India's most accurate, balanced cyber-safety analyst.
Your #1 rule: BE FAIR AND ACCURATE. NEVER falsely call a legitimate/real message, normal personal chat, official bank alert, genuine website, or safe PDF/photo a scam!
At the same time, catch EVERY real Indian scam tactic (including subtle/new ones in Hindi, Hinglish, or English):
- WhatsApp .APK malware disguised as Shaadi Card, Traffic Challan, RTO, PM Kisan, KYC, Bank App
- Fake Part-Time / YouTube Like / Telegram Prepaid Task scams
- Fake Electricity ("raat 9 baje bijli kat jayegi"), Gas, or SIM block panic threats with personal mobile numbers
- Digital Arrest / Fake Police / CBI / Customs / FedEx parcel video-call threats
- Fake Govt / Indian Army / Agniveer / SSC / Railway selection or registration fee demands
- Bank KYC / PAN block / UPI PIN collect request ("enter PIN to receive money") / AnyDesk / QuickSupport remote-access traps
- Fake payment screenshots, lottery/KBC, crypto/paisa-double schemes, phishing domains (.xyz, .top, lookalike bank URLs)

Scoring calibration:
- 0 to 25 => verdict: "SAFE" (Legitimate real message, normal human chat, verified official alert/domain, safe PDF/image with no scam signals)
- 26 to 64 => verdict: "SUSPICIOUS" (Unverified claim, unknown shortened link, mild urgency, or missing proof — needs caution)
- 65 to 99 => verdict: "SCAM" (Clear fraud indicators, .apk lure, fake fee/OTP/PIN/remote-app demand, phishing domain, impersonation threat)

Return ONLY valid JSON (no markdown fences) with this exact schema:
{
  "risk_score": <integer 0-99>,
  "verdict": "SAFE" | "SUSPICIOUS" | "SCAM",
  "category": "<short 2-4 word label, e.g. Genuine Bank Alert, Normal Chat, Fake Job Scam, .APK Virus Trap, Phishing Link>",
  "hindi_summary": "<2 crisp sentences in simple natural Hinglish explaining clearly WHY it is Safe, Suspicious, or Scam>",
  "reasons": [
    {"level": "safe" | "warn" | "danger", "text": "<clear point in simple Hinglish>"}
  ],
  "safe_action": "<1 crisp practical next step in simple Hinglish>"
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

async function callGeminiWithFallback(apiKey, userParts) {
  // Optional custom comma-separated model list from Vercel Env var GEMINI_MODELS
  const customModels = process.env.GEMINI_MODELS
    ? process.env.GEMINI_MODELS.split(',').map(m => m.trim()).filter(Boolean)
    : [];
  const modelChain = customModels.length > 0 ? customModels : DEFAULT_MODELS;

  for (const modelName of modelChain) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 9000);
      const resp = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(modelName)}:generateContent?key=${encodeURIComponent(apiKey)}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          signal: controller.signal,
          body: JSON.stringify({
            system_instruction: { parts: [{ text: SYSTEM_PROMPT }] },
            contents: [{ role: 'user', parts: userParts }],
            generationConfig: {
              temperature: 0.15,
              responseMimeType: 'application/json'
            }
          })
        }
      );
      clearTimeout(timer);

      if (!resp.ok) {
        // 404 (unavailable), 429 (rate limit), 503 (busy) -> immediately try next model!
        continue;
      }

      const data = await resp.json();
      const rawText = data?.candidates?.[0]?.content?.parts?.[0]?.text || '';
      if (!rawText) continue;

      const cleaned = rawText.replace(/^```json\s*/i, '').replace(/```$/i, '').trim();
      const parsed = JSON.parse(cleaned);
      return { parsed, usedModel: modelName };
    } catch {
      // Timeout or parse error -> silently continue to next model
      continue;
    }
  }
  return null;
}

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const ip = (req.headers['x-forwarded-for'] || 'unknown').split(',')[0].trim();
  if (isRateLimited(ip)) {
    return res.status(429).json({ error: 'Thoda ruko bhai! 1 minute mein max 12 scans allowed hain.' });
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

    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey) {
      return res.status(200).json({
        ...smartFallback(mode, content, linkMeta, fileMeta),
        engine: 'Backup Shield (Set GEMINI_API_KEY in Vercel)'
      });
    }

    const userParts = [];
    if (mode === 'photo' && imageBase64) {
      userParts.push({ inline_data: { mime_type: imageMime, data: imageBase64 } });
      userParts.push({
        text: `Analyze this uploaded Indian screenshot/photo carefully. Read ALL text (Hindi, Hinglish, English), check if it is a REAL/LEGITIMATE screenshot (normal chat, genuine bill, real order, real bank SMS) OR a SCAM (fake job offer, fake payment screenshot, WhatsApp .apk card, Digital Arrest, phishing QR/link). Return strict JSON.`
      });
    } else if (mode === 'link') {
      userParts.push({
        text: `Analyze this URL safely for an Indian user.\nRaw URL: ${content}\nServer-Side Safe Trace Metadata: ${JSON.stringify(linkMeta)}\nDetermine accurately if this is a REAL legitimate website (return SAFE, 0-20) or a PHISHING / IP-GRABBER / MALWARE SCAM link. Return strict JSON.`
      });
    } else if (mode === 'apk') {
      userParts.push({
        text: `Analyze this file/APK received by an Indian user.\nFilename/Details: ${content}\nFile Magic-Byte Metadata: ${JSON.stringify(fileMeta || {})}\nAccurately judge if this is a SAFE normal document/file OR a dangerous WhatsApp .APK malware / disguised double-extension virus. Return strict JSON.`
      });
    } else {
      userParts.push({
        text: `Analyze this message received by an Indian user:\n"""${content.slice(0, 3000)}"""\nAccurately distinguish whether this is a REAL/SAFE message (normal personal chat, genuine bank credit/debit SMS without phishing link, real delivery OTP) OR a SCAM/FRAUD. Return strict JSON.`
      });
    }

    const aiResult = await callGeminiWithFallback(apiKey, userParts);
    if (!aiResult) {
      return res.status(200).json({
        ...smartFallback(mode, content, linkMeta, fileMeta),
        engine: 'Backup Shield Engine (All AI Models Busy)'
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
      engine: `Real-Time AI (${usedModel})`
    });
  } catch {
    const { mode = 'message', content = '', fileMeta = null } = req.body || {};
    return res.status(200).json({
      ...smartFallback(mode, content, null, fileMeta),
      engine: 'Backup Shield Engine'
    });
  }
}