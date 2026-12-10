import dns from 'node:dns/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createActorSession, safePublicFetch } from './runtime.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ACTOR_ROOT = path.resolve(__dirname, '..');
const HARD_CAP_DOMAINS = 100;
const MAX_CONSECUTIVE_FAILURES = 5;
const MAX_UNCHARGED_FAILURES = 5;
const MAX_RUN_MS = 180_000;
const PER_ITEM_DEADLINE_MS = 8_000;
const METHODOLOGY_TAG = 'heuristic_public_html_and_dns_indicators';

const MULTI_PART_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk',
  'com.au', 'net.au', 'org.au', 'co.nz', 'co.za',
  'com.br', 'co.jp', 'ne.jp', 'or.jp', 'com.mx',
  'co.in', 'com.sg', 'com.hk', 'co.kr'
]);

export function toApexDomain(host) {
  const clean = String(host || '').toLowerCase().replace(/^www\./, '').replace(/\.+$/, '');
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;
  const lastTwo = parts.slice(-2).join('.');
  if (MULTI_PART_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

export function analyzeHtmlComplianceSignals(html) {
  const text = String(html || '').slice(0, 250_000);
  const hasCookieConsent = /(cookie[-_ ]?consent|cookievoorkeuren|cookiebanner|cookiebot|onetrust|usercentrics|complianz)/i.test(text);
  const hasPrivacyPolicy = /href=["'][^"'<>]{0,200}(privacy|privacyverklaring|datenschutz)[^"'<>]{0,200}["']|>[^<>]{0,200}(privacy\s*policy|privacyverklaring|datenschutz)</i.test(text);
  const hasWithdrawalSignal = /href=["'][^"'<>]{0,200}(herroep|withdraw|cancellation|widerruf|retractation)[^"'<>]{0,200}["']|overeenkomst\s+herroepen|right\s+of\s+withdrawal|cancel\s+contract/i.test(text);
  const aiChatbotDetected = /(widget\.intercom\.io|js\.driftt\.com|code\.tidio\.co|client\.crisp\.chat|zendesk.{0,200}ai|data-ai-assistant)/i.test(text);
  const aiArt50Disclosure = /(\bart\.?\s*50\b|ai[-_ ]?(generated|disclosure|transparency)|powered by ai|automated assistant|geautomatiseerd)/i.test(text);

  const gaps = [];
  if (!hasCookieConsent) gaps.push('MISSING_COOKIE_CONSENT_INDICATOR');
  if (!hasPrivacyPolicy) gaps.push('MISSING_PRIVACY_LINK_INDICATOR');
  if (!hasWithdrawalSignal) gaps.push('MISSING_EU_WITHDRAWAL_INDICATOR');
  if (aiChatbotDetected && !aiArt50Disclosure) gaps.push('AI_WIDGET_WITHOUT_ART50_INDICATOR');

  return { hasCookieConsent, hasPrivacyPolicy, hasWithdrawalSignal, aiChatbotDetected, aiArt50Disclosure, gaps };
}

async function defaultDnsCheck(apexDomain) {
  let timerId = null;
  const timeout = new Promise((resolve) => {
    timerId = setTimeout(() => resolve({ dnsMx: false, dnsSpf: false, dnsDmarc: false }), 3000);
  });
  try {
    const query = (async () => {
      const [mxRes, txtRes, dmarcRes] = await Promise.allSettled([
        dns.resolveMx(apexDomain),
        dns.resolveTxt(apexDomain),
        dns.resolveTxt(`_dmarc.${apexDomain}`)
      ]);
      const dnsMx = mxRes.status === 'fulfilled' && mxRes.value.length > 0;
      const dnsSpf = txtRes.status === 'fulfilled' && txtRes.value.some((chunks) => chunks.join('').toLowerCase().includes('v=spf1'));
      const dnsDmarc = dmarcRes.status === 'fulfilled' && dmarcRes.value.some((chunks) => chunks.join('').toLowerCase().includes('v=dmarc1'));
      return { dnsMx, dnsSpf, dnsDmarc };
    })();
    return await Promise.race([query, timeout]);
  } finally {
    if (timerId) clearTimeout(timerId);
  }
}

export async function runActor({ customFetcher = null, customDnsChecker = null, customDnsLookup = null } = {}) {
  const session = await createActorSession(ACTOR_ROOT, { eventPriceUsd: 0.04 });
  const runStartedAt = Date.now();
  let processed = 0;
  let consecutiveFailures = 0;
  let totalUnchargedFailures = 0;
  let cap = 25;
  let runErr = null;

  try {
    const { domains = [], maxDomains = 25, checkDns = true } = session.input || {};
    cap = Math.max(1, Math.min(HARD_CAP_DOMAINS, Number(maxDomains) || 25));

    const seen = new Set();
    const queue = [];
    for (const raw of Array.isArray(domains) ? domains : []) {
      if (typeof raw !== 'string' || !raw.trim()) continue;
      const trimmed = raw.trim();
      const candidate = /^[a-z][a-z0-9+.-]*:/i.test(trimmed) ? trimmed : `https://${trimmed}`;
      const normKey = candidate.toLowerCase().replace(/\/+$/, '');
      if (seen.has(normKey)) continue;
      seen.add(normKey);
      queue.push({ raw, candidate, tooLong: candidate.length > 2048 });
      if (queue.length >= cap) break;
    }

    const doDns = customDnsChecker || defaultDnsCheck;

    for (const entry of queue) {
      if (Date.now() - runStartedAt > MAX_RUN_MS) break;
      if (!session.hasBudgetFor(1)) break;

      processed++;
      let parsedDomain = entry.raw;
      try {
        parsedDomain = toApexDomain(new URL(entry.candidate).hostname);
      } catch {}

      if (entry.tooLong) {
        consecutiveFailures++;
        totalUnchargedFailures++;
        await session.pushData({ domain: parsedDomain, url: entry.candidate.slice(0, 200), httpStatus: 0, trustScore: 0, methodology: METHODOLOGY_TAG, hasCookieConsent: false, hasPrivacyPolicy: false, hasWithdrawalSignal: false, aiChatbotDetected: false, aiArt50Disclosure: false, dnsMx: false, dnsSpf: false, dnsDmarc: false, gaps: ['INVALID_OR_BLOCKED_HOST'], error: 'URL exceeds 2048 character cap (rejected, not truncated)', auditedAt: new Date().toISOString() });
        if (consecutiveFailures >= MAX_CONSECUTIVE_FAILURES || totalUnchargedFailures >= MAX_UNCHARGED_FAILURES) break;
        continue;
      }

      try {
        const remainingRunMs = Math.max(50, MAX_RUN_MS - (Date.now() - runStartedAt));
        const fetchRes = await safePublicFetch(entry.candidate, {
          maxHops: 4,
          maxBytes: 1_500_000,
          totalDeadlineMs: Math.min(PER_ITEM_DEADLINE_MS, remainingRunMs),
          headers: { 'User-Agent': 'DynoNode-Trust-Compliance-Auditor/1.0 (+https://aiact.dynonode.com)' },
          customFetcher,
          customDnsLookup
        });

        if (fetchRes.blocked || fetchRes.error) {
          consecutiveFailures++;
          totalUnchargedFailures++;
          await session.pushData({
            domain: parsedDomain,
            url: entry.candidate,
            httpStatus: fetchRes.status || 0,
            trustScore: 0,
            methodology: METHODOLOGY_TAG,
            hasCookieConsent: false,
            hasPrivacyPolicy: false,
            hasWithdrawalSignal: false,
            aiChatbotDetected: false,
            aiArt50Disclosure: false,
            dnsMx: false,
            dnsSpf: false,
            dnsDmarc: false,
            gaps: [fetchRes.blocked ? 'INVALID_OR_BLOCKED_HOST' : 'FETCH_ERROR'],
            error: fetchRes.error,
            auditedAt: new Date().toISOString()
          });
          if (consecutiveFailures >= MAX_CONSECUTIVE_FAILURES || totalUnchargedFailures >= MAX_UNCHARGED_FAILURES) break;
          continue;
        }
        if (!fetchRes.ok) {
          consecutiveFailures++;
          totalUnchargedFailures++;
          await session.pushData({
            domain: parsedDomain,
            url: fetchRes.finalUrl || entry.candidate,
            httpStatus: fetchRes.status || 0,
            trustScore: 0,
            methodology: METHODOLOGY_TAG,
            hasCookieConsent: false,
            hasPrivacyPolicy: false,
            hasWithdrawalSignal: false,
            aiChatbotDetected: false,
            aiArt50Disclosure: false,
            dnsMx: false,
            dnsSpf: false,
            dnsDmarc: false,
            gaps: ['HTTP_NON_2XX_UNBILLED'],
            error: `HTTP ${fetchRes.status} (zero charge — non-2xx or bot-challenge response)`,
            auditedAt: new Date().toISOString()
          });
          if (consecutiveFailures >= MAX_CONSECUTIVE_FAILURES || totalUnchargedFailures >= MAX_UNCHARGED_FAILURES) break;
          continue;
        }

        consecutiveFailures = 0;
        const apex = toApexDomain(new URL(fetchRes.finalUrl).hostname);
        const dnsState = checkDns
          ? await doDns(apex).catch(() => ({ dnsMx: false, dnsSpf: false, dnsDmarc: false }))
          : { dnsMx: false, dnsSpf: false, dnsDmarc: false };

        const signals = analyzeHtmlComplianceSignals(fetchRes.html);
        const gaps = [...signals.gaps];
        if (checkDns) {
          if (!dnsState.dnsMx) gaps.push('DNS_MX_MISSING');
          if (!dnsState.dnsSpf) gaps.push('DNS_SPF_MISSING');
          if (!dnsState.dnsDmarc) gaps.push('DNS_DMARC_MISSING');
        }
        const trustScore = Math.max(0, 100 - gaps.length * 14);
        const chargeRes = await session.charge('domain-audited', 1);
        if (chargeRes.charged) {
          await session.pushData({
            domain: apex,
            url: fetchRes.finalUrl,
            httpStatus: fetchRes.status,
            trustScore,
            methodology: METHODOLOGY_TAG,
            hasCookieConsent: signals.hasCookieConsent,
            hasPrivacyPolicy: signals.hasPrivacyPolicy,
            hasWithdrawalSignal: signals.hasWithdrawalSignal,
            aiChatbotDetected: signals.aiChatbotDetected,
            aiArt50Disclosure: signals.aiArt50Disclosure,
            dnsMx: dnsState.dnsMx,
            dnsSpf: dnsState.dnsSpf,
            dnsDmarc: dnsState.dnsDmarc,
            gaps,
            error: null,
            auditedAt: new Date().toISOString()
          });
        }
        if (chargeRes.eventChargeLimitReached) break;
      } catch (err) {
        consecutiveFailures++;
        totalUnchargedFailures++;
        await session.pushData({
          domain: parsedDomain,
          url: entry.candidate,
          httpStatus: 0,
          trustScore: 0,
          methodology: METHODOLOGY_TAG,
          hasCookieConsent: false,
          hasPrivacyPolicy: false,
          hasWithdrawalSignal: false,
          aiChatbotDetected: false,
          aiArt50Disclosure: false,
          dnsMx: false,
          dnsSpf: false,
          dnsDmarc: false,
          gaps: ['UNREACHABLE_DOMAIN'],
          error: err.message,
          auditedAt: new Date().toISOString()
        });
        if (consecutiveFailures >= MAX_CONSECUTIVE_FAILURES || totalUnchargedFailures >= MAX_UNCHARGED_FAILURES) break;
      }
    }
  } catch (err) {
    runErr = err;
  }
  const exitOut = await session.exit({ actor: 'b2b-ai-act-dns-trust-auditor', processed, cap, totalUnchargedFailures, failed: Boolean(runErr), error: runErr ? runErr.message : null });
  if (runErr) throw runErr;
  return exitOut;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runActor().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
