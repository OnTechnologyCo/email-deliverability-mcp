#!/usr/bin/env node
/**
 * Email Deliverability, SPF/DKIM/DMARC & Spam Compliance MCP Server
 * 100% offline, zero-dependency, zero-network Node.js MCP server (JSON-RPC 2.0 over stdio).
 * Supports RFC 7208 SPF, RFC 7489 DMARC, RFC 6376 DKIM key-bit audit, RFC 5322/8058 headers & spam compliance.
 */

import { createInterface } from 'node:readline';

const SERVER_INFO = {
  name: 'email-deliverability-mcp',
  version: '1.0.0',
};

const PROTOCOL_VERSION = '2024-11-05';

// ── 1. SPF Audit (RFC 7208) ──────────────────────────────────────────────────
export function auditSpfRecord(record) {
  const raw = String(record || '').trim();
  const issues = [];
  const tokens = raw.split(/\s+/).filter(Boolean);

  if (!raw) {
    return {
      score: 0,
      grade: 'F',
      valid: false,
      dnsLookups: 0,
      maxDnsLookups: 10,
      allQualifier: null,
      mechanisms: [],
      issues: [{ id: 'SPF-001', severity: 'critical', message: 'Empty SPF record.' }],
    };
  }

  if (tokens[0].toLowerCase() !== 'v=spf1') {
    issues.push({
      id: 'SPF-002',
      severity: 'critical',
      message: 'SPF record must begin with exact version tag "v=spf1".',
    });
  }

  if (raw.length > 255) {
    issues.push({
      id: 'SPF-003',
      severity: 'medium',
      message: `Record length is ${raw.length} chars (>255). Ensure DNS TXT string chunking is configured properly.`,
    });
  }

  let dnsLookups = 0;
  let allQualifier = null;
  let allCount = 0;
  let redirectCount = 0;
  const seen = new Set();
  const mechanisms = [];

  for (let i = 1; i < tokens.length; i++) {
    const tok = tokens[i];
    const lower = tok.toLowerCase();
    mechanisms.push(tok);

    if (seen.has(lower)) {
      issues.push({
        id: 'SPF-004',
        severity: 'low',
        message: `Duplicate SPF token detected: "${tok}".`,
      });
    }
    seen.add(lower);

    const qMatch = lower.match(/^([+\-~?])?(.+)$/);
    const qualifier = qMatch?.[1] || '+';
    const body = qMatch?.[2] || lower;

    if (body === 'all') {
      allCount++;
      allQualifier = qualifier;
      if (i !== tokens.length - 1) {
        issues.push({
          id: 'SPF-005',
          severity: 'medium',
          message: `"${tok}" should be the rightmost mechanism; trailing tokens are ignored.`,
        });
      }
      if (qualifier === '+') {
        issues.push({
          id: 'SPF-006',
          severity: 'critical',
          message: 'Dangerous "+all" allows ANY IP on the internet to spoof your domain. Change to "-all" or "~all".',
        });
      } else if (qualifier === '?') {
        issues.push({
          id: 'SPF-007',
          severity: 'high',
          message: 'Neutral "?all" provides no spoofing protection. Use "-all" (hardfail) or "~all" (softfail).',
        });
      }
      continue;
    }

    if (body.startsWith('redirect=')) {
      redirectCount++;
      dnsLookups++;
      continue;
    }

    if (body.startsWith('exp=')) {
      continue;
    }

    if (
      body.startsWith('include:') ||
      body === 'a' || body.startsWith('a:') || body.startsWith('a/') ||
      body === 'mx' || body.startsWith('mx:') || body.startsWith('mx/') ||
      body.startsWith('exists:')
    ) {
      dnsLookups++;
    } else if (body === 'ptr' || body.startsWith('ptr:')) {
      dnsLookups++;
      issues.push({
        id: 'SPF-008',
        severity: 'high',
        message: `Deprecated "ptr" mechanism ("${tok}") is forbidden by RFC 7208 due to slow/unreliable reverse DNS.`,
      });
    } else if (body.startsWith('ip4:') || body.startsWith('ip6:')) {
      // Valid zero-lookup mechanism
    } else {
      issues.push({
        id: 'SPF-009',
        severity: 'medium',
        message: `Unrecognized or malformed SPF mechanism: "${tok}".`,
      });
    }
  }

  if (dnsLookups > 10) {
    issues.push({
      id: 'SPF-010',
      severity: 'critical',
      message: `RFC 7208 PermError: ${dnsLookups} DNS-querying mechanisms exceed the hard limit of 10 lookups (nested includes may add even more).`,
    });
  } else if (dnsLookups >= 8) {
    issues.push({
      id: 'SPF-011',
      severity: 'medium',
      message: `High DNS lookup count (${dnsLookups}/10). Nested include records may push this over the 10-lookup PermError limit.`,
    });
  }

  if (allCount === 0 && redirectCount === 0) {
    issues.push({
      id: 'SPF-012',
      severity: 'high',
      message: 'Missing terminal "all" mechanism (or "redirect="). Append "-all" or "~all".',
    });
  }
  if (allCount > 1) {
    issues.push({
      id: 'SPF-013',
      severity: 'high',
      message: `Multiple "all" mechanisms (${allCount}) found in a single SPF record.`,
    });
  }
  if (allCount > 0 && redirectCount > 0) {
    issues.push({
      id: 'SPF-014',
      severity: 'medium',
      message: '"redirect=" is ignored when an "all" mechanism is present.',
    });
  }

  const penalty = issues.reduce(
    (sum, x) => sum + (x.severity === 'critical' ? 35 : x.severity === 'high' ? 20 : x.severity === 'medium' ? 10 : 5),
    0
  );
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';

  return {
    score,
    grade,
    valid: !issues.some((i) => i.severity === 'critical'),
    dnsLookups,
    maxDnsLookups: 10,
    allQualifier,
    mechanisms,
    issues,
  };
}

// ── 2. DMARC Audit (RFC 7489) ────────────────────────────────────────────────
export function auditDmarcRecord(record) {
  const raw = String(record || '').trim();
  const issues = [];

  if (!raw) {
    return {
      score: 0,
      grade: 'F',
      valid: false,
      tags: {},
      issues: [{ id: 'DMARC-001', severity: 'critical', message: 'Empty DMARC record.' }],
    };
  }

  const parts = raw.split(';').map((s) => s.trim()).filter(Boolean);
  const tags = {};
  for (const part of parts) {
    const eq = part.indexOf('=');
    if (eq === -1) {
      issues.push({ id: 'DMARC-002', severity: 'medium', message: `Malformed tag without "=": "${part}".` });
      continue;
    }
    const k = part.slice(0, eq).trim().toLowerCase();
    const v = part.slice(eq + 1).trim();
    tags[k] = v;
  }

  if (tags.v !== 'DMARC1') {
    issues.push({
      id: 'DMARC-003',
      severity: 'critical',
      message: 'DMARC record must start with "v=DMARC1" (case-sensitive).',
    });
  }

  const p = (tags.p || '').toLowerCase();
  if (!p) {
    issues.push({
      id: 'DMARC-004',
      severity: 'critical',
      message: 'Missing required policy tag "p=" (none, quarantine, or reject).',
    });
  } else if (!['none', 'quarantine', 'reject'].includes(p)) {
    issues.push({
      id: 'DMARC-005',
      severity: 'critical',
      message: `Invalid policy value p=${tags.p}. Must be none, quarantine, or reject.`,
    });
  } else if (p === 'none') {
    issues.push({
      id: 'DMARC-006',
      severity: 'medium',
      message: 'Policy is monitoring-only ("p=none"). Upgrade to "p=quarantine" or "p=reject" to actively block domain spoofing.',
    });
  }

  if (tags.pct !== undefined) {
    const pctNum = Number(tags.pct);
    if (Number.isNaN(pctNum) || pctNum < 0 || pctNum > 100) {
      issues.push({ id: 'DMARC-007', severity: 'high', message: `Invalid pct=${tags.pct}; must be 0–100.` });
    } else if (pctNum < 100) {
      issues.push({
        id: 'DMARC-008',
        severity: 'low',
        message: `Partial enforcement (pct=${pctNum}%). Ramp to pct=100 once aggregate reports are clean.`,
      });
    }
  }

  if (!tags.rua) {
    issues.push({
      id: 'DMARC-009',
      severity: 'medium',
      message: 'Missing "rua=" aggregate reporting URI (e.g., rua=mailto:dmarc@yourdomain.com).',
    });
  } else if (!tags.rua.toLowerCase().includes('mailto:')) {
    issues.push({
      id: 'DMARC-010',
      severity: 'high',
      message: `Invalid rua URI "${tags.rua}"; RFC 7489 requires "mailto:" prefix.`,
    });
  }

  if (tags.sp && !['none', 'quarantine', 'reject'].includes(tags.sp.toLowerCase())) {
    issues.push({ id: 'DMARC-011', severity: 'high', message: `Invalid subdomain policy sp=${tags.sp}.` });
  } else if (!tags.sp && p !== 'reject') {
    issues.push({
      id: 'DMARC-012',
      severity: 'low',
      message: 'No explicit subdomain policy ("sp="). Subdomains inherit "p=". Consider setting "sp=reject" if subdomains do not send mail.',
    });
  }

  for (const alignKey of ['adkim', 'aspf']) {
    if (tags[alignKey] && !['r', 's'].includes(tags[alignKey].toLowerCase())) {
      issues.push({
        id: 'DMARC-013',
        severity: 'high',
        message: `Invalid ${alignKey}=${tags[alignKey]}; must be "r" (relaxed) or "s" (strict).`,
      });
    }
  }

  const penalty = issues.reduce(
    (sum, x) => sum + (x.severity === 'critical' ? 35 : x.severity === 'high' ? 20 : x.severity === 'medium' ? 12 : 5),
    0
  );
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';

  return {
    score,
    grade,
    valid: !issues.some((i) => i.severity === 'critical'),
    policy: p || null,
    googleYahooBulkCompliant: tags.v === 'DMARC1' && ['none', 'quarantine', 'reject'].includes(p),
    bimiEligible: tags.v === 'DMARC1' && (p === 'quarantine' || p === 'reject') && (tags.pct === undefined || Number(tags.pct) === 100),
    tags,
    issues,
  };
}

// ── 3. DKIM Audit (RFC 6376 + Key Bit Estimation) ────────────────────────────
export function auditDkimRecord(record) {
  const raw = String(record || '').trim();
  const issues = [];

  if (!raw) {
    return {
      score: 0,
      grade: 'F',
      valid: false,
      keyType: null,
      estimatedKeyBits: 0,
      tags: {},
      issues: [{ id: 'DKIM-001', severity: 'critical', message: 'Empty DKIM record.' }],
    };
  }

  const parts = raw.split(';').map((s) => s.trim()).filter(Boolean);
  const tags = {};
  for (const part of parts) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const k = part.slice(0, eq).trim().toLowerCase();
    const v = part.slice(eq + 1).trim();
    tags[k] = v;
  }

  if (tags.v && tags.v !== 'DKIM1') {
    issues.push({ id: 'DKIM-002', severity: 'critical', message: `Invalid version v=${tags.v}; expected "DKIM1".` });
  }

  const keyType = (tags.k || 'rsa').toLowerCase();
  if (!['rsa', 'ed25519'].includes(keyType)) {
    issues.push({ id: 'DKIM-003', severity: 'high', message: `Unsupported key type k=${keyType}.` });
  }

  if (tags.t && tags.t.toLowerCase().split(':').includes('y')) {
    issues.push({
      id: 'DKIM-004',
      severity: 'medium',
      message: 'Testing mode flag "t=y" is active. Remove "t=y" for production enforcement.',
    });
  }

  let estimatedKeyBits = 0;
  if (tags.p === undefined) {
    issues.push({ id: 'DKIM-005', severity: 'critical', message: 'Missing required public key tag "p=".' });
  } else if (tags.p === '') {
    issues.push({
      id: 'DKIM-006',
      severity: 'high',
      message: 'Empty "p=" indicates a REVOKED DKIM key. Do not sign outgoing mail with this selector.',
    });
  } else {
    const cleaned = tags.p.replace(/\s+/g, '');
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned)) {
      issues.push({ id: 'DKIM-007', severity: 'critical', message: 'Public key "p=" contains invalid Base64 characters.' });
    } else {
      const buf = Buffer.from(cleaned, 'base64');
      if (keyType === 'ed25519') {
        estimatedKeyBits = buf.length * 8;
        if (buf.length !== 32) {
          issues.push({
            id: 'DKIM-008',
            severity: 'high',
            message: `Ed25519 public key should be 32 bytes (256 bits); decoded ${buf.length} bytes.`,
          });
        }
      } else {
        // DER SubjectPublicKeyInfo RSA overhead is ~24-38 bytes
        const modulusBytes = Math.max(0, buf.length - 38);
        if (modulusBytes >= 480) estimatedKeyBits = 4096;
        else if (modulusBytes >= 220) estimatedKeyBits = 2048;
        else if (modulusBytes >= 100) estimatedKeyBits = 1024;
        else estimatedKeyBits = 512;

        if (estimatedKeyBits < 1024) {
          issues.push({
            id: 'DKIM-009',
            severity: 'critical',
            message: `Insecure RSA key (~${estimatedKeyBits}-bit). RFC 8301 requires >=1024-bit and Google/Yahoo recommend 2048-bit.`,
          });
        } else if (estimatedKeyBits === 1024) {
          issues.push({
            id: 'DKIM-010',
            severity: 'medium',
            message: '1024-bit RSA key is legacy. Upgrade to 2048-bit RSA for modern Google/Yahoo/Microsoft deliverability.',
          });
        }
      }
    }
  }

  const penalty = issues.reduce(
    (sum, x) => sum + (x.severity === 'critical' ? 40 : x.severity === 'high' ? 25 : x.severity === 'medium' ? 12 : 5),
    0
  );
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';

  return {
    score,
    grade,
    valid: !issues.some((i) => i.severity === 'critical'),
    keyType,
    estimatedKeyBits,
    tags: Object.fromEntries(Object.entries(tags).map(([k, v]) => [k, k === 'p' && v.length > 32 ? `${v.slice(0, 24)}...(${v.length} chars)` : v])),
    issues,
  };
}

// ── 4. RFC 5322 & RFC 8058 Email Header Audit ────────────────────────────────
export function auditEmailHeaders(rawHeaders) {
  const text = String(rawHeaders || '').replace(/\r\n/g, '\n');
  const unfolded = text.replace(/\n[ \t]+/g, ' ');
  const lines = unfolded.split('\n').filter((l) => l.includes(':'));
  const headers = {};
  let receivedCount = 0;

  for (const line of lines) {
    const idx = line.indexOf(':');
    const name = line.slice(0, idx).trim().toLowerCase();
    const val = line.slice(idx + 1).trim();
    if (name === 'received') receivedCount++;
    if (!headers[name]) headers[name] = [];
    headers[name].push(val);
  }

  const issues = [];
  const extractDomain = (val) => {
    const m = String(val || '').match(/@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
    return m ? m[1].toLowerCase() : null;
  };

  const fromVal = headers['from']?.[0] || '';
  const returnPathVal = headers['return-path']?.[0] || '';
  const replyToVal = headers['reply-to']?.[0] || '';
  const fromDomain = extractDomain(fromVal);
  const returnPathDomain = extractDomain(returnPathVal);
  const replyToDomain = extractDomain(replyToVal);

  if (!fromVal) {
    issues.push({ id: 'HDR-001', severity: 'critical', message: 'Missing required RFC 5322 "From" header.' });
  }
  if (!headers['date']) {
    issues.push({ id: 'HDR-002', severity: 'medium', message: 'Missing RFC 5322 "Date" header.' });
  }
  if (!headers['message-id']) {
    issues.push({ id: 'HDR-003', severity: 'medium', message: 'Missing RFC 5322 "Message-ID" header (major spam signal).' });
  }

  if (fromDomain && returnPathDomain && fromDomain !== returnPathDomain && !returnPathDomain.endsWith('.' + fromDomain)) {
    issues.push({
      id: 'HDR-004',
      severity: 'high',
      message: `SPF alignment mismatch: From domain (${fromDomain}) != Return-Path domain (${returnPathDomain}).`,
    });
  }

  if (fromDomain && replyToDomain && fromDomain !== replyToDomain) {
    issues.push({
      id: 'HDR-005',
      severity: 'low',
      message: `Reply-To domain (${replyToDomain}) differs from From domain (${fromDomain}); may trigger phishing heuristics.`,
    });
  }

  if (!headers['dkim-signature']) {
    issues.push({
      id: 'HDR-006',
      severity: 'high',
      message: 'No "DKIM-Signature" header found. Outbound mail should be DKIM-signed.',
    });
  }

  const authResults = (headers['authentication-results'] || []).join(' ; ').toLowerCase();
  const spfFail = /spf=(fail|softfail|permerror|temperror)/.test(authResults);
  const dkimFail = /dkim=(fail|permerror|temperror)/.test(authResults);
  const dmarcFail = /dmarc=(fail|permerror)/.test(authResults);

  if (spfFail) issues.push({ id: 'HDR-007', severity: 'critical', message: 'Authentication-Results reports SPF failure.' });
  if (dkimFail) issues.push({ id: 'HDR-008', severity: 'critical', message: 'Authentication-Results reports DKIM failure.' });
  if (dmarcFail) issues.push({ id: 'HDR-009', severity: 'critical', message: 'Authentication-Results reports DMARC failure.' });

  const hasListUnsub = Boolean(headers['list-unsubscribe']?.length);
  const hasOneClick = (headers['list-unsubscribe-post'] || []).some((v) =>
    v.toLowerCase().includes('list-unsubscribe=one-click')
  );

  if (!hasListUnsub) {
    issues.push({
      id: 'HDR-010',
      severity: 'medium',
      message: 'Missing "List-Unsubscribe" header (mandatory for Google/Yahoo bulk senders >5,000 emails/day).',
    });
  } else if (!hasOneClick) {
    issues.push({
      id: 'HDR-011',
      severity: 'medium',
      message: 'Missing RFC 8058 "List-Unsubscribe-Post: List-Unsubscribe=One-Click" header.',
    });
  }

  if (receivedCount > 8) {
    issues.push({
      id: 'HDR-012',
      severity: 'low',
      message: `High relay hop count (${receivedCount} Received headers); may increase latency or spam score.`,
    });
  }

  const penalty = issues.reduce(
    (sum, x) => sum + (x.severity === 'critical' ? 30 : x.severity === 'high' ? 18 : x.severity === 'medium' ? 10 : 4),
    0
  );
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';

  return {
    score,
    grade,
    fromDomain,
    returnPathDomain,
    receivedHops: receivedCount,
    hasDkimSignature: Boolean(headers['dkim-signature']),
    hasOneClickUnsubscribe: hasListUnsub && hasOneClick,
    issues,
  };
}

// ── 5. Email Content Spam & CAN-SPAM / GDPR Compliance Audit ─────────────────
const SPAM_PHRASES = [
  '100% free',
  'act now',
  'guaranteed',
  'risk-free',
  'wire transfer',
  'click here',
  'urgent',
  'winner',
  'congratulations',
  'limited time only',
  'no credit check',
  'earn extra cash',
  'make money fast',
  'free money',
  'exclusive deal',
  'buy direct',
  'order now',
  'double your',
];

const SHORTENER_RE = /\bhttps?:\/\/(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|is\.gd|rb\.gy)\//gi;

export function auditEmailSpamCompliance({ subject = '', body = '', isBulkMarketing = true }) {
  const subj = String(subject || '').trim();
  const content = String(body || '');
  const plain = content.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
  const lowerAll = `${subj} ${plain}`.toLowerCase();
  const issues = [];

  if (!subj) {
    issues.push({ id: 'SPAM-001', severity: 'high', message: 'Empty email subject line.' });
  } else {
    const letters = subj.replace(/[^a-zA-Z]/g, '');
    const upper = subj.replace(/[^A-Z]/g, '');
    if (letters.length >= 8 && upper.length / letters.length > 0.5) {
      issues.push({
        id: 'SPAM-002',
        severity: 'high',
        message: 'Subject line uses excessive ALL-CAPS (>50% uppercase letters).',
      });
    }
    if (/[!?]{2,}/.test(subj)) {
      issues.push({
        id: 'SPAM-003',
        severity: 'medium',
        message: 'Subject line contains repeated exclamation/question marks (e.g., "!!" or "??").',
      });
    }
    if (subj.length > 78) {
      issues.push({
        id: 'SPAM-004',
        severity: 'low',
        message: `Long subject line (${subj.length} chars); mobile clients truncate around 45–60 chars.`,
      });
    }
  }

  const matchedPhrases = SPAM_PHRASES.filter((p) => lowerAll.includes(p));
  if (matchedPhrases.length > 0) {
    issues.push({
      id: 'SPAM-005',
      severity: matchedPhrases.length >= 3 ? 'high' : 'medium',
      message: `Spam trigger phrases detected (${matchedPhrases.length}): ${matchedPhrases.join(', ')}.`,
    });
  }

  const shorteners = content.match(SHORTENER_RE) || [];
  if (shorteners.length > 0) {
    issues.push({
      id: 'SPAM-006',
      severity: 'high',
      message: `Public URL shorteners detected (${shorteners.length}). Major ISPs heavily penalize bit.ly/tinyurl links; use branded domains.`,
    });
  }

  const imgCount = (content.match(/<img\b/gi) || []).length;
  if (imgCount > 0 && plain.length < 120) {
    issues.push({
      id: 'SPAM-007',
      severity: 'high',
      message: `Image-heavy email (${imgCount} <img> tags with only ${plain.length} chars of text). Maintain a healthy text-to-image ratio.`,
    });
  }

  const linkCount = (content.match(/https?:\/\/|href=/gi) || []).length;
  if (linkCount > 10) {
    issues.push({
      id: 'SPAM-008',
      severity: 'medium',
      message: `High link density (${linkCount} links/URLs); keep cold/marketing emails concise.`,
    });
  }

  if (isBulkMarketing) {
    if (!/\b(unsubscribe|opt[\s-]?out|manage preferences|수신\s*거부)\b/i.test(lowerAll)) {
      issues.push({
        id: 'SPAM-009',
        severity: 'critical',
        message: 'CAN-SPAM / GDPR violation risk: No visible unsubscribe / opt-out text found in marketing email body.',
      });
    }
    if (!/\b(street|st\.|ave|avenue|blvd|road|rd\.|suite|ste\.|floor|\d{5}|seoul|korea|inc\.|llc|ltd\.)\b/i.test(lowerAll)) {
      issues.push({
        id: 'SPAM-010',
        severity: 'medium',
        message: 'CAN-SPAM requires a valid physical postal address in commercial emails.',
      });
    }
  }

  const riskScore = Math.min(
    100,
    issues.reduce(
      (sum, x) => sum + (x.severity === 'critical' ? 35 : x.severity === 'high' ? 20 : x.severity === 'medium' ? 12 : 5),
      0
    )
  );
  const deliverabilityScore = 100 - riskScore;
  const grade = deliverabilityScore >= 90 ? 'A' : deliverabilityScore >= 75 ? 'B' : deliverabilityScore >= 60 ? 'C' : deliverabilityScore >= 40 ? 'D' : 'F';

  return {
    deliverabilityScore,
    spamRiskScore: riskScore,
    grade,
    matchedSpamPhrases: matchedPhrases,
    shortenerCount: shorteners.length,
    plainTextLength: plain.length,
    issues,
  };
}

// ── MCP Tool Definitions ─────────────────────────────────────────────────────
const TOOLS = [
  {
    name: 'audit_spf_record',
    description: 'Audit an SPF TXT record (RFC 7208) offline: counts DNS lookups against the 10-lookup PermError limit, flags +all/?all/deprecated ptr, duplicate tokens, and 255-char chunking.',
    inputSchema: {
      type: 'object',
      properties: {
        record: { type: 'string', description: 'Raw SPF TXT record string (e.g. "v=spf1 include:_spf.google.com ~all").' },
      },
      required: ['record'],
    },
  },
  {
    name: 'audit_dmarc_record',
    description: 'Audit a DMARC TXT record (RFC 7489) offline: checks v=DMARC1, p/sp policies, pct, rua/ruf URIs, adkim/aspf alignment, Google/Yahoo bulk-sender compliance & BIMI eligibility.',
    inputSchema: {
      type: 'object',
      properties: {
        record: { type: 'string', description: 'Raw DMARC TXT record string (e.g. "v=DMARC1; p=reject; rua=mailto:dmarc@example.com").' },
      },
      required: ['record'],
    },
  },
  {
    name: 'audit_dkim_record',
    description: 'Audit a DKIM TXT record (RFC 6376) offline: validates v=DKIM1, key type (RSA/Ed25519), testing mode t=y, revoked keys, and decodes Base64 public key to estimate RSA bit size (512/1024/2048/4096-bit).',
    inputSchema: {
      type: 'object',
      properties: {
        record: { type: 'string', description: 'Raw DKIM TXT record string (e.g. "v=DKIM1; k=rsa; p=MIIBIjAN...").' },
      },
      required: ['record'],
    },
  },
  {
    name: 'audit_email_headers',
    description: 'Audit raw RFC 5322 email headers offline: checks From/Return-Path SPF alignment, DKIM-Signature, Authentication-Results failures, relay hops, and RFC 8058 One-Click List-Unsubscribe.',
    inputSchema: {
      type: 'object',
      properties: {
        headers: { type: 'string', description: 'Raw email header block (e.g. from Gmail Show Original or .eml file).' },
      },
      required: ['headers'],
    },
  },
  {
    name: 'audit_email_spam_compliance',
    description: 'Audit email subject and HTML/text body offline for spam trigger phrases, ALL-CAPS, URL shorteners, image-to-text ratio, and CAN-SPAM/GDPR unsubscribe & postal address compliance.',
    inputSchema: {
      type: 'object',
      properties: {
        subject: { type: 'string', description: 'Email subject line.' },
        body: { type: 'string', description: 'Email body (HTML or plain text).' },
        isBulkMarketing: { type: 'boolean', description: 'Whether CAN-SPAM/GDPR bulk marketing rules apply (default: true).' },
      },
      required: ['subject', 'body'],
    },
  },
];

// ── JSON-RPC 2.0 Stdio Transport ─────────────────────────────────────────────
function send(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

function handleRequest(req) {
  const { id, method, params } = req;

  if (method === 'initialize') {
    return send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      },
    });
  }

  if (method === 'notifications/initialized') {
    return;
  }

  if (method === 'tools/list') {
    return send({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
  }

  if (method === 'tools/call') {
    const name = params?.name;
    const args = params?.arguments || {};
    try {
      let data;
      if (name === 'audit_spf_record') data = auditSpfRecord(args.record);
      else if (name === 'audit_dmarc_record') data = auditDmarcRecord(args.record);
      else if (name === 'audit_dkim_record') data = auditDkimRecord(args.record);
      else if (name === 'audit_email_headers') data = auditEmailHeaders(args.headers);
      else if (name === 'audit_email_spam_compliance') {
        data = auditEmailSpamCompliance({
          subject: args.subject,
          body: args.body,
          isBulkMarketing: args.isBulkMarketing !== false,
        });
      } else {
        return send({
          jsonrpc: '2.0',
          id,
          error: { code: -32601, message: `Unknown tool: ${name}` },
        });
      }
      return send({
        jsonrpc: '2.0',
        id,
        result: { content: [{ type: 'text', text: JSON.stringify(data, null, 2) }] },
      });
    } catch (err) {
      return send({
        jsonrpc: '2.0',
        id,
        result: {
          isError: true,
          content: [{ type: 'text', text: `Error: ${err.message}` }],
        },
      });
    }
  }

  if (id !== undefined) {
    send({
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    });
  }
}

const isMain = process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop());
if (isMain) {
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      handleRequest(JSON.parse(trimmed));
    } catch {
      send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
    }
  });
}
