import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import {
  auditSpfRecord,
  auditDmarcRecord,
  auditDkimRecord,
  auditEmailHeaders,
  auditEmailSpamCompliance,
} from './server.mjs';

// Test 1: SPF, DMARC, DKIM unit checks
const spfBad = auditSpfRecord(
  'v=spf1 include:a.com include:b.com include:c.com include:d.com include:e.com include:f.com include:g.com include:h.com include:i.com include:j.com include:k.com ptr +all'
);
assert.equal(spfBad.valid, false);
assert.ok(spfBad.dnsLookups > 10);
assert.ok(spfBad.issues.some((i) => i.id === 'SPF-006'));
assert.ok(spfBad.issues.some((i) => i.id === 'SPF-008'));
assert.ok(spfBad.issues.some((i) => i.id === 'SPF-010'));

const spfGood = auditSpfRecord('v=spf1 include:_spf.google.com ip4:203.0.113.10 -all');
assert.equal(spfGood.valid, true);
assert.equal(spfGood.score, 100);
assert.equal(spfGood.dnsLookups, 1);

const dmarcGood = auditDmarcRecord('v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:dmarc@example.com');
assert.equal(dmarcGood.valid, true);
assert.equal(dmarcGood.bimiEligible, true);
assert.equal(dmarcGood.score, 100);

const fake2048Key = Buffer.alloc(294, 0x30).toString('base64');
const dkim2048 = auditDkimRecord(`v=DKIM1; k=rsa; p=${fake2048Key}`);
assert.equal(dkim2048.valid, true);
assert.equal(dkim2048.estimatedKeyBits, 2048);
assert.equal(dkim2048.score, 100);

console.log('TEST 1 PASS: SPF/DMARC/DKIM core audits');

// Test 2: Headers & Spam Compliance
const hdrBad = auditEmailHeaders(`From: Billing <billing@acme.com>
Return-Path: <bounce@mailer-xyz.net>
Authentication-Results: mx.google.com; spf=fail; dkim=pass; dmarc=fail
Subject: Invoice`);
assert.ok(hdrBad.issues.some((i) => i.id === 'HDR-004'));
assert.ok(hdrBad.issues.some((i) => i.id === 'HDR-007'));
assert.ok(hdrBad.issues.some((i) => i.id === 'HDR-010'));

const spamBad = auditEmailSpamCompliance({
  subject: 'ACT NOW!!! 100% FREE GUARANTEED WINNER!!',
  body: 'Click here: https://bit.ly/free-cash',
  isBulkMarketing: true,
});
assert.ok(spamBad.spamRiskScore >= 70);
assert.ok(spamBad.issues.some((i) => i.id === 'SPAM-002'));
assert.ok(spamBad.issues.some((i) => i.id === 'SPAM-006'));
assert.ok(spamBad.issues.some((i) => i.id === 'SPAM-009'));

console.log('TEST 2 PASS: RFC 5322 Headers & Spam Compliance audits');

// Test 3: Live MCP stdio JSON-RPC handshake + tools/list + tools/call
const child = spawn(process.execPath, ['server.mjs'], {
  cwd: new URL('.', import.meta.url),
  stdio: ['pipe', 'pipe', 'pipe'],
});

const responses = [];
child.stdout.setEncoding('utf8');
child.stdout.on('data', (chunk) => {
  for (const line of chunk.split('\n').filter(Boolean)) {
    responses.push(JSON.parse(line));
  }
});

const sendReq = (obj) => child.stdin.write(JSON.stringify(obj) + '\n');
sendReq({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
sendReq({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
sendReq({
  jsonrpc: '2.0',
  id: 3,
  method: 'tools/call',
  params: { name: 'audit_spf_record', arguments: { record: 'v=spf1 include:_spf.google.com -all' } },
});
child.stdin.end();

await new Promise((resolve) => child.on('close', resolve));
assert.equal(responses.length, 3);
assert.equal(responses[1].result.tools.length, 5);
const parsed = JSON.parse(responses[2].result.content[0].text);
assert.equal(parsed.score, 100);
console.log('TEST 3 PASS: MCP stdio JSON-RPC (5 tools verified)');
