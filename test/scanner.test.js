import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import {
  isValidLuhn,
  detectCardNetwork,
  isValidIban,
  isValidSsn,
  isValidEuVat,
  scanPii,
  redactPii
} from '../src/index.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const CLI_PATH = join(__dirname, '..', 'bin', 'cli.js');

describe('Luhn Mod-10 & Credit Card PAN validation', () => {
  it('validates standard Visa, Mastercard, Amex, and Discover test PANs', () => {
    assert.equal(isValidLuhn('4111 1111 1111 1111'), true);
    assert.equal(isValidLuhn('5500-0000-0000-0004'), true);
    assert.equal(isValidLuhn('378282246310005'), true);
    assert.equal(isValidLuhn('6011-1111-1111-1117'), true);

    assert.equal(detectCardNetwork('4111 1111 1111 1111'), 'visa');
    assert.equal(detectCardNetwork('5500-0000-0000-0004'), 'mastercard');
    assert.equal(detectCardNetwork('378282246310005'), 'amex');
    assert.equal(detectCardNetwork('6011-1111-1111-1117'), 'discover');
  });

  it('rejects PANs with invalid Luhn check digits', () => {
    assert.equal(isValidLuhn('4111 1111 1111 1112'), false);
    assert.equal(isValidLuhn('5500-0000-0000-0005'), false);
    assert.equal(isValidLuhn('378282246310006'), false);
    assert.equal(isValidLuhn('0000000000000000'), false);
  });

  it('does not false-positive on 16-digit order numbers or tracking IDs', () => {
    // 1000-2000-3000-4000 (invalid Luhn + invalid IIN)
    // 9876-5432-1098-7650 (non-card IIN 9xxx even if Luhn-valid!)
    // 4111-1111-1111-1112 (Visa prefix but fails Luhn)
    const ticket = [
      'Order #1000-2000-3000-4000 shipped via DHL.',
      'Warehouse tracking 9876-5432-1098-7654 and RMA 4111-1111-1111-1112.',
      'Internal batch 7992739871399911 (non-card prefix).'
    ].join(' ');
    const findings = scanPii(ticket, { types: ['credit_card'] });
    assert.equal(findings.length, 0);
  });

  it('detects grouped and ungrouped credit cards with network metadata', () => {
    const ticket = 'Charged twice on Visa 4532-0151-1283-0366 and Amex 3782 822463 10005.';
    const findings = scanPii(ticket, { types: ['credit_card'] });
    assert.equal(findings.length, 2);
    assert.equal(findings[0].metadata.network, 'visa');
    assert.equal(findings[0].metadata.last4, '0366');
    assert.equal(findings[1].metadata.network, 'amex');
    assert.equal(findings[1].metadata.last4, '0005');
  });
});

describe('ISO 7064 Mod-97 IBAN validation', () => {
  it('validates real-format EU/SEPA IBANs across multiple countries', () => {
    assert.equal(isValidIban('DE89 3704 0044 0532 0130 00'), true);
    assert.equal(isValidIban('FR76 3000 6000 0112 3456 7890 189'), true);
    assert.equal(isValidIban('NL91 ABNA 0417 1643 00'), true);
    assert.equal(isValidIban('ES91 2100 0418 4502 0005 1332'), true);
    assert.equal(isValidIban('GB29 NWBK 6016 1331 9268 19'), true);
    assert.equal(isValidIban('CH93 0076 2011 6238 5295 7'), true);
  });

  it('rejects IBANs with corrupted Mod-97 check digits or wrong country length', () => {
    // Flip last digit of valid DE IBAN -> Mod-97 != 1
    assert.equal(isValidIban('DE89 3704 0044 0532 0130 01'), false);
    // Flip check digits of valid FR IBAN
    assert.equal(isValidIban('FR77 3000 6000 0112 3456 7890 189'), false);
    // Wrong length for DE (21 instead of 22)
    assert.equal(isValidIban('DE89 3704 0044 0532 0130 0'), false);
    // Unknown country code
    assert.equal(isValidIban('ZZ89 3704 0044 0532 0130 00'), false);
  });

  it('scans valid IBANs in ticket text without triggering phone or EU VAT overlap', () => {
    const ticket = 'Please wire refund to DE89 3704 0044 0532 0130 00 (ignore typo DE89 3704 0044 0532 0130 01).';
    const findings = scanPii(ticket);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].type, 'iban');
    assert.equal(findings[0].normalized, 'DE89370400440532013000');
    assert.equal(findings[0].metadata.country, 'DE');
    assert.equal(ticket.slice(findings[0].start, findings[0].end), findings[0].value);
  });

  it('extracts grouped IBANs cleanly when immediately followed by short prose words', () => {
    const ticket = 'Refund IBAN DE89 3704 0044 0532 0130 00 for order 1000-2000-3000-4000 and FR76 3000 6000 0112 3456 7890 189 via SEPA.';
    const res = redactPii(ticket);
    assert.equal(res.count, 2);
    assert.deepEqual(
      res.findings.map((f) => f.normalized),
      ['DE89370400440532013000', 'FR7630006000011234567890189']
    );
    assert.equal(res.redacted, 'Refund IBAN [REDACTED] for order 1000-2000-3000-4000 and [REDACTED] via SEPA.');
  });
});

describe('US SSN validation', () => {
  it('validates properly formatted SSNs in valid SSA ranges', () => {
    assert.equal(isValidSsn('123-45-6789'), true);
    assert.equal(isValidSsn('234 56 7890'), true);
    assert.equal(isValidSsn('899-99-9999'), true);
  });

  it('rejects invalid SSA area, group, and serial ranges', () => {
    assert.equal(isValidSsn('000-45-6789'), false); // area 000
    assert.equal(isValidSsn('666-45-6789'), false); // area 666
    assert.equal(isValidSsn('900-45-6789'), false); // area 900-999
    assert.equal(isValidSsn('987-65-4321'), false); // area >= 900
    assert.equal(isValidSsn('123-00-6789'), false); // group 00
    assert.equal(isValidSsn('123-45-0000'), false); // serial 0000
  });

  it('scans valid SSNs and ignores invalid ranges in ticket text', () => {
    const ticket = 'Applicant SSN 234-56-7890; placeholder 666-12-3456 and 000-11-2222 should be ignored.';
    const findings = scanPii(ticket, { types: ['ssn'] });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].value, '234-56-7890');
    assert.equal(findings[0].normalized, '234-56-7890');
  });
});

describe('EU VAT number validation', () => {
  it('validates EU VAT numbers across DE, FR, NL, ES, IT, AT, BE, IE, PL', () => {
    const samples = [
      'DE123456789',
      'FRAB123456789',
      'NL123456789B01',
      'ESA1234567B',
      'IT12345678901',
      'ATU12345678',
      'BE0123456789',
      'IE1234567FA',
      'PL1234567890'
    ];
    for (const vat of samples) {
      assert.equal(isValidEuVat(vat), true, `Expected ${vat} to be valid`);
    }
  });

  it('rejects malformed EU VAT numbers', () => {
    assert.equal(isValidEuVat('DE12345'), false);
    assert.equal(isValidEuVat('NL123456789A01'), false);
    assert.equal(isValidEuVat('AT12345678'), false); // missing U
    assert.equal(isValidEuVat('US123456789'), false);
  });

  it('extracts multiple EU VAT numbers from a B2B support ticket', () => {
    const ticket = 'Update invoice VAT from DE123456789 to NL123456789B01 (subsidiary ATU12345678).';
    const findings = scanPii(ticket, { types: ['eu_vat'] });
    assert.equal(findings.length, 3);
    assert.deepEqual(
      findings.map((f) => f.normalized),
      ['DE123456789', 'NL123456789B01', 'ATU12345678']
    );
  });
});

describe('Email & international phone scanning', () => {
  it('detects email addresses and international/US phone numbers', () => {
    const ticket = 'Contact anna.mueller@example.de or call +49 30 12345678 / (415) 555-0199.';
    const findings = scanPii(ticket);
    assert.deepEqual(
      findings.map((f) => f.type),
      ['email', 'phone', 'phone']
    );
    assert.equal(findings[0].normalized, 'anna.mueller@example.de');
    assert.equal(findings[1].normalized, '+493012345678');
    assert.equal(findings[2].normalized, '4155550199');
  });

  it('does not confuse ISO dates with phone numbers', () => {
    const ticket = 'Scheduled maintenance on 2026-12-01 and 2025-07-15.';
    const findings = scanPii(ticket, { types: ['phone'] });
    assert.equal(findings.length, 0);
  });
});

describe('Deterministic redaction & offset integrity', () => {
  it('redacts mixed PII ticket with default [REDACTED] mask and exact offsets', () => {
    const ticket = [
      'Hi team, my email is jane.doe@acme.example,',
      'my card is 4111-1111-1111-1111,',
      'my IBAN is DE89 3704 0044 0532 0130 00,',
      'VAT DE123456789,',
      'and SSN 234-56-7890.',
      'Order #1000-2000-3000-4000 is delayed.'
    ].join(' ');

    const res = redactPii(ticket, { mask: '[REDACTED]' });
    assert.equal(res.count, 5);
    assert.equal(res.originalLength, ticket.length);
    for (const f of res.findings) {
      assert.equal(ticket.slice(f.start, f.end), f.value);
    }
    assert.ok(!res.redacted.includes('4111-1111-1111-1111'));
    assert.ok(!res.redacted.includes('DE89 3704 0044 0532 0130 00'));
    assert.ok(!res.redacted.includes('234-56-7890'));
    assert.ok(res.redacted.includes('Order #1000-2000-3000-4000 is delayed.'));
  });

  it('supports typed {TYPE} placeholder and custom mask callbacks', () => {
    const ticket = 'Email bob@test.io with card 4111 1111 1111 1111.';

    const typed = redactPii(ticket, { mask: '[REDACTED_{TYPE}]' });
    assert.equal(typed.redacted, 'Email [REDACTED_EMAIL] with card [REDACTED_CREDIT_CARD].');

    const custom = redactPii(ticket, {
      mask: (f) => (f.type === 'credit_card' ? `****-${f.metadata.last4}` : '[HIDDEN]')
    });
    assert.equal(custom.redacted, 'Email [HIDDEN] with card ****-1111.');
  });

  it('returns input unchanged when no PII is present', () => {
    const clean = 'Hello! Order #ORD-991822 arrived damaged. Can we replace unit #2?';
    const res = redactPii(clean);
    assert.equal(res.count, 0);
    assert.equal(res.redacted, clean);
    assert.deepEqual(res.findings, []);
  });

  it('respects strictIin: false when scanning custom Luhn-valid numbers', () => {
    // 799273987139991 is 15 digits; let's use a 16-digit non-card prefix that passes Luhn: 9000000000000001
    // Check Luhn: 9*2=18->9, 0..0, 1 -> sum=10 -> valid Luhn!
    assert.equal(isValidLuhn('9000000000000001'), true);
    assert.equal(scanPii('ID 9000000000000001', { types: ['credit_card'], strictIin: true }).length, 0);
    assert.equal(scanPii('ID 9000000000000001', { types: ['credit_card'], strictIin: false }).length, 1);
  });
});

describe('CLI integration', () => {
  it('outputs JSON with findings and redacted text via --text --json', () => {
    const out = execFileSync(process.execPath, [
      CLI_PATH,
      '--text',
      'Refund to DE89 3704 0044 0532 0130 00',
      '--json'
    ], { encoding: 'utf8' });

    const parsed = JSON.parse(out);
    assert.equal(parsed.count, 1);
    assert.equal(parsed.findings[0].type, 'iban');
    assert.equal(parsed.redacted, 'Refund to [REDACTED]');
  });

  it('exits with code 2 when --exit-code is set and PII is detected', () => {
    let exitCode = 0;
    try {
      execFileSync(process.execPath, [
        CLI_PATH,
        '--text',
        'Card 4111-1111-1111-1111',
        '--exit-code'
      ], { encoding: 'utf8', stdio: 'pipe' });
    } catch (err) {
      exitCode = err.status;
    }
    assert.equal(exitCode, 2);
  });
});
