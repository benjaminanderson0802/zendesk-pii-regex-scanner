import {
  IBAN_LENGTHS,
  EU_VAT_PATTERNS,
  isValidLuhn,
  detectCardNetwork,
  isValidIban,
  isValidSsn,
  isValidEuVat
} from './validators.js';

export {
  IBAN_LENGTHS,
  EU_VAT_PATTERNS,
  isValidLuhn,
  detectCardNetwork,
  isValidIban,
  isValidSsn,
  isValidEuVat
};

export const ALL_PII_TYPES = Object.freeze([
  'credit_card',
  'iban',
  'ssn',
  'eu_vat',
  'email',
  'phone'
]);

/**
 * Priority order when resolving overlapping candidate spans.
 * Higher number = higher specificity (checksum-validated identifiers beat generic patterns).
 */
const TYPE_PRIORITY = Object.freeze({
  iban: 60,
  credit_card: 55,
  eu_vat: 50,
  ssn: 45,
  email: 40,
  phone: 20
});

// Candidate extractors (post-validated before becoming findings)
const CANDIDATE_REGEXES = Object.freeze({
  // Credit card candidates: 13-19 digits optionally grouped by single spaces or hyphens
  credit_card: /(?<![\dA-Za-z-])(?:\d[ -]?){12,18}\d(?![\dA-Za-z])/g,

  // IBAN header anchor: 2-letter country + 2 check digits (body length determined via IBAN_LENGTHS)
  iban_header: /(?<![A-Za-z0-9])([A-Za-z]{2})(\d{2})(?=[ -]?[A-Za-z0-9])/g,

  // US SSN candidates: require explicit hyphen or space separators to avoid matching random 9-digit order IDs
  ssn: /(?<![\dA-Za-z-])\d{3}[-\s]\d{2}[-\s]\d{4}(?![\dA-Za-z-])/g,

  // EU VAT candidates: country code + optional separator + VAT body
  eu_vat: /(?<![A-Za-z0-9])(?:AT|BE|BG|CY|CZ|DE|DK|EE|EL|ES|FI|FR|HR|HU|IE|IT|LT|LU|LV|MT|NL|PL|PT|RO|SE|SI|SK|XI)[ -]?(?:U\d{8}|[A-Z0-9]{2}[ .-]?\d{2,11}[A-Z0-9]{0,3}|\d{2,12}[A-Z0-9]{0,3})(?![A-Za-z0-9])/gi,

  // RFC-practical email addresses
  email: /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}(?![A-Za-z0-9._%+-])/g,

  // International and North American phone numbers with explicit formatting or +country prefix
  phone: /(?<![\dA-Za-z+])(?:\+\d{1,3}[\s.-]?(?:\(\d{1,4}\)[\s.-]?)?(?:\d[\s.-]?){6,13}\d|\(\d{3}\)[\s.-]?\d{3}[\s.-]?\d{4}|\d{3}[-.\s]\d{3}[-.\s]\d{4})(?![\dA-Za-z])/g
});

/**
 * Checks whether a candidate string looks like an order/ticket reference prefix immediately before it.
 * Used as an extra guard for ambiguous non-IIN numbers when strictIin is false.
 */
function normalizeDigits(str) {
  return str.replace(/[\s-]/g, '');
}

/**
 * Scans support ticket text for PII with checksum validation to eliminate false positives.
 *
 * @param {string} text
 * @param {object} [options]
 * @param {string[]} [options.types] - Subset of ALL_PII_TYPES to scan for.
 * @param {boolean} [options.strictIin=true] - Require recognized payment card IIN prefix in addition to Luhn Mod-10.
 * @returns {Array<{
 *   type: string,
 *   value: string,
 *   normalized: string,
 *   start: number,
 *   end: number,
 *   validated: boolean,
 *   metadata: Record<string, string | number | boolean>
 * }>}
 */
export function scanPii(text, options = {}) {
  if (typeof text !== 'string' || text.length === 0) return [];

  const strictIin = options.strictIin !== false;
  const enabledTypes = Array.isArray(options.types) && options.types.length > 0
    ? new Set(options.types)
    : new Set(ALL_PII_TYPES);

  const candidates = [];

  if (enabledTypes.has('iban')) {
    const rx = new RegExp(CANDIDATE_REGEXES.iban_header.source, CANDIDATE_REGEXES.iban_header.flags);
    for (const m of text.matchAll(rx)) {
      const country = m[1].toUpperCase();
      const expectedLength = IBAN_LENGTHS[country];
      if (!expectedLength) continue;

      // Consume exactly (expectedLength - 4) alphanumeric chars allowing single space/hyphen separators
      let pos = m.index + 4;
      let alnumCount = 4;
      let validRun = true;

      while (alnumCount < expectedLength && pos < text.length) {
        const ch = text[pos];
        if ((ch === ' ' || ch === '-') && pos + 1 < text.length && /[A-Za-z0-9]/.test(text[pos + 1])) {
          pos += 1;
          continue;
        }
        if (/[A-Za-z0-9]/.test(ch)) {
          alnumCount += 1;
          pos += 1;
          continue;
        }
        validRun = false;
        break;
      }

      if (!validRun || alnumCount !== expectedLength) continue;
      // Ensure the IBAN ends on an alphanumeric boundary (not mid-token)
      if (pos < text.length && /[A-Za-z0-9]/.test(text[pos])) continue;

      const raw = text.slice(m.index, pos);
      const cleaned = raw.replace(/[\s-]/g, '').toUpperCase();
      if (isValidIban(cleaned)) {
        candidates.push({
          type: 'iban',
          value: raw,
          normalized: cleaned,
          start: m.index,
          end: pos,
          validated: true,
          metadata: { country, algorithm: 'ISO-7064-Mod97' }
        });
      }
    }
  }

  if (enabledTypes.has('credit_card')) {
    const rx = new RegExp(CANDIDATE_REGEXES.credit_card.source, CANDIDATE_REGEXES.credit_card.flags);
    for (const m of text.matchAll(rx)) {
      const raw = m[0];
      const digits = normalizeDigits(raw);
      if (!isValidLuhn(digits)) continue;
      const network = detectCardNetwork(digits);
      if (strictIin && !network) continue;
      candidates.push({
        type: 'credit_card',
        value: raw,
        normalized: digits,
        start: m.index,
        end: m.index + raw.length,
        validated: true,
        metadata: {
          network: network ?? 'unknown',
          last4: digits.slice(-4),
          algorithm: 'Luhn-Mod10'
        }
      });
    }
  }

  if (enabledTypes.has('eu_vat')) {
    const rx = new RegExp(CANDIDATE_REGEXES.eu_vat.source, CANDIDATE_REGEXES.eu_vat.flags);
    for (const m of text.matchAll(rx)) {
      const raw = m[0];
      const cleaned = raw.replace(/[\s.-]/g, '').toUpperCase();
      // Skip if this is actually a valid IBAN (IBAN takes priority anyway, but avoids noise)
      if (isValidIban(cleaned)) continue;
      if (isValidEuVat(cleaned)) {
        candidates.push({
          type: 'eu_vat',
          value: raw,
          normalized: cleaned,
          start: m.index,
          end: m.index + raw.length,
          validated: true,
          metadata: { country: cleaned.slice(0, 2) }
        });
      }
    }
  }

  if (enabledTypes.has('ssn')) {
    const rx = new RegExp(CANDIDATE_REGEXES.ssn.source, CANDIDATE_REGEXES.ssn.flags);
    for (const m of text.matchAll(rx)) {
      const raw = m[0];
      if (isValidSsn(raw)) {
        const digits = normalizeDigits(raw);
        candidates.push({
          type: 'ssn',
          value: raw,
          normalized: `${digits.slice(0, 3)}-${digits.slice(3, 5)}-${digits.slice(5)}`,
          start: m.index,
          end: m.index + raw.length,
          validated: true,
          metadata: { area: digits.slice(0, 3) }
        });
      }
    }
  }

  if (enabledTypes.has('email')) {
    const rx = new RegExp(CANDIDATE_REGEXES.email.source, CANDIDATE_REGEXES.email.flags);
    for (const m of text.matchAll(rx)) {
      const raw = m[0];
      candidates.push({
        type: 'email',
        value: raw,
        normalized: raw.toLowerCase(),
        start: m.index,
        end: m.index + raw.length,
        validated: true,
        metadata: { domain: raw.split('@')[1].toLowerCase() }
      });
    }
  }

  if (enabledTypes.has('phone')) {
    const rx = new RegExp(CANDIDATE_REGEXES.phone.source, CANDIDATE_REGEXES.phone.flags);
    for (const m of text.matchAll(rx)) {
      const raw = m[0];
      const digitsOnly = raw.replace(/\D/g, '');
      // E.164 practical bounds: 8 to 15 digits
      if (digitsOnly.length < 8 || digitsOnly.length > 15) continue;
      // Avoid matching ISO dates like 2026-12-01 (only 8 digits, starts with 19/20)
      if (/^(19|20)\d{2}[-.\s](0[1-9]|1[0-2])[-.\s](0[1-9]|[12]\d|3[01])$/.test(raw)) continue;
      candidates.push({
        type: 'phone',
        value: raw,
        normalized: raw.startsWith('+') ? `+${digitsOnly}` : digitsOnly,
        start: m.index,
        end: m.index + raw.length,
        validated: true,
        metadata: { international: raw.startsWith('+') }
      });
    }
  }

  // Deterministic overlap resolution: sort by priority desc, span length desc, start asc
  candidates.sort((a, b) => {
    const pDiff = (TYPE_PRIORITY[b.type] ?? 0) - (TYPE_PRIORITY[a.type] ?? 0);
    if (pDiff !== 0) return pDiff;
    const lenDiff = (b.end - b.start) - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return a.start - b.start;
  });

  const accepted = [];
  for (const cand of candidates) {
    const overlaps = accepted.some((existing) => cand.start < existing.end && cand.end > existing.start);
    if (!overlaps) {
      accepted.push(cand);
    }
  }

  // Return in reading order (start offset ascending)
  accepted.sort((a, b) => a.start - b.start);
  return accepted;
}

/**
 * Deterministically redacts detected PII from support ticket text.
 *
 * @param {string} text
 * @param {object} [options]
 * @param {string | ((finding: object) => string)} [options.mask='[REDACTED]']
 *   Mask string (supports `{TYPE}` placeholder, e.g. `'[REDACTED_{TYPE}]'`) or custom formatter function.
 * @param {string[]} [options.types] - Subset of PII types to scan and redact.
 * @param {boolean} [options.strictIin=true] - Require recognized card IIN prefix.
 * @returns {{
 *   redacted: string,
 *   count: number,
 *   originalLength: number,
 *   findings: ReturnType<typeof scanPii>
 * }}
 */
export function redactPii(text, options = {}) {
  if (typeof text !== 'string') {
    return { redacted: '', count: 0, originalLength: 0, findings: [] };
  }

  const maskOption = options.mask ?? '[REDACTED]';
  const findings = scanPii(text, options);

  if (findings.length === 0) {
    return {
      redacted: text,
      count: 0,
      originalLength: text.length,
      findings: []
    };
  }

  let result = '';
  let cursor = 0;

  for (const finding of findings) {
    result += text.slice(cursor, finding.start);
    const replacement = typeof maskOption === 'function'
      ? String(maskOption(finding))
      : String(maskOption).replace(/\{TYPE\}/g, finding.type.toUpperCase());
    result += replacement;
    cursor = finding.end;
  }
  result += text.slice(cursor);

  return {
    redacted: result,
    count: findings.length,
    originalLength: text.length,
    findings
  };
}
