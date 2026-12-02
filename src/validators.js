/**
 * Cryptographic & structural validators for PII entities.
 * Zero runtime dependencies — pure ES2022 / Node 20+.
 */

/**
 * ISO 13616 IBAN lengths by two-letter ISO 3166-1 alpha-2 country code.
 * Covers all EU/EEA/SEPA countries plus UK, Switzerland, and major banking jurisdictions.
 */
export const IBAN_LENGTHS = Object.freeze({
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22,
  BH: 22, BI: 27, BR: 29, BY: 28, CH: 21, CR: 22, CY: 28, CZ: 24,
  DE: 22, DJ: 27, DK: 18, DO: 28, EE: 20, EG: 29, ES: 24, FI: 18,
  FK: 18, FO: 18, FR: 27, GB: 22, GE: 22, GI: 23, GL: 18, GR: 27,
  GT: 28, HR: 21, HU: 28, IE: 22, IL: 23, IQ: 23, IS: 26, IT: 27,
  JO: 30, KW: 30, KZ: 20, LB: 28, LC: 32, LI: 21, LT: 20, LU: 20,
  LV: 21, LY: 25, MC: 27, MD: 24, ME: 22, MK: 19, MN: 20, MR: 27,
  MT: 31, MU: 30, NI: 28, NL: 18, NO: 15, OM: 23, PK: 24, PL: 28,
  PS: 29, PT: 25, QA: 29, RO: 24, RS: 22, RU: 33, SA: 24, SC: 31,
  SD: 18, SE: 24, SI: 19, SK: 24, SM: 27, SO: 23, ST: 25, SV: 28,
  TL: 23, TN: 24, TR: 26, UA: 29, VA: 22, VG: 24, XK: 20, YE: 30
});

/**
 * EU/XI VAT number format patterns (normalized: uppercase, no separators).
 */
export const EU_VAT_PATTERNS = Object.freeze({
  AT: /^ATU\d{8}$/,
  BE: /^BE[01]\d{9}$/,
  BG: /^BG\d{9,10}$/,
  CY: /^CY\d{8}[A-Z]$/,
  CZ: /^CZ\d{8,10}$/,
  DE: /^DE\d{9}$/,
  DK: /^DK\d{8}$/,
  EE: /^EE\d{9}$/,
  EL: /^EL\d{9}$/,
  ES: /^ES[A-Z0-9]\d{7}[A-Z0-9]$/,
  FI: /^FI\d{8}$/,
  FR: /^FR[A-HJ-NP-Z0-9]{2}\d{9}$/,
  HR: /^HR\d{11}$/,
  HU: /^HU\d{8}$/,
  IE: /^IE(\d{7}[A-Z]{1,2}|\d[A-Z+*]\d{5}[A-Z])$/,
  IT: /^IT\d{11}$/,
  LT: /^LT(\d{9}|\d{12})$/,
  LU: /^LU\d{8}$/,
  LV: /^LV\d{11}$/,
  MT: /^MT\d{8}$/,
  NL: /^NL\d{9}B\d{2}$/,
  PL: /^PL\d{10}$/,
  PT: /^PT\d{9}$/,
  RO: /^RO\d{2,10}$/,
  SE: /^SE\d{12}$/,
  SI: /^SI\d{8}$/,
  SK: /^SK\d{10}$/,
  XI: /^XI(\d{9}|\d{12}|GD\d{3}|HA\d{3})$/
});

/**
 * Validates a numeric string with the ISO/IEC 7812 Luhn Mod-10 checksum.
 *
 * @param {string} raw
 * @returns {boolean}
 */
export function isValidLuhn(raw) {
  if (typeof raw !== 'string') return false;
  const digits = raw.replace(/[\s-]/g, '');
  if (!/^\d{13,19}$/.test(digits)) return false;
  // Reject trivial repeated-digit strings like 0000000000000000
  if (/^(\d)\1+$/.test(digits)) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

/**
 * Detects major payment card network from a digits-only PAN.
 * Returns null if the IIN prefix and length do not match a recognized card network.
 *
 * @param {string} raw
 * @returns {string | null}
 */
export function detectCardNetwork(raw) {
  if (typeof raw !== 'string') return null;
  const digits = raw.replace(/[\s-]/g, '');
  if (!/^\d{13,19}$/.test(digits)) return null;

  if (/^4(\d{12}|\d{15}|\d{18})$/.test(digits)) return 'visa';
  if (/^(5[1-5]\d{14}|2(22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12})$/.test(digits)) return 'mastercard';
  if (/^3[47]\d{13}$/.test(digits)) return 'amex';
  if (/^(6011\d{12}|65\d{14}|64[4-9]\d{13})$/.test(digits)) return 'discover';
  if (/^3(0[0-5]|[68]\d)\d{11}$/.test(digits)) return 'diners';
  if (/^35(2[89]|[3-8]\d)\d{12}$/.test(digits)) return 'jcb';
  if (/^(62\d{14,17})$/.test(digits)) return 'unionpay';
  if (/^(50|5[6-9]|6[0-9])\d{10,17}$/.test(digits)) return 'maestro';

  return null;
}

/**
 * Validates an IBAN using ISO 13616 country lengths and ISO 7064 Mod-97-10 checksum.
 *
 * @param {string} raw
 * @returns {boolean}
 */
export function isValidIban(raw) {
  if (typeof raw !== 'string') return false;
  const cleaned = raw.replace(/[\s-]/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(cleaned)) return false;

  const country = cleaned.slice(0, 2);
  const expectedLength = IBAN_LENGTHS[country];
  if (!expectedLength || cleaned.length !== expectedLength) return false;

  // Rearrange: move first 4 chars to the end
  const rearranged = cleaned.slice(4) + cleaned.slice(0, 4);

  // Convert letters A-Z to 10-35 and compute Mod-97 using BigInt
  let numeric = '';
  for (let i = 0; i < rearranged.length; i++) {
    const code = rearranged.charCodeAt(i);
    if (code >= 65 && code <= 90) {
      numeric += String(code - 55);
    } else {
      numeric += rearranged[i];
    }
  }

  return BigInt(numeric) % 97n === 1n;
}

/**
 * Validates a US Social Security Number format and excludes invalid SSA ranges.
 * Invalid ranges:
 * - Area number: 000, 666, or 900-999
 * - Group number: 00
 * - Serial number: 0000
 *
 * @param {string} raw
 * @returns {boolean}
 */
export function isValidSsn(raw) {
  if (typeof raw !== 'string') return false;
  const match = raw.trim().match(/^(\d{3})[-\s]?(\d{2})[-\s]?(\d{4})$/);
  if (!match) return false;

  const area = Number(match[1]);
  const group = Number(match[2]);
  const serial = Number(match[3]);

  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0) return false;
  if (serial === 0) return false;

  return true;
}

/**
 * Validates an EU/XI VAT identification number against country-specific syntax rules.
 *
 * @param {string} raw
 * @returns {boolean}
 */
export function isValidEuVat(raw) {
  if (typeof raw !== 'string') return false;
  const cleaned = raw.replace(/[\s.-]/g, '').toUpperCase();
  if (cleaned.length < 4) return false;
  const prefix = cleaned.slice(0, 2);
  const pattern = EU_VAT_PATTERNS[prefix];
  if (!pattern) return false;
  return pattern.test(cleaned);
}
