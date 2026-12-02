# zendesk-pii-regex-scanner

[![CI](https://github.com/benjaminanderson0802/zendesk-pii-regex-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/benjaminanderson0802/zendesk-pii-regex-scanner/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Node.js >= 20](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](https://nodejs.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](#)

**Zero-dependency ESM library & CLI for scanning and deterministically redacting PII in Zendesk support tickets** — combining regex candidate extraction with real mathematical checksum validation so order numbers, RMA codes, and tracking IDs stop triggering false-positive redactions.

> **Try it in your browser (zero signup):** [Free PII Redaction Tester](https://plugins.andersonfactory.com/pii-redaction-tester/)
> **Need automatic redaction directly inside Zendesk?** Check out **[FlatGuard for Zendesk](https://plugins.andersonfactory.com/zendesk-flatguard/)** — flat **$39/mo for unlimited agents** (vs Zendesk's $50/agent/mo add-on). Switching from another Zendesk PII tool? Get **10% off** with a competitor receipt using promo code `SWITCH10`.

---

## Why Checksum Validation Matters in Support Tickets

Naive regex-only PII scanners match `\d{16}` or `[A-Z]{2}\d{2}[A-Z0-9]{11,30}` and end up redacting Shopify/WooCommerce order numbers, DHL tracking IDs, and internal invoice references.

`zendesk-pii-regex-scanner` validates candidates before emitting findings:

| PII Entity | Type Key | Validation Layer | Eliminates False Positives On |
| --- | --- | --- | --- |
| **Credit Card PAN** | `credit_card` | **ISO/IEC 7812 Luhn Mod-10** + major card IIN prefix (`Visa`, `Mastercard`, `Amex`, `Discover`, `Diners`, `JCB`, `UnionPay`, `Maestro`) | 16-digit order numbers, tracking IDs, repeated digits (`0000...`) |
| **EU / SEPA IBAN** | `iban` | **ISO 13616 country length table** + **ISO 7064 Mod-97-10** (`BigInt` arithmetic) | Typos, truncated account refs, random alphanumeric codes |
| **US SSN** | `ssn` | Strict separator format + **SSA range exclusions** (rejects area `000`, `666`, `900-999`; group `00`; serial `0000`) | Plain 9-digit numeric IDs & placeholder SSNs |
| **EU / XI VAT ID** | `eu_vat` | Country-specific syntax rules across all 27 EU member states + `XI` (`DE`, `FR`, `NL`, `ES`, `IT`, `AT`, `BE`, `IE`, `PL`, etc.) | Random country-prefixed SKUs |
| **Email Address** | `email` | Practical RFC email matcher with boundary guards | Malformed `@` tokens |
| **Phone Number** | `phone` | E.164 international (`+49`, `+44`, `+1`, etc.) & formatted NANP with ISO-date exclusion | Dates (`2026-12-01`), IBAN digits, card digits |

Overlapping matches are resolved deterministically by specificity priority (`iban > credit_card > eu_vat > ssn > email > phone`), guaranteeing non-overlapping `start`/`end` offsets in reading order.

---

## Quickstart

### CLI Usage

```bash
# Redact inline ticket text
npx zendesk-pii-regex-scanner --text "Refund card 4111-1111-1111-1111 or IBAN DE89 3704 0044 0532 0130 00 (Order #1000-2000-3000-4000)"

# Output:
# Refund card [REDACTED] or IBAN [REDACTED] (Order #1000-2000-3000-4000)
```

Structured JSON output with exact offsets and metadata:

```bash
node ./bin/cli.js \
  --text "VAT DE123456789, SSN 234-56-7890, email jane@example.com" \
  --mask "[REDACTED_{TYPE}]" \
  --json
```

Use `--exit-code` in CI pipelines or webhook pre-checks (exits `2` if PII is found, `0` if clean):

```bash
cat ticket.txt | node ./bin/cli.js --exit-code --types credit_card,iban,ssn
```

### Programmatic API (Node 20+ ESM + TypeScript `.d.ts`)

```js
import { scanPii, redactPii, isValidLuhn, isValidIban } from 'zendesk-pii-regex-scanner';

const ticketBody = [
  'Customer email: anna@example.de',
  'Card: 4111-1111-1111-1111',
  'IBAN: DE89 3704 0044 0532 0130 00',
  'Order #1000-2000-3000-4000'
].join('\n');

const result = redactPii(ticketBody, { mask: '[REDACTED]' });

console.log(result.count);    // 3 (Order #1000-2000-3000-4000 is untouched!)
console.log(result.redacted);
console.log(result.findings);
/*
[
  { type: 'email', value: 'anna@example.de', start: 16, end: 31, validated: true, metadata: { domain: 'example.de' } },
  { type: 'credit_card', value: '4111-1111-1111-1111', start: 38, end: 57, validated: true, metadata: { network: 'visa', last4: '1111', algorithm: 'Luhn-Mod10' } },
  { type: 'iban', value: 'DE89 3704 0044 0532 0130 00', start: 64, end: 91, validated: true, metadata: { country: 'DE', algorithm: 'ISO-7064-Mod97' } }
]
*/
```

Custom mask formatter callback:

```js
const { redacted } = redactPii(ticketBody, {
  mask: (finding) =>
    finding.type === 'credit_card'
      ? `[CARD-****${finding.metadata.last4}]`
      : `[REDACTED_${finding.type.toUpperCase()}]`
});
```

Standalone validators:

```js
isValidLuhn('4111 1111 1111 1111');        // true
isValidLuhn('4111 1111 1111 1112');        // false
isValidIban('DE89 3704 0044 0532 0130 00'); // true
isValidIban('DE89 3704 0044 0532 0130 01'); // false
```

---

## API Reference

- `scanPii(text, options?)` → `PiiFinding[]`
  - `options.types`: array subset of `['credit_card', 'iban', 'ssn', 'eu_vat', 'email', 'phone']`
  - `options.strictIin`: boolean (default `true`) — require recognized payment card IIN prefix in addition to Luhn Mod-10
- `redactPii(text, options?)` → `{ redacted, count, originalLength, findings }`
  - `options.mask`: string (default `'[REDACTED]'`, supports `{TYPE}`) or `(finding) => string`
- `isValidLuhn(raw)` → `boolean`
- `detectCardNetwork(raw)` → `string | null`
- `isValidIban(raw)` → `boolean`
- `isValidSsn(raw)` → `boolean`
- `isValidEuVat(raw)` → `boolean`

---

## Testing

Uses Node's built-in `node:test` runner — zero dev dependencies required:

```bash
npm test
```

---

## Related Tools

- **[Free Browser PII Redaction Tester](https://plugins.andersonfactory.com/pii-redaction-tester/)** — Test ticket payloads locally in your browser with zero signup.
- **[FlatGuard for Zendesk](https://plugins.andersonfactory.com/zendesk-flatguard/)** — Automated GDPR/PCI PII redaction for Zendesk Support at a flat **$39/mo for unlimited agents** (instead of Zendesk's $50/agent/mo pricing). Use code `SWITCH10` with a competitor receipt for 10% off.

---

## License

MIT © [Anderson Education LLC](./LICENSE)
