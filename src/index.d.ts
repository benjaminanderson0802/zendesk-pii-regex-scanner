export type PiiType =
  | 'credit_card'
  | 'iban'
  | 'ssn'
  | 'eu_vat'
  | 'email'
  | 'phone';

export interface PiiFinding {
  type: PiiType;
  value: string;
  normalized: string;
  start: number;
  end: number;
  validated: boolean;
  metadata: Record<string, string | number | boolean>;
}

export interface ScanOptions {
  /** Restrict scanning to a specific subset of PII types. Defaults to all types. */
  types?: PiiType[];
  /** Require recognized payment card IIN prefix in addition to Luhn Mod-10. Defaults to true. */
  strictIin?: boolean;
}

export interface RedactOptions extends ScanOptions {
  /**
   * Replacement mask string (supports `{TYPE}` placeholder, e.g. `[REDACTED_{TYPE}]`)
   * or a callback receiving each finding. Defaults to `'[REDACTED]'`.
   */
  mask?: string | ((finding: PiiFinding) => string);
}

export interface RedactResult {
  redacted: string;
  count: number;
  originalLength: number;
  findings: PiiFinding[];
}

export declare const ALL_PII_TYPES: readonly PiiType[];
export declare const IBAN_LENGTHS: Readonly<Record<string, number>>;
export declare const EU_VAT_PATTERNS: Readonly<Record<string, RegExp>>;

export declare function isValidLuhn(raw: string): boolean;
export declare function detectCardNetwork(raw: string): string | null;
export declare function isValidIban(raw: string): boolean;
export declare function isValidSsn(raw: string): boolean;
export declare function isValidEuVat(raw: string): boolean;

export declare function scanPii(text: string, options?: ScanOptions): PiiFinding[];
export declare function redactPii(text: string, options?: RedactOptions): RedactResult;
