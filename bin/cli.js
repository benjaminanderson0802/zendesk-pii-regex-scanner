#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { redactPii, ALL_PII_TYPES } from '../src/index.js';

const VERSION = '1.0.0';

function printHelp() {
  console.log(`zendesk-pii-scanner v${VERSION}
Zero-dependency PII scanner & redactor for Zendesk support tickets.

Usage:
  zendesk-pii-scanner --text "Ticket body..." [options]
  zendesk-pii-scanner <file> [options]
  echo "Ticket body..." | zendesk-pii-scanner [options]

Options:
  -t, --text <string>     Scan inline ticket text
  -r, --redact            Print redacted text to stdout (default when --json is not set)
  -m, --mask <string>     Replacement mask (default: "[REDACTED]", supports "{TYPE}")
  --types <csv>           Comma-separated types: ${ALL_PII_TYPES.join(',')}
  --no-strict-iin         Allow any Luhn-valid 13-19 digit PAN regardless of card IIN prefix
  -j, --json              Output structured JSON with findings, offsets, and redacted text
  --exit-code             Exit with status code 2 if one or more PII findings are detected
  -v, --version           Print version
  -h, --help              Show this help message
`);
}

function parseArgs(argv) {
  const opts = {
    text: null,
    file: null,
    redact: false,
    mask: '[REDACTED]',
    types: undefined,
    strictIin: true,
    json: false,
    exitCode: false,
    help: false,
    version: false
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '-v' || arg === '--version') {
      opts.version = true;
    } else if (arg === '-r' || arg === '--redact') {
      opts.redact = true;
    } else if (arg === '-j' || arg === '--json') {
      opts.json = true;
    } else if (arg === '--exit-code') {
      opts.exitCode = true;
    } else if (arg === '--no-strict-iin') {
      opts.strictIin = false;
    } else if (arg === '-t' || arg === '--text') {
      opts.text = argv[++i] ?? '';
    } else if (arg === '-m' || arg === '--mask') {
      opts.mask = argv[++i] ?? '[REDACTED]';
    } else if (arg === '--types') {
      const csv = argv[++i] ?? '';
      opts.types = csv.split(',').map((s) => s.trim()).filter(Boolean);
    } else if (!arg.startsWith('-')) {
      opts.file = arg;
    }
  }
  return opts;
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.help) {
    printHelp();
    process.exit(0);
  }
  if (opts.version) {
    console.log(VERSION);
    process.exit(0);
  }

  let input = '';
  if (opts.text !== null) {
    input = opts.text;
  } else if (opts.file) {
    input = readFileSync(opts.file, 'utf8');
  } else if (!process.stdin.isTTY) {
    input = await readStdin();
  } else {
    printHelp();
    process.exit(1);
  }

  const result = redactPii(input, {
    mask: opts.mask,
    types: opts.types,
    strictIin: opts.strictIin
  });

  if (opts.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    process.stdout.write(result.redacted + (result.redacted.endsWith('\n') ? '' : '\n'));
  }

  if (opts.exitCode && result.count > 0) {
    process.exit(2);
  }
}

main().catch((err) => {
  console.error(err.message || err);
  process.exit(1);
});
