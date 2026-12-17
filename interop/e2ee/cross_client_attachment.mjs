import { createInterface } from 'node:readline';
import pkg from './pkg/vault_e2ee.js';

const MAX_LINE_BYTES = 64 * 1024;
const isHex = (value) => value.length > 0 && value.length % 2 === 0 && /^[0-9a-f]+$/.test(value);
const fromHex = (value) => new Uint8Array(Buffer.from(value, 'hex'));
const toHex = (value) => Buffer.from(value).toString('hex');
const protocolFailure = () => {
  console.log('ERROR protocol');
  process.exit(1);
};
const ids = (args) => args.slice(0, 4);
const validIds = (values) => values.length === 4 && values.every((value) => /^[0-9a-f]{32}$/.test(value));

const lines = createInterface({ input: process.stdin, terminal: false });
console.log('READY');
lines.on('line', (line) => {
  if (Buffer.byteLength(line) > MAX_LINE_BYTES) protocolFailure();
  const [command, ...args] = line.split(' ');
  if (command === 'QUIT' && args.length === 0) process.exit(0);
  try {
    if (command === 'SEAL' && args.length === 5 && validIds(ids(args)) && isHex(args[4])) {
      const sealed = pkg.seal_attachment_wasm(...ids(args), fromHex(args[4]));
      console.log(`SEALED ${toHex(sealed.key)} ${toHex(sealed.ciphertext)}`);
    } else if (command === 'OPEN' && args.length === 6 && validIds(ids(args)) && isHex(args[4]) && isHex(args[5])) {
      const plaintext = pkg.open_attachment_wasm(...ids(args), fromHex(args[4]), fromHex(args[5]));
      console.log(`PLAINTEXT ${toHex(plaintext)}`);
    } else {
      protocolFailure();
    }
  } catch {
    console.log('ERROR operation');
  }
});
lines.on('close', () => process.exit(0));
