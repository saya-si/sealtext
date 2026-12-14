// Black-box peer for the sealtext/1 wire format. Only public keys cross implementations.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import * as pgp from 'openpgp';

const body = Buffer.from('café and cafe\u0301\r\n雪 🔒'); // Distinct Unicode forms, no final LF.
const objectId = 'urn:uuid:3190b968-c1b8-4058-ac89-1b33c1ffbfc3';
const target = 'project:interop';

function payload(headers) {
  const lines = Object.keys(headers).sort().map(name => `${name}: ${headers[name]}`);
  return Buffer.concat([Buffer.from(`sealtext/1\n${lines.join('\n')}\n\n`), body]);
}

test('Sealtext and OpenPGP.js', async t => {
  const home = mkdtempSync(join(tmpdir(), 'sealtext-interop-'));
  const options = {
    cwd: new URL('../../', import.meta.url),
    env: { PATH: process.env.PATH, GNUPGHOME: home, PYTHONPATH: 'src' },
    stdio: 'pipe',
  };
  t.after(() => {
    try {
      execFileSync('gpgconf', ['--kill', 'all'], options);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });
  const cli = (input, ...args) =>
    execFileSync('python3', ['-m', 'sealtext', ...args], { ...options, input });
  const gpg = (...args) => execFileSync('gpg', [
    '--no-options', '--batch', '--pinentry-mode', 'loopback', '--passphrase', '', ...args,
  ], options);

  // Both peers sign with subkeys. The authenticated issuer must be the primary.
  const status = gpg(
    '--status-fd=1', '--quick-generate-key', 'GnuPG <gpg@example.invalid>', 'ed25519', 'cert', '0',
  );
  const gpgId = /KEY_CREATED P ([0-9A-F]{40})\b/.exec(status)[1];
  gpg('--quick-add-key', gpgId, 'ed25519', 'sign', '0');
  gpg('--quick-add-key', gpgId, 'cv25519', 'encrypt', '0');
  const gpgKey = await pgp.readKey({ binaryKey: gpg('--export', gpgId) });
  assert.equal(gpgKey.getFingerprint().toUpperCase(), gpgId);

  const { publicKey, privateKey } = await pgp.generateKey({
    type: 'ecc', curve: 'ed25519Legacy', userIDs: [{ name: 'OpenPGP.js' }],
    subkeys: [{ sign: true }, { sign: false }], format: 'object',
  });
  const jsId = publicKey.getFingerprint().toUpperCase();
  execFileSync('gpg', ['--no-options', '--batch', '--import'], {
    ...options, input: publicKey.write(),
  });

  const headers = (issuer, created) => ({
    'content-type': 'text/plain; charset=utf-8',
    'created-at': created,
    'issuer-fingerprint': issuer,
    kind: 'note',
    'object-id': objectId,
    'recipient-fingerprints': [gpgId, jsId].sort().join(','),
    target,
    version: '3',
  });

  await t.test('OpenPGP.js verifies the exact CLI payload', async () => {
    const armor = cli(
      body, 'seal', '--signer', gpgId, '--recipient', jsId, '--recipient', gpgId,
      '--kind', 'note', '--target', target, '--object-id', objectId, '--object-version', '3',
    );
    const message = await pgp.readMessage({ armoredMessage: armor.toString() });
    const signed = await message.decrypt([privateKey]);
    const { signatures, data } = await pgp.verify({
      message: signed, verificationKeys: gpgKey, expectSigned: true, format: 'binary',
    });
    assert.equal(signatures.length, 1);
    assert.equal(await signatures[0].verified, true);
    const [signature] = (await signatures[0].signature).packets;
    assert.equal(signature.signatureType, pgp.enums.signature.binary);
    const { sha256, sha384, sha512 } = pgp.enums.hash;
    assert.ok([sha256, sha384, sha512].includes(signature.hashAlgorithm));
    const literal = signed.packets.findPacket(pgp.enums.packet.literalData);
    assert.ok(literal, 'expected uncompressed literal data');
    assert.equal(literal.format, pgp.enums.literal.binary);

    // Only the CLI's creation time varies. Reconstruct the entire signed byte stream.
    const bytes = Buffer.from(data);
    const created = /^created-at: (0|[1-9][0-9]*)$/m.exec(bytes)?.[1];
    assert.ok(created);
    assert.deepEqual(bytes, payload(headers(gpgId, created)));
  });

  async function encrypt(fields) {
    return pgp.encrypt({
      message: await pgp.createMessage({ binary: payload(fields) }),
      encryptionKeys: [gpgKey, publicKey], signingKeys: privateKey,
      config: { preferredCompressionAlgorithm: pgp.enums.compression.uncompressed },
    });
  }

  await t.test('CLI verifies OpenPGP.js metadata and releases the exact body', async () => {
    const fields = { 'x-label': ' café: preserved', ...headers(jsId, '1700000000') };
    const armor = await encrypt(fields);
    const inspected = JSON.parse(cli(armor, 'inspect'));
    assert.equal(inspected.verified_signer_fingerprint, jsId);
    const signingSubkey = publicKey.subkeys[0].getFingerprint().toUpperCase();
    assert.equal(inspected.verified_signing_key_fingerprint, signingSubkey);
    assert.equal(inspected.recipient_comparison.status, 'consistent');
    assert.deepEqual(inspected.headers, fields);
    const opened = cli(
      armor, 'open', '--stdout', '--expect-issuer', jsId, '--expect-kind', 'note',
      '--expect-target', target, '--expect-object-id', objectId,
    );
    assert.deepEqual(opened, body);
  });

  await t.test('CLI rejects a valid signature claiming the other primary', async () => {
    const armor = await encrypt(headers(gpgId, '1700000000'));
    assert.throws(
      () => cli(armor, 'open', '--stdout'),
      error => error.status > 0 && error.stdout.length === 0,
    );
  });
});
