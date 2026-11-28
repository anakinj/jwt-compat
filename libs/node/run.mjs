import fs from 'node:fs';
import path from 'node:path';
import jsonwebtoken from 'jsonwebtoken';
import * as jose from 'jose';
import { createSigner, createVerifier } from 'fast-jwt';

const [mode, work] = process.argv.slice(2);
const input = JSON.parse(fs.readFileSync(path.join(work, 'input.json'), 'utf8'));
const keys = input.keys;

const signingKeys = { HS256: keys.hs256, RS256: keys.rsa_private, ES256: keys.ec_private };
const verificationKeys = { HS256: keys.hs256, RS256: keys.rsa_public, ES256: keys.ec_public };

const version = (name) =>
  JSON.parse(fs.readFileSync(new URL(`./node_modules/${name}/package.json`, import.meta.url), 'utf8')).version;

const message = (error) => `${error?.name ?? 'Error'}: ${error?.message ?? error}`.slice(0, 200);

const joseKey = async (alg, use) => {
  if (alg === 'HS256') return new TextEncoder().encode(keys.hs256);
  return use === 'sign' ? jose.importPKCS8(signingKeys[alg], alg) : jose.importSPKI(verificationKeys[alg], alg);
};

const libraries = [
  {
    name: 'jsonwebtoken',
    sign: async (alg, payload) => jsonwebtoken.sign(payload, signingKeys[alg], { algorithm: alg }),
    verify: async (alg, token) => {
      jsonwebtoken.verify(token, verificationKeys[alg], { algorithms: [alg] });
    },
  },
  {
    name: 'jose',
    sign: async (alg, payload) =>
      new jose.SignJWT(payload).setProtectedHeader({ alg, typ: 'JWT' }).sign(await joseKey(alg, 'sign')),
    verify: async (alg, token) => {
      await jose.jwtVerify(token, await joseKey(alg, 'verify'), { algorithms: [alg] });
    },
  },
  {
    name: 'fast-jwt',
    sign: async (alg, payload) => createSigner({ key: signingKeys[alg], algorithm: alg })(payload),
    verify: async (alg, token) => {
      createVerifier({ key: verificationKeys[alg], algorithms: [alg] })(token);
    },
  },
];

const results = [];
for (const library of libraries) {
  const entry = { name: library.name, version: version(library.name) };
  if (mode === 'produce') {
    entry.tokens = {};
    entry.errors = {};
    for (const alg of input.algorithms) {
      try {
        const tokens = [];
        for (const payload of input.payloads) tokens.push(await library.sign(alg, structuredClone(payload)));
        entry.tokens[alg] = tokens;
      } catch (error) {
        entry.errors[alg] = message(error);
      }
    }
  } else if (mode === 'verify') {
    const { tokens } = JSON.parse(fs.readFileSync(path.join(work, 'verify.json'), 'utf8'));
    entry.results = {};
    for (const item of tokens) {
      try {
        await library.verify(item.alg, item.token);
        entry.results[item.id] = { ok: true };
      } catch (error) {
        entry.results[item.id] = { ok: false, error: message(error) };
      }
    }
  } else {
    throw new Error(`Unknown mode ${mode}`);
  }
  results.push(entry);
}

const directory = path.join(work, mode === 'produce' ? 'produced' : 'verified');
fs.mkdirSync(directory, { recursive: true });
fs.writeFileSync(path.join(directory, 'node.json'), JSON.stringify({ language: 'node', libraries: results }, null, 2));
