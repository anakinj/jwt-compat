import fs from 'node:fs';
import path from 'node:path';
import jsonwebtoken from 'jsonwebtoken';
import * as jose from 'jose';
import { createSigner, createVerifier } from 'fast-jwt';
import jsrsasign from 'jsrsasign';

const { KJUR, KEYUTIL } = jsrsasign;

const [mode, work] = process.argv.slice(2);
const input = JSON.parse(fs.readFileSync(path.join(work, 'input.json'), 'utf8'));
const keys = input.keys;
const keyName = (alg) => input.key_for_algorithm[alg];

const pemKey = (alg, use) => {
  const entry = keys[keyName(alg)];
  if (keyName(alg) === 'hmac') return entry.secret;
  return use === 'sign' ? entry.private_pem : entry.public_pem;
};

const version = (name) =>
  JSON.parse(fs.readFileSync(new URL(`./node_modules/${name}/package.json`, import.meta.url), 'utf8')).version;

const attempt = async (action) => {
  try {
    await action();
    return { ok: true };
  } catch (error) {
    return { ok: false, error: message(error) };
  }
};

const message = (error) => `${error?.name ?? 'Error'}: ${error?.message ?? error}`.slice(0, 200);

const joseKey = async (alg, use) => {
  if (keyName(alg) === 'hmac') return new TextEncoder().encode(keys.hmac.secret);
  return use === 'sign' ? jose.importPKCS8(pemKey(alg, 'sign'), alg) : jose.importSPKI(pemKey(alg, 'verify'), alg);
};

const jsrsasignKey = (alg, use) =>
  keyName(alg) === 'hmac' ? { utf8: keys.hmac.secret } : KEYUTIL.getKey(pemKey(alg, use));

const jsrsasignVerify = (token, key, options) => {
  if (!KJUR.jws.JWS.verifyJWT(token, key, { ...options, verifyAt: KJUR.jws.IntDate.get('now') })) {
    throw new Error('verifyJWT returned false');
  }
};

const libraries = [
  {
    name: 'jsonwebtoken',
    algorithms: ['HS256', 'RS256', 'PS256', 'ES256', 'ES384', 'ES512'],
    sign: async (alg, payload) => jsonwebtoken.sign(payload, pemKey(alg, 'sign'), { algorithm: alg }),
    verify: async (alg, token) => {
      jsonwebtoken.verify(token, pemKey(alg, 'verify'), { algorithms: [alg] });
    },
    github: async (github) => {
      jsonwebtoken.verify(github.token, github.public_pem, { algorithms: ['RS256'], issuer: github.issuer, audience: github.audience });
    },
  },
  {
    name: 'jose',
    algorithms: ['HS256', 'RS256', 'PS256', 'ES256', 'ES384', 'ES512', 'EdDSA', 'Ed25519', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'],
    sign: async (alg, payload) =>
      new jose.SignJWT(payload).setProtectedHeader({ alg, typ: 'JWT' }).sign(await joseKey(alg, 'sign')),
    verify: async (alg, token) => {
      await jose.jwtVerify(token, await joseKey(alg, 'verify'), { algorithms: [alg] });
    },
    loadSet: async (jwks) => jose.createLocalJWKSet(jwks),
    loadKey: async (jwk, alg) => jose.importJWK(jwk, alg),
    github: async (github) => {
      await jose.jwtVerify(github.token, jose.createLocalJWKSet(github.jwks), {
        algorithms: ['RS256'], issuer: github.issuer, audience: github.audience,
      });
    },
  },
  {
    name: 'fast-jwt',
    algorithms: ['HS256', 'RS256', 'PS256', 'ES256', 'ES384', 'ES512', 'EdDSA'],
    sign: async (alg, payload) => createSigner({ key: pemKey(alg, 'sign'), algorithm: alg })(payload),
    verify: async (alg, token) => {
      createVerifier({ key: pemKey(alg, 'verify'), algorithms: [alg] })(token);
    },
    github: async (github) => {
      createVerifier({ key: github.public_pem, algorithms: ['RS256'], allowedIss: github.issuer, allowedAud: github.audience })(github.token);
    },
  },
  {
    name: 'jsrsasign',
    algorithms: ['HS256', 'RS256', 'PS256', 'ES256', 'ES384', 'ES512'],
    sign: async (alg, payload) =>
      KJUR.jws.JWS.sign(alg, JSON.stringify({ alg, typ: 'JWT' }), JSON.stringify(payload), jsrsasignKey(alg, 'sign')),
    verify: async (alg, token) => jsrsasignVerify(token, jsrsasignKey(alg, 'verify'), { alg: [alg] }),
    loadKey: async (jwk) => KEYUTIL.getKey(jwk),
    github: async (github) =>
      jsrsasignVerify(github.token, KEYUTIL.getKey(github.jwk), { alg: ['RS256'], iss: [github.issuer], aud: [github.audience] }),
  },
];

const results = [];
for (const library of libraries) {
  const entry = { name: library.name, version: version(library.name) };
  if (mode === 'produce') {
    entry.tokens = {};
    entry.errors = {};
    entry.unsupported = input.algorithms.filter((alg) => !library.algorithms.includes(alg));
    for (const alg of input.algorithms.filter((alg) => library.algorithms.includes(alg))) {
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
      if (!library.algorithms.includes(item.alg)) {
        entry.results[item.id] = { ok: false, unsupported: true };
        continue;
      }
      try {
        await library.verify(item.alg, item.token);
        entry.results[item.id] = { ok: true };
      } catch (error) {
        entry.results[item.id] = { ok: false, error: message(error) };
      }
    }
  } else if (mode === 'keys') {
    const github = JSON.parse(fs.readFileSync(path.join(work, 'github-token.json'), 'utf8'));
    const { providers } = JSON.parse(fs.readFileSync(path.join(work, 'keysets.json'), 'utf8'));
    entry.github = await attempt(github.error ? () => { throw new Error(github.error); } : () => library.github(github));
    if (library.loadKey) {
      entry.jwks = {};
      for (const provider of providers) {
        const keys = [];
        for (const [index, jwk] of provider.jwks.keys.entries()) {
          keys.push(await attempt(() => library.loadKey(jwk, provider.algorithms[index])));
        }
        const set = library.loadSet ? await attempt(() => library.loadSet(provider.jwks)) : { ok: false, unsupported: true };
        entry.jwks[provider.provider] = { ...set, keys };
      }
    } else {
      entry.jwks_unsupported = true;
    }
  } else {
    throw new Error(`Unknown mode ${mode}`);
  }
  results.push(entry);
}

const directory = path.join(work, { produce: 'produced', verify: 'verified', keys: 'loaded' }[mode]);
fs.mkdirSync(directory, { recursive: true });
fs.writeFileSync(path.join(directory, 'node.json'), JSON.stringify({ language: 'node', libraries: results }, null, 2));
