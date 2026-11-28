<?php

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Composer\InstalledVersions;
use Firebase\JWT\JWK as FirebaseJWK;
use Firebase\JWT\JWT as FirebaseJWT;
use Firebase\JWT\Key as FirebaseKey;
use Jose\Component\Checker\AudienceChecker;
use Jose\Component\Checker\ClaimCheckerManager;
use Jose\Component\Checker\IssuerChecker;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\Core\JWKSet;
use Jose\Component\Core\Util\ECKey;
use Jose\Component\Core\Util\RSAKey;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;
use Lcobucci\JWT\Encoding\ChainedFormatter;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Token\Builder as LcobucciBuilder;
use Lcobucci\JWT\Token\Parser as LcobucciParser;
use Lcobucci\JWT\Validation\Constraint\IssuedBy;
use Lcobucci\JWT\Validation\Constraint\LooseValidAt;
use Lcobucci\JWT\Validation\Constraint\PermittedFor;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Lcobucci\JWT\Validation\Validator as LcobucciValidator;

[, $mode, $work] = $argv;
$input = json_decode(file_get_contents($work . '/input.json'), true, 512, JSON_THROW_ON_ERROR);
$keys = $input['keys'];
$keyForAlgorithm = $input['key_for_algorithm'];

function family(string $alg): string
{
    global $keyForAlgorithm;

    return $keyForAlgorithm[$alg];
}

function key_entry(string $alg): array
{
    global $keys;

    return $keys[family($alg)];
}

function pem_key(string $alg, bool $signing): string
{
    $entry = key_entry($alg);
    if (family($alg) === 'hmac') {
        return $entry['secret'];
    }

    return $signing ? $entry['private_pem'] : $entry['public_pem'];
}

function b64url_decode(string $value): string
{
    return base64_decode(strtr($value, '-_', '+/') . str_repeat('=', (4 - strlen($value) % 4) % 4), true);
}

function sodium_keys(): array
{
    global $keys;
    $pair = sodium_crypto_sign_seed_keypair(b64url_decode($keys['ed25519']['private_jwk']['d']));

    return [sodium_crypto_sign_secretkey($pair), sodium_crypto_sign_publickey($pair)];
}

function firebase_key(string $alg, bool $signing): string
{
    if (family($alg) !== 'ed25519') {
        return pem_key($alg, $signing);
    }
    [$secret, $public] = sodium_keys();

    return base64_encode($signing ? $secret : $public);
}

function lcobucci_signer(string $alg): object
{
    return match ($alg) {
        'HS256' => new Lcobucci\JWT\Signer\Hmac\Sha256(),
        'RS256' => new Lcobucci\JWT\Signer\Rsa\Sha256(),
        'ES256' => new Lcobucci\JWT\Signer\Ecdsa\Sha256(),
        'ES384' => new Lcobucci\JWT\Signer\Ecdsa\Sha384(),
        'ES512' => new Lcobucci\JWT\Signer\Ecdsa\Sha512(),
        'EdDSA' => new Lcobucci\JWT\Signer\Eddsa(),
    };
}

function lcobucci_key(string $alg, bool $signing): InMemory
{
    if (family($alg) === 'ed25519') {
        [$secret, $public] = sodium_keys();

        return InMemory::base64Encoded(base64_encode($signing ? $secret : $public));
    }

    return InMemory::plainText(pem_key($alg, $signing));
}

function lcobucci_sign(string $alg, array $payload): string
{
    $builder = (new LcobucciBuilder(new JoseEncoder(), ChainedFormatter::default()))
        ->issuedAt(new DateTimeImmutable('@' . $payload['iat']))
        ->expiresAt(new DateTimeImmutable('@' . $payload['exp']))
        ->relatedTo($payload['sub']);
    foreach ($payload as $name => $value) {
        if (!in_array($name, ['iat', 'exp', 'sub'], true)) {
            $builder = $builder->withClaim($name, $value);
        }
    }

    return $builder->getToken(lcobucci_signer($alg), lcobucci_key($alg, true))->toString();
}

function lcobucci_verify(string $alg, string $token): void
{
    $parsed = (new LcobucciParser(new JoseEncoder()))->parse($token);
    (new LcobucciValidator())->assert($parsed, new SignedWith(lcobucci_signer($alg), lcobucci_key($alg, false)));
}

function web_token_manager(string $alg): AlgorithmManager
{
    $class = 'Jose\\Component\\Signature\\Algorithm\\' . $alg;
    if (!class_exists($class)) {
        throw new RuntimeException("No algorithm class {$class}");
    }

    return new AlgorithmManager([new $class()]);
}

function web_token_key(string $alg, bool $signing): JWK
{
    if (family($alg) === 'hmac') {
        return JWKFactory::createFromSecret(pem_key($alg, $signing));
    }
    $entry = key_entry($alg);

    return new JWK($signing ? $entry['private_jwk'] : $entry['public_jwk']);
}

function web_token_sign(string $alg, array $payload): string
{
    $jws = (new JWSBuilder(web_token_manager($alg)))
        ->create()
        ->withPayload(json_encode($payload, JSON_THROW_ON_ERROR))
        ->addSignature(web_token_key($alg, true), ['alg' => $alg, 'typ' => 'JWT'])
        ->build();

    return (new CompactSerializer())->serialize($jws, 0);
}

function web_token_verify(string $alg, string $token): void
{
    $jws = (new CompactSerializer())->unserialize($token);
    if (($jws->getSignature(0)->getProtectedHeader()['alg'] ?? null) !== $alg) {
        throw new RuntimeException('Unexpected algorithm');
    }
    if (!(new JWSVerifier(web_token_manager($alg)))->verifyWithKey($jws, web_token_key($alg, false), 0)) {
        throw new RuntimeException('Signature verification failed');
    }
}

function firebase_load_key(array $jwk): void
{
    if (FirebaseJWK::parseKey($jwk) === null) {
        throw new RuntimeException('firebase/php-jwt returned no key');
    }
}

function firebase_github(array $github): void
{
    FirebaseJWT::decode($github['token'], FirebaseJWK::parseKeySet($github['jwks']));
}

function lcobucci_github(array $github): void
{
    $clock = new class () implements Psr\Clock\ClockInterface {
        public function now(): DateTimeImmutable
        {
            return new DateTimeImmutable();
        }
    };
    $parsed = (new LcobucciParser(new JoseEncoder()))->parse($github['token']);
    (new LcobucciValidator())->assert(
        $parsed,
        new SignedWith(new Lcobucci\JWT\Signer\Rsa\Sha256(), InMemory::plainText($github['public_pem'])),
        new IssuedBy($github['issuer']),
        new PermittedFor($github['audience']),
        new LooseValidAt($clock),
    );
}

function web_token_load_key(array $data): void
{
    $jwk = new JWK($data);
    match ($jwk->get('kty')) {
        'RSA' => RSAKey::createFromJWK($jwk)->toPEM(),
        'EC' => ECKey::convertToPEM($jwk),
        default => null,
    };
}

function web_token_github(array $github): void
{
    $jws = (new CompactSerializer())->unserialize($github['token']);
    $verifier = new JWSVerifier(new AlgorithmManager([new Jose\Component\Signature\Algorithm\RS256()]));
    if (!$verifier->verifyWithKeySet($jws, JWKSet::createFromKeyData($github['jwks']), 0)) {
        throw new RuntimeException('Signature verification failed');
    }
    $claims = json_decode($jws->getPayload(), true, 512, JSON_THROW_ON_ERROR);
    (new ClaimCheckerManager([new IssuerChecker([$github['issuer']]), new AudienceChecker($github['audience'])]))->check($claims, ['iss', 'aud']);
}

function attempt(callable $action): array
{
    try {
        $action();

        return ['ok' => true];
    } catch (Throwable $error) {
        return ['ok' => false, 'error' => message($error)];
    }
}

function message(Throwable $error): string
{
    return substr((new ReflectionClass($error))->getShortName() . ': ' . $error->getMessage(), 0, 200);
}

$libraries = [
    [
        'name' => 'firebase/php-jwt',
        'algorithms' => ['HS256', 'RS256', 'ES256', 'ES384', 'EdDSA'],
        'sign' => fn (string $alg, array $payload): string => FirebaseJWT::encode($payload, firebase_key($alg, true), $alg),
        'verify' => function (string $alg, string $token): void {
            FirebaseJWT::decode($token, new FirebaseKey(firebase_key($alg, false), $alg));
        },
        'load_set' => fn (array $jwks) => FirebaseJWK::parseKeySet($jwks),
        'load_key' => 'firebase_load_key',
        'github' => 'firebase_github',
    ],
    [
        'name' => 'lcobucci/jwt',
        'algorithms' => ['HS256', 'RS256', 'ES256', 'ES384', 'ES512', 'EdDSA'],
        'sign' => 'lcobucci_sign',
        'verify' => 'lcobucci_verify',
        'github' => 'lcobucci_github',
    ],
    [
        'name' => 'web-token/jwt-library',
        'algorithms' => ['HS256', 'RS256', 'PS256', 'ES256', 'ES384', 'ES512', 'EdDSA'],
        'sign' => 'web_token_sign',
        'verify' => 'web_token_verify',
        'load_set' => fn (array $jwks) => JWKSet::createFromKeyData($jwks),
        'load_key' => 'web_token_load_key',
        'github' => 'web_token_github',
    ],
];

$entries = [];
foreach ($libraries as $library) {
    $entry = ['name' => $library['name'], 'version' => InstalledVersions::getPrettyVersion($library['name'])];
    if ($mode === 'produce') {
        $entry['tokens'] = new stdClass();
        $entry['errors'] = new stdClass();
        $entry['unsupported'] = array_values(array_diff($input['algorithms'], $library['algorithms']));
        foreach (array_intersect($input['algorithms'], $library['algorithms']) as $alg) {
            try {
                $entry['tokens']->{$alg} = array_map(fn (array $payload): string => $library['sign']($alg, $payload), $input['payloads']);
            } catch (Throwable $error) {
                $entry['errors']->{$alg} = message($error);
            }
        }
    } elseif ($mode === 'verify') {
        $verify = json_decode(file_get_contents($work . '/verify.json'), true, 512, JSON_THROW_ON_ERROR);
        $entry['results'] = new stdClass();
        foreach ($verify['tokens'] as $item) {
            if (!in_array($item['alg'], $library['algorithms'], true)) {
                $entry['results']->{$item['id']} = ['ok' => false, 'unsupported' => true];
                continue;
            }
            try {
                $library['verify']($item['alg'], $item['token']);
                $entry['results']->{$item['id']} = ['ok' => true];
            } catch (Throwable $error) {
                $entry['results']->{$item['id']} = ['ok' => false, 'error' => message($error)];
            }
        }
    } elseif ($mode === 'keys') {
        $github = json_decode(file_get_contents($work . '/github-token.json'), true, 512, JSON_THROW_ON_ERROR);
        $keysets = json_decode(file_get_contents($work . '/keysets.json'), true, 512, JSON_THROW_ON_ERROR);
        $entry['github'] = isset($github['error'])
            ? ['ok' => false, 'error' => $github['error']]
            : attempt(fn () => $library['github']($github));
        if (!isset($library['load_set'])) {
            $entry['jwks_unsupported'] = true;
        } else {
            $entry['jwks'] = new stdClass();
            foreach ($keysets['providers'] as $provider) {
                $keys = array_map(fn (array $jwk): array => attempt(fn () => $library['load_key']($jwk)), $provider['jwks']['keys']);
                $entry['jwks']->{$provider['provider']} = attempt(fn () => $library['load_set']($provider['jwks'])) + ['keys' => $keys];
            }
        }
    } else {
        throw new InvalidArgumentException("Unknown mode {$mode}");
    }
    $entries[] = $entry;
}

$directory = $work . '/' . ['produce' => 'produced', 'verify' => 'verified', 'keys' => 'loaded'][$mode];
if (!is_dir($directory)) {
    mkdir($directory, 0755, true);
}
file_put_contents($directory . '/php.json', json_encode(['language' => 'php', 'libraries' => $entries], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
