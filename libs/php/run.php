<?php

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Composer\InstalledVersions;
use Firebase\JWT\JWT as FirebaseJWT;
use Firebase\JWT\Key as FirebaseKey;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Algorithm\ES256 as WebTokenES256;
use Jose\Component\Signature\Algorithm\HS256 as WebTokenHS256;
use Jose\Component\Signature\Algorithm\RS256 as WebTokenRS256;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;
use Lcobucci\JWT\Encoding\ChainedFormatter;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer\Ecdsa\Sha256 as LcobucciES256;
use Lcobucci\JWT\Signer\Hmac\Sha256 as LcobucciHS256;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256 as LcobucciRS256;
use Lcobucci\JWT\Token\Builder as LcobucciBuilder;
use Lcobucci\JWT\Token\Parser as LcobucciParser;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Lcobucci\JWT\Validation\Validator as LcobucciValidator;

[, $mode, $work] = $argv;
$input = json_decode(file_get_contents($work . '/input.json'), true, 512, JSON_THROW_ON_ERROR);
$keys = $input['keys'];

function key_for(string $alg, bool $signing): string
{
    global $keys;

    return match ($alg) {
        'HS256' => $keys['hs256'],
        'RS256' => $signing ? $keys['rsa_private'] : $keys['rsa_public'],
        'ES256' => $signing ? $keys['ec_private'] : $keys['ec_public'],
    };
}

function lcobucci_signer(string $alg): object
{
    return match ($alg) {
        'HS256' => new LcobucciHS256(),
        'RS256' => new LcobucciRS256(),
        'ES256' => new LcobucciES256(),
    };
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

    return $builder->getToken(lcobucci_signer($alg), InMemory::plainText(key_for($alg, true)))->toString();
}

function lcobucci_verify(string $alg, string $token): void
{
    $parsed = (new LcobucciParser(new JoseEncoder()))->parse($token);
    (new LcobucciValidator())->assert($parsed, new SignedWith(lcobucci_signer($alg), InMemory::plainText(key_for($alg, false))));
}

function web_token_manager(string $alg): AlgorithmManager
{
    return new AlgorithmManager([
        match ($alg) {
            'HS256' => new WebTokenHS256(),
            'RS256' => new WebTokenRS256(),
            'ES256' => new WebTokenES256(),
        },
    ]);
}

function web_token_key(string $alg, bool $signing): object
{
    return $alg === 'HS256' ? JWKFactory::createFromSecret(key_for($alg, $signing)) : JWKFactory::createFromKey(key_for($alg, $signing));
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

function message(Throwable $error): string
{
    return substr((new ReflectionClass($error))->getShortName() . ': ' . $error->getMessage(), 0, 200);
}

$libraries = [
    [
        'name' => 'firebase/php-jwt',
        'sign' => fn (string $alg, array $payload): string => FirebaseJWT::encode($payload, key_for($alg, true), $alg),
        'verify' => function (string $alg, string $token): void {
            FirebaseJWT::decode($token, new FirebaseKey(key_for($alg, false), $alg));
        },
    ],
    [
        'name' => 'lcobucci/jwt',
        'sign' => 'lcobucci_sign',
        'verify' => 'lcobucci_verify',
    ],
    [
        'name' => 'web-token/jwt-library',
        'sign' => 'web_token_sign',
        'verify' => 'web_token_verify',
    ],
];

$entries = [];
foreach ($libraries as $library) {
    $entry = ['name' => $library['name'], 'version' => InstalledVersions::getPrettyVersion($library['name'])];
    if ($mode === 'produce') {
        $entry['tokens'] = new stdClass();
        $entry['errors'] = new stdClass();
        foreach ($input['algorithms'] as $alg) {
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
            try {
                $library['verify']($item['alg'], $item['token']);
                $entry['results']->{$item['id']} = ['ok' => true];
            } catch (Throwable $error) {
                $entry['results']->{$item['id']} = ['ok' => false, 'error' => message($error)];
            }
        }
    } else {
        throw new InvalidArgumentException("Unknown mode {$mode}");
    }
    $entries[] = $entry;
}

$directory = $work . '/' . ($mode === 'produce' ? 'produced' : 'verified');
if (!is_dir($directory)) {
    mkdir($directory, 0755, true);
}
file_put_contents($directory . '/php.json', json_encode(['language' => 'php', 'libraries' => $entries], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
