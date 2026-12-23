<?php
namespace App\Tests\Services;

use App\Services\InvalidSocialTokenException;
use App\Services\SocialTokenVerifier;
use Firebase\JWT\JWT;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;

class SocialTokenVerifierTest extends TestCase
{
    // Clés RSA jetables, utilisées uniquement par ces tests.
    private static string $key;
    private static string $otherKey;

    private MockHttpClient $http;

    public static function setUpBeforeClass(): void
    {
        self::$key = self::newKey();
        self::$otherKey = self::newKey();
    }

    private static function newKey(): string
    {
        // Le fichier de configuration évite un échec d'OpenSSL sous Windows.
        $config = tempnam(sys_get_temp_dir(), 'ssl');
        file_put_contents($config, "[req]\ndistinguished_name = dn\n[dn]\n");
        $options = ['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA, 'config' => $config];
        openssl_pkey_export(openssl_pkey_new($options), $pem, null, $options);
        unlink($config);

        return $pem;
    }

    private static function jwk(string $pem, string $kid): array
    {
        $rsa = openssl_pkey_get_details(openssl_pkey_get_private($pem))['rsa'];

        return [
            'kty' => 'RSA', 'alg' => 'RS256', 'use' => 'sig', 'kid' => $kid,
            'n' => JWT::urlsafeB64Encode($rsa['n']), 'e' => JWT::urlsafeB64Encode($rsa['e']),
        ];
    }

    private function verifier(?array $keySets = null): SocialTokenVerifier
    {
        $keySets ??= [[self::jwk(self::$key, 'k1')]];
        $this->http = new MockHttpClient(array_map(
            fn (array $keys) => new MockResponse(json_encode(['keys' => $keys])), $keySets
        ));

        return new SocialTokenVerifier($this->http, new ArrayAdapter(),
            ['google' => ['web-id', 'ios-id'], 'apple' => ['com.elh.app']], true);
    }

    private static function token(array $claims = [], ?string $key = null, string $kid = 'k1'): string
    {
        return JWT::encode($claims + [
            'iss' => 'https://accounts.google.com', 'aud' => 'web-id',
            'email' => 'user@example.com', 'email_verified' => true,
            'iat' => time() - 5, 'exp' => time() + 600,
        ], $key ?? self::$key, 'RS256', $kid);
    }

    public function testAcceptsValidGoogleTokens(): void
    {
        $verifier = $this->verifier();
        $this->assertSame('user@example.com', $verifier->verifyEmail('google', self::token()));
        $this->assertSame('user@example.com', $verifier->verifyEmail('google', self::token(['aud' => 'ios-id'])));
        $this->assertSame(1, $this->http->getRequestsCount(), 'Les clés sont mises en cache');
    }

    public function testAcceptsValidAppleToken(): void
    {
        $token = self::token(['iss' => 'https://appleid.apple.com', 'aud' => 'com.elh.app', 'email_verified' => 'true']);
        $this->assertSame('user@example.com', $this->verifier()->verifyEmail('apple', $token));
    }

    /** @dataProvider invalidTokens */
    public function testRejectsInvalidTokens(callable $token): void
    {
        $this->expectException(InvalidSocialTokenException::class);
        $this->verifier([[self::jwk(self::$key, 'k1')], [self::jwk(self::$key, 'k1')]])
            ->verifyEmail('google', $token());
    }

    public static function invalidTokens(): array
    {
        $b64 = fn (array $a) => JWT::urlsafeB64Encode(json_encode($a));

        return [
            'autre application' => [fn () => self::token(['aud' => 'other-app'])],
            'autre émetteur' => [fn () => self::token(['iss' => 'https://evil.example'])],
            'jeton Apple' => [fn () => self::token(['iss' => 'https://appleid.apple.com'])],
            'expiré' => [fn () => self::token(['exp' => time() - 10])],
            'e-mail non vérifié' => [fn () => self::token(['email_verified' => false])],
            'sans e-mail' => [fn () => self::token(['email' => ''])],
            'mauvaise signature' => [fn () => self::token([], self::$otherKey)],
            'clé inconnue' => [fn () => self::token([], self::$otherKey, 'k9')],
            'sans signature' => [fn () => $b64(['alg' => 'none', 'kid' => 'k1']).'.'.$b64(['email' => 'user@example.com']).'.'],
            'texte quelconque' => [fn () => 'user@example.com'],
            'vide' => [fn () => ''],
        ];
    }

    public function testReloadsKeysWhenProviderRotatesThem(): void
    {
        $verifier = $this->verifier([[self::jwk(self::$key, 'k1')], [self::jwk(self::$otherKey, 'k2')]]);
        $verifier->verifyEmail('google', self::token());
        $this->assertSame('user@example.com', $verifier->verifyEmail('google', self::token([], self::$otherKey, 'k2')));
    }

    public function testUnknownKeysDoNotTriggerUnlimitedRequests(): void
    {
        $keys = [self::jwk(self::$key, 'k1')];
        $verifier = $this->verifier([$keys, $keys, $keys, $keys]);
        for ($i = 0; $i < 4; ++$i) {
            try {
                $verifier->verifyEmail('google', self::token([], self::$otherKey, 'fake'.$i));
                $this->fail('Jeton accepté');
            } catch (InvalidSocialTokenException) {
            }
        }
        $this->assertSame(2, $this->http->getRequestsCount());
    }
}
