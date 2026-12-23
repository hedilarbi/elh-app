<?php
namespace App\Services;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Symfony\Contracts\Cache\CacheInterface;
use Symfony\Contracts\Cache\ItemInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * Vérifie les jetons d'identité signés par Google et Apple.
 * Seul l'e-mail contenu dans un jeton vérifié prouve l'identité de l'utilisateur.
 */
class SocialTokenVerifier
{
    private const PROVIDERS = [
        'google' => [
            'keysUrl' => 'https://www.googleapis.com/oauth2/v3/certs',
            'issuers' => ['https://accounts.google.com', 'accounts.google.com'],
        ],
        'apple' => [
            'keysUrl' => 'https://appleid.apple.com/auth/keys',
            'issuers' => ['https://appleid.apple.com'],
        ],
    ];

    /**
     * @param array<string, string[]> $audiences identifiants de nos applications, par fournisseur
     */
    public function __construct(
        private readonly HttpClientInterface $httpClient,
        private readonly CacheInterface $cache,
        private readonly array $audiences,
        private readonly bool $tokenRequired,
    ) {}

    /** Faux tant que les anciennes versions de l'app, sans jeton, sont acceptées. */
    public function isTokenRequired(): bool
    {
        return $this->tokenRequired;
    }

    /**
     * @return string l'e-mail vérifié
     *
     * @throws InvalidSocialTokenException si le jeton n'est pas valable
     * @throws \Symfony\Contracts\HttpClient\Exception\ExceptionInterface si les clés publiques sont inaccessibles
     */
    public function verifyEmail(string $provider, string $idToken): string
    {
        $config = self::PROVIDERS[$provider] ?? throw new InvalidSocialTokenException('Unknown provider');
        $keys = $this->getKeys($provider, $config['keysUrl'], $this->readKeyId($idToken));

        try {
            // Contrôle la signature et la date d'expiration.
            $claims = JWT::decode($idToken, JWK::parseKeySet($keys, 'RS256'));
        } catch (\Exception $e) {
            throw new InvalidSocialTokenException($e->getMessage(), 0, $e);
        }

        if (!isset($claims->exp)) {
            throw new InvalidSocialTokenException('Missing expiration');
        }
        if (!in_array($claims->iss ?? null, $config['issuers'], true)) {
            throw new InvalidSocialTokenException('Unexpected issuer');
        }
        // Sans ce contrôle, un jeton émis pour une autre application serait accepté.
        if (!in_array($claims->aud ?? null, $this->audiences[$provider] ?? [], true)) {
            throw new InvalidSocialTokenException('Unexpected audience');
        }
        // Apple envoie parfois ce booléen sous forme de texte.
        if (!in_array($claims->email_verified ?? null, [true, 'true'], true)) {
            throw new InvalidSocialTokenException('Email not verified');
        }
        $email = trim((string) ($claims->email ?? ''));
        if ($email === '') {
            throw new InvalidSocialTokenException('Missing email');
        }

        return $email;
    }

    private function readKeyId(string $idToken): string
    {
        $header = json_decode(JWT::urlsafeB64Decode(explode('.', $idToken)[0]), true);
        if (!is_array($header) || !is_string($header['kid'] ?? null)) {
            throw new InvalidSocialTokenException('Malformed token');
        }

        return $header['kid'];
    }

    private function getKeys(string $provider, string $url, string $keyId): array
    {
        $fetch = function (ItemInterface $item) use ($url): array {
            $item->expiresAfter(3600);

            return $this->httpClient->request('GET', $url, ['timeout' => 5])->toArray();
        };
        $cacheKey = 'social-login-keys-'.$provider;
        $keys = $this->cache->get($cacheKey, $fetch);
        if (in_array($keyId, array_column($keys['keys'] ?? [], 'kid'), true)) {
            return $keys;
        }

        // Clé inconnue : le fournisseur a pu en changer. On recharge au plus
        // une fois par minute, pour que de faux jetons ne saturent pas le serveur.
        $this->cache->get($cacheKey.'-refresh', function (ItemInterface $item) use ($cacheKey): bool {
            $item->expiresAfter(60);
            $this->cache->delete($cacheKey);

            return true;
        });

        return $this->cache->get($cacheKey, $fetch);
    }
}
