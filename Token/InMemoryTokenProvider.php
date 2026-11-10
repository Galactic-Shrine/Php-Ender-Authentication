<?php

declare(strict_types=1);

namespace GalacticShrine\Ender\Authentication\Token;

use GalacticShrine\Ender\Security\Principal;
use InvalidArgumentException;

/** Development-only provider; stores digests, not plaintext bearer tokens. */
final class InMemoryTokenProvider implements TokenProviderInterface
{
    /** @var array<string,Principal> */
    private array $Tokens = [];

    public function Add(string $Token, Principal $Principal): void
    {
        if (strlen($Token) < 32) { throw new InvalidArgumentException('Bearer tokens must be at least 32 bytes.'); }
        $this->Tokens[hash('sha256', $Token)] = $Principal;
    }

    public function Revoke(string $Token): void { unset($this->Tokens[hash('sha256', $Token)]); }

    public function Authenticate(string $Token): ?Principal
    {
        return $this->Tokens[hash('sha256', $Token)] ?? null;
    }
}
