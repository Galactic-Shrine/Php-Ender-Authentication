<?php

declare(strict_types=1);

namespace GalacticShrine\Ender\Authentication\Token;

use GalacticShrine\Ender\Security\Principal;

final readonly class BearerTokenAuthenticator
{
    public function __construct(private TokenProviderInterface $Provider) {}
    public function Authenticate(string $Token): ?Principal
    {
        return $Token === '' ? null : $this->Provider->Authenticate($Token);
    }
}
