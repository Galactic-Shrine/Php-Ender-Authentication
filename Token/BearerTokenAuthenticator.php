<?php declare(strict_types=1);
/*
 * This file is part of Ender\Authentication.
 *
 * Copyright (c) Galactic-Shrine <support@galactic-shrine.com> and Contributors
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 *
 */
namespace GalacticShrine\Ender\Authentication\Token;

use GalacticShrine\Ender\Security\Principal;

final readonly class BearerTokenAuthenticator {

    public function __construct(private TokenProviderInterface $Provider) {}

    public function Authenticate(string $Token): ?Principal {
        
        return $Token === '' ? null : $this->Provider->Authenticate($Token);
    }
}
