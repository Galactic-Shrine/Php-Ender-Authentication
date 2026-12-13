<?php declare(strict_types=1);
/*
 * This file is part of Ender\Authentication.
 *
 * Copyright (c) Galactic-Shrine <support@galactic-shrine.com> and Contributors
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */
namespace GalacticShrine\Ender\Authentication\Session;

use GalacticShrine\Translation\Contracts\ExceptionMessages;
use GalacticShrine\Ender\Authentication\User\UserProviderInterface;
use GalacticShrine\Ender\Security\Principal;
use GalacticShrine\Ender\Session\Session;
use GalacticShrine\Ender\Session\SessionManager;

/** 
 * Stores only an identity reference, then reloads roles and account status each request.
 * 
 * Stocke uniquement une référence d'identité, puis recharge les rôles et l'état du compte à chaque requête.
 */
final class SessionAuthenticator {

    public function __construct(private readonly UserProviderInterface $Users, private readonly SessionManager $Sessions,) {

    }

    public function Login(Session $Session, Principal $Principal): void {

        // Re-read account status, rather than accepting arbitrary roles from a caller.
        // Relire l'état du compte, plutôt que d'accepter des rôles arbitraires d'un appelant.
        $Account = $this->Users->FindById($Principal->Id->GetType(), $Principal->Id->ToStorageString());
        
        if ($Account === null || !$Account->Enabled) {

            throw ExceptionMessages::Attach(
                new \InvalidArgumentException('Cannot create a session for a disabled or unknown account.'),
                'ender.auth.session_unavailable',
            );
        }

        $this->Sessions->Regenerate($Session);
        $Session->Set('ender.auth.id_type', $Account->Id->GetType());
        $Session->Set('ender.auth.id', $Account->Id->ToStorageString());
    }

    public function Current(Session $Session): ?Principal {

        $Type = $Session->Get('ender.auth.id_type');
        $Id = $Session->Get('ender.auth.id');

        if (!is_string($Type) || !is_string($Id) || $Type === '' || $Id === '') {

            return null;
        }

        $Account = $this->Users->FindById($Type, $Id);

        if ($Account === null || !$Account->Enabled) {

            $Session->Remove('ender.auth.id_type');
            $Session->Remove('ender.auth.id');
            return null;
        }

        return $Account->ToPrincipal();
    }

    public function Logout(Session $Session): void {
        
        $this->Sessions->Invalidate($Session); 
    }
}
