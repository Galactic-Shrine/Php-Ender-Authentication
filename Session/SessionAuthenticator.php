<?php

declare(strict_types=1);

namespace GalacticShrine\Ender\Authentication\Session;

use GalacticShrine\Ender\Authentication\User\UserProviderInterface;
use GalacticShrine\Ender\Security\Principal;
use GalacticShrine\Ender\Session\Session;
use GalacticShrine\Ender\Session\SessionManager;

/** Stores only an identity reference, then reloads roles and account status each request. */
final class SessionAuthenticator
{
    public function __construct(
        private readonly UserProviderInterface $Users,
        private readonly SessionManager $Sessions,
    ) {}

    public function Login(Session $Session, Principal $Principal): void
    {
        // Re-read account status, rather than accepting arbitrary roles from a caller.
        $Account = $this->Users->FindById($Principal->Id->GetType(), $Principal->Id->ToStorageString());
        if ($Account === null || !$Account->Enabled) {
            throw new \InvalidArgumentException('Cannot create a session for a disabled or unknown account.');
        }
        $this->Sessions->Regenerate($Session);
        $Session->Set('ender.auth.id_type', $Account->Id->GetType());
        $Session->Set('ender.auth.id', $Account->Id->ToStorageString());
    }

    public function Current(Session $Session): ?Principal
    {
        $Type = $Session->Get('ender.auth.id_type');
        $Id = $Session->Get('ender.auth.id');
        if (!is_string($Type) || !is_string($Id) || $Type === '' || $Id === '') { return null; }
        $Account = $this->Users->FindById($Type, $Id);
        if ($Account === null || !$Account->Enabled) {
            $Session->Remove('ender.auth.id_type');
            $Session->Remove('ender.auth.id');
            return null;
        }
        return $Account->ToPrincipal();
    }

    public function Logout(Session $Session): void { $this->Sessions->Invalidate($Session); }
}
