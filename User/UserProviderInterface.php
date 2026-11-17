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
namespace GalacticShrine\Ender\Authentication\User;

interface UserProviderInterface {

    public function FindByUsername(string $Username): ?UserAccount;
    
    public function FindById(string $Type, string $Id): ?UserAccount;
}
