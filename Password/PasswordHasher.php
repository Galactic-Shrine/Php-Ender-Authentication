<?php declare(strict_types=1);
/*
 * This file is part of Ender\Authentication.
 *
 * Copyright (c) Galactic-Shrine <support@galactic-shrine.com> and Contributors
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */
namespace GalacticShrine\Ender\Authentication\Password;

use GalacticShrine\Translation\Contracts\ExceptionMessages;
use InvalidArgumentException;
use RuntimeException;

/** 
 * Uses PHP's native password API. Never store plaintext passwords.
 * 
 * Utilise l'API de mot de passe native de PHP. Ne stockez jamais les mots de passe en clair.
 */
final class PasswordHasher {

    public function Hash(string $Password): string {

        if ($Password === '') {
            
            throw ExceptionMessages::Attach(
                new InvalidArgumentException('Password cannot be empty.'),
                'ender.auth.password_required',
            );
        }

        $Algorithm = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_DEFAULT;

        if ($Algorithm === PASSWORD_BCRYPT && strlen($Password) > 72) {

            throw ExceptionMessages::Attach(
                new InvalidArgumentException('Bcrypt passwords must not exceed 72 bytes.'),
                'ender.auth.password_too_long',
                parameters: ['limit' => 72],
            );
        }

        $Hash = password_hash($Password, $Algorithm);

        if ($Hash === false) {
            
            throw ExceptionMessages::Attach(
                new RuntimeException('Unable to hash password.'),
                'ender.auth.password_processing_failed',
            );
        }

        return $Hash;
    }

    public function Verify(string $Password, string $Hash): bool {

        if ($Hash === '') {

            return false;
        }

        // PHP bcrypt truncates at 72 bytes; refuse longer input to avoid prefix-only matches.
        // PHP bcrypt tronque à 72 octets; refusez une entrée plus longue pour éviter les correspondances uniquement préfixées.
        if (password_get_info($Hash)['algo'] === PASSWORD_BCRYPT && strlen($Password) > 72) {

            return false;
        }

        return password_verify($Password, $Hash);
    }

    public function NeedsRehash(string $Hash): bool {

        return password_needs_rehash($Hash, defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_DEFAULT);
    }
}
