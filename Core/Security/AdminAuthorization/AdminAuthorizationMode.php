<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Thirtybees\Core\Security\AdminAuthorization;

use Employee;
use InvalidArgumentException;
use RuntimeException;

/**
 * Resolves the requested and effective rollout mode.
 *
 * Precedence: configuration-file constant, global database setting, safe
 * audit default. Database modes above audit are suspended after a policy
 * fingerprint change until a superadmin explicitly revalidates them.
 */
class AdminAuthorizationMode
{
    const CONFIG_MODE = 'TB_ADMIN_ACTION_AUTHORIZATION_MODE';
    const CONFIG_FINGERPRINT = 'TB_ADMIN_ACTION_AUTHORIZATION_FINGERPRINT';

    /** @var callable */
    private $reader;

    /** @var callable */
    private $writer;

    /** @var callable */
    private $overrideReader;

    /**
     * @param callable|null $reader
     * @param callable|null $writer
     * @param callable|null $overrideReader
     */
    public function __construct(?callable $reader = null, ?callable $writer = null, ?callable $overrideReader = null)
    {
        $this->reader = $reader ?: static function (string $key) {
            return class_exists('Configuration') ? \Configuration::getGlobalValue($key) : false;
        };
        $this->writer = $writer ?: static function (string $key, string $value): bool {
            return class_exists('Configuration') && \Configuration::updateGlobalValue($key, $value);
        };
        $this->overrideReader = $overrideReader ?: static function () {
            return defined(static::CONFIG_MODE) ? constant(static::CONFIG_MODE) : null;
        };
    }

    /**
     * @return array<string, bool|string>
     */
    public function getState(): array
    {
        $currentFingerprint = AdminOperationPolicyRegistry::getFingerprint();
        $override = call_user_func($this->overrideReader);
        if ($override !== null) {
            $requested = $this->normalizeMode($override);
            return [
                'requestedMode' => $requested,
                'effectiveMode' => $requested,
                'source' => 'configuration',
                'locked' => true,
                'fingerprint' => $currentFingerprint,
                'storedFingerprint' => $currentFingerprint,
                'fingerprintCurrent' => true,
                'suspended' => false,
            ];
        }

        $storedMode = call_user_func($this->reader, static::CONFIG_MODE);
        $source = $storedMode === false || $storedMode === null || $storedMode === ''
            ? 'default'
            : 'database';
        $requested = $source === 'default'
            ? AdminRequestAuthorizer::MODE_AUDIT
            : $this->normalizeMode($storedMode);
        $storedFingerprint = (string)call_user_func($this->reader, static::CONFIG_FINGERPRINT);
        $fingerprintCurrent = $requested === AdminRequestAuthorizer::MODE_AUDIT
            || hash_equals($currentFingerprint, $storedFingerprint);
        $effective = $fingerprintCurrent ? $requested : AdminRequestAuthorizer::MODE_AUDIT;

        return [
            'requestedMode' => $requested,
            'effectiveMode' => $effective,
            'source' => $source,
            'locked' => false,
            'fingerprint' => $currentFingerprint,
            'storedFingerprint' => $storedFingerprint,
            'fingerprintCurrent' => $fingerprintCurrent,
            'suspended' => $effective !== $requested,
        ];
    }

    /** @return string */
    public function getEffectiveMode(): string
    {
        return $this->getState()['effectiveMode'];
    }

    /**
     * @param string $targetMode
     * @param Employee $employee
     * @param array $readiness
     * @return array<string, bool|string>
     */
    public function setRequestedMode(string $targetMode, Employee $employee, array $readiness): array
    {
        if (!$employee->isSuperAdmin()) {
            throw new RuntimeException('Only a superadmin can change the authorization mode');
        }

        $state = $this->getState();
        if ($state['locked']) {
            throw new RuntimeException('The authorization mode is locked by configuration');
        }

        $targetMode = $this->normalizeMode($targetMode, true);
        $ranks = [
            AdminRequestAuthorizer::MODE_AUDIT => 0,
            AdminRequestAuthorizer::MODE_CORE_STRICT => 1,
            AdminRequestAuthorizer::MODE_STRICT => 2,
        ];
        if ($ranks[$targetMode] > $ranks[$state['requestedMode']] + 1) {
            throw new RuntimeException('Authorization protection must be increased one stage at a time');
        }
        $increasingProtection = $ranks[$targetMode] > $ranks[$state['effectiveMode']];
        if ($increasingProtection
            && $targetMode === AdminRequestAuthorizer::MODE_CORE_STRICT
            && empty($readiness['coreEnforcementReady'])
        ) {
            throw new RuntimeException('Core and bundled authorization enforcement is not ready');
        }
        if ($increasingProtection
            && $targetMode === AdminRequestAuthorizer::MODE_STRICT
            && empty($readiness['fullEnforcementReady'])
        ) {
            throw new RuntimeException('Full authorization enforcement is not ready');
        }

        if (!call_user_func($this->writer, static::CONFIG_MODE, $targetMode)) {
            throw new RuntimeException('Failed to store the authorization mode');
        }
        if (!call_user_func($this->writer, static::CONFIG_FINGERPRINT, AdminOperationPolicyRegistry::getFingerprint())) {
            throw new RuntimeException('Failed to store the authorization policy fingerprint');
        }

        return $this->getState();
    }

    /**
     * @param mixed $mode
     * @param bool $rejectInvalid
     * @return string
     */
    private function normalizeMode($mode, bool $rejectInvalid = false): string
    {
        $mode = mb_strtolower(trim((string)$mode));
        if (in_array($mode, AdminRequestAuthorizer::getSupportedModes(), true)) {
            return $mode;
        }
        if ($rejectInvalid) {
            throw new InvalidArgumentException("Unsupported admin authorization mode '$mode'");
        }
        return AdminRequestAuthorizer::MODE_AUDIT;
    }
}
