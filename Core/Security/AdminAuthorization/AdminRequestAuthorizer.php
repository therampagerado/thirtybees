<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Thirtybees\Core\Security\AdminAuthorization;

/**
 * Compatibility assessor used by observation mode and rollout diagnostics.
 * The fail-closed AdminRequestEnforcer applies policy, token, permission, and
 * shop-scope checks when a protection stage is active.
 */
class AdminRequestAuthorizer
{
    const MODE_AUDIT = 'audit';
    const MODE_CORE_STRICT = 'core_strict';
    const MODE_STRICT = 'strict';

    /** @var string */
    private $mode;

    /**
     * @param string|null $mode
     */
    public function __construct(?string $mode = null)
    {
        $mode = $mode ?? static::getConfiguredMode();
        $this->mode = in_array($mode, static::getSupportedModes(), true)
            ? $mode
            : static::MODE_AUDIT;
    }

    /** @return string[] */
    public static function getSupportedModes(): array
    {
        return [static::MODE_AUDIT, static::MODE_CORE_STRICT, static::MODE_STRICT];
    }

    /** @return string */
    public static function getConfiguredMode(): string
    {
        return (new AdminAuthorizationMode())->getEffectiveMode();
    }

    /** @return string */
    public function getMode(): string
    {
        return $this->mode;
    }

    /**
     * @param AdminRequestContext $context
     * @param AdminOperationResolution $resolution
     * @return AdminAuthorizationDecision
     */
    public function assess(
        AdminRequestContext $context,
        AdminOperationResolution $resolution
    ): AdminAuthorizationDecision {
        $policy = $resolution->getPolicy();
        if ($policy && !in_array($context->getMethod(), $policy->getMethods(), true)) {
            return new AdminAuthorizationDecision(
                false,
                $this->shouldEnforce($context),
                AdminAuthorizationDecision::DENY_METHOD,
                $this->mode,
                $resolution->getOperationKey()
            );
        }

        if ($resolution->isKnown()) {
            return new AdminAuthorizationDecision(
                true,
                false,
                AdminAuthorizationDecision::ALLOW,
                $this->mode,
                $resolution->getOperationKey()
            );
        }

        $enforced = $this->shouldEnforce($context);
        return new AdminAuthorizationDecision(
            false,
            $enforced,
            AdminAuthorizationDecision::DENY_UNKNOWN_OPERATION,
            $this->mode,
            $resolution->getOperationKey(),
            !$enforced
        );
    }

    /**
     * @param AdminRequestContext $context
     * @return bool
     */
    private function shouldEnforce(AdminRequestContext $context): bool
    {
        if ($this->mode === static::MODE_STRICT) {
            return true;
        }
        if ($this->mode !== static::MODE_CORE_STRICT) {
            return false;
        }
        return in_array(
            $context->getOrigin(),
            [AdminRequestContext::ORIGIN_CORE, AdminRequestContext::ORIGIN_BUNDLED_MODULE],
            true
        );
    }
}
