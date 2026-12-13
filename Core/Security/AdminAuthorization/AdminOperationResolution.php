<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Thirtybees\Core\Security\AdminAuthorization;

/**
 * Immutable result of translating request parameters to one operation.
 */
class AdminOperationResolution
{
    const SOURCE_STANDARD = 'standard';
    const SOURCE_EXPLICIT = 'explicit';
    const SOURCE_LEGACY_ALIAS = 'legacy_alias';
    const SOURCE_UNKNOWN = 'unknown';

    /** @var string */
    private $operationKey;

    /** @var string */
    private $action;

    /** @var string */
    private $source;

    /** @var AdminOperationPolicy|null */
    private $policy;

    /** @var bool */
    private $ambiguous;

    /**
     * @param string $operationKey
     * @param string $action
     * @param string $source
     * @param AdminOperationPolicy|null $policy
     * @param bool $ambiguous
     */
    public function __construct(
        string $operationKey,
        string $action,
        string $source,
        ?AdminOperationPolicy $policy,
        bool $ambiguous = false
    ) {
        if (!in_array($source, [static::SOURCE_STANDARD, static::SOURCE_EXPLICIT, static::SOURCE_LEGACY_ALIAS, static::SOURCE_UNKNOWN], true)) {
            throw new \InvalidArgumentException("Unsupported admin operation source '$source'");
        }
        $this->operationKey = $operationKey;
        $this->action = $action;
        $this->source = $source;
        $this->policy = $policy;
        $this->ambiguous = $ambiguous;
    }

    /** @return string */
    public function getOperationKey(): string
    {
        return $this->operationKey;
    }

    /** @return string */
    public function getAction(): string
    {
        return $this->action;
    }

    /** @return string */
    public function getSource(): string
    {
        return $this->source;
    }

    /** @return AdminOperationPolicy|null */
    public function getPolicy(): ?AdminOperationPolicy
    {
        return $this->policy;
    }

    /** @return bool */
    public function isKnown(): bool
    {
        return $this->policy !== null;
    }

    /** @return bool */
    public function isAmbiguous(): bool
    {
        return $this->ambiguous;
    }
}
