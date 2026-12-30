<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Thirtybees\Core\Security\AdminAuthorization;

/**
 * Immutable authorization requirements for one canonical admin operation.
 */
class AdminOperationPolicy
{
    const PERMISSION_VIEW = 'view';
    const PERMISSION_ADD = 'add';
    const PERMISSION_EDIT = 'edit';
    const PERMISSION_DELETE = 'delete';
    const PERMISSION_SUPER_ADMIN = 'super_admin';
    const PERMISSION_SELF = 'self';

    /** @var string */
    private $key;

    /** @var string[] */
    private $permissions;

    /** @var string */
    private $resourceClass;

    /** @var bool */
    private $mutates;

    /** @var string[] */
    private $methods;

    /** @var bool */
    private $tokenRequired;

    /** @var string|null */
    private $scopeResolver;

    /** @var string[] */
    private $legacyAliases;

    /** @var string[] */
    private $requestTriggers;

    /** @var string|null */
    private $handler;

    /**
     * @param string $key
     * @param string[] $permissions
     * @param string $resourceClass
     * @param bool $mutates
     * @param string[] $methods
     * @param bool $tokenRequired
     * @param string|null $scopeResolver
     * @param string[] $legacyAliases
     * @param string[] $requestTriggers
     * @param string|null $handler
     */
    public function __construct(
        string $key,
        array $permissions,
        string $resourceClass,
        bool $mutates,
        array $methods,
        bool $tokenRequired,
        ?string $scopeResolver = null,
        array $legacyAliases = [],
        array $requestTriggers = [],
        ?string $handler = null
    ) {
        static::assertOperationKey($key);

        $permissions = array_values(array_unique($permissions));
        if (!$permissions) {
            throw new \InvalidArgumentException('Admin operation policy requires at least one permission');
        }
        foreach ($permissions as $permission) {
            if (!in_array($permission, static::getSupportedPermissions(), true)) {
                throw new \InvalidArgumentException("Unsupported admin permission '$permission'");
            }
        }

        $methods = array_values(array_unique(array_map('strtoupper', $methods)));
        if (!$methods) {
            throw new \InvalidArgumentException('Admin operation policy requires at least one HTTP method');
        }
        foreach ($methods as $method) {
            if (!preg_match('/^[A-Z]+$/', $method)) {
                throw new \InvalidArgumentException("Invalid HTTP method '$method'");
            }
        }

        if ($mutates && (!$tokenRequired || !array_diff($permissions, [static::PERMISSION_VIEW]))) {
            throw new \InvalidArgumentException('Mutating admin policies require a token and a write, self, or superadmin permission');
        }

        foreach ($legacyAliases as $alias) {
            static::assertOperationKey($alias);
        }
        foreach ($requestTriggers as $trigger) {
            if (!is_string($trigger) || !preg_match('/^(submit|query|body|value|action|ajax):[A-Za-z0-9_.-]+$/', $trigger)) {
                throw new \InvalidArgumentException("Invalid admin request trigger '$trigger'");
            }
        }

        $this->key = $key;
        $this->permissions = $permissions;
        $this->resourceClass = $resourceClass;
        $this->mutates = $mutates;
        $this->methods = $methods;
        $this->tokenRequired = $tokenRequired;
        $this->scopeResolver = $scopeResolver;
        $this->legacyAliases = array_values(array_unique($legacyAliases));
        $this->requestTriggers = array_values(array_unique($requestTriggers));
        $this->handler = $handler;
    }

    /** @return string[] */
    public static function getSupportedPermissions(): array
    {
        return [
            static::PERMISSION_VIEW,
            static::PERMISSION_ADD,
            static::PERMISSION_EDIT,
            static::PERMISSION_DELETE,
            static::PERMISSION_SUPER_ADMIN,
            static::PERMISSION_SELF,
        ];
    }

    /**
     * @param string $key
     * @return void
     */
    private static function assertOperationKey(string $key): void
    {
        if (!preg_match('/^[a-z][a-z0-9_]*:[A-Za-z0-9_.-]+$/', $key)) {
            throw new \InvalidArgumentException("Invalid canonical admin operation key '$key'");
        }
    }

    /** @return string */
    public function getKey(): string
    {
        return $this->key;
    }

    /** @return string[] */
    public function getPermissions(): array
    {
        return $this->permissions;
    }

    /** @return string */
    public function getResourceClass(): string
    {
        return $this->resourceClass;
    }

    /** @return bool */
    public function mutates(): bool
    {
        return $this->mutates;
    }

    /** @return string[] */
    public function getMethods(): array
    {
        return $this->methods;
    }

    /** @return bool */
    public function isTokenRequired(): bool
    {
        return $this->tokenRequired;
    }

    /** @return string|null */
    public function getScopeResolver(): ?string
    {
        return $this->scopeResolver;
    }

    /** @return string[] */
    public function getLegacyAliases(): array
    {
        return $this->legacyAliases;
    }

    /** @return string[] */
    public function getRequestTriggers(): array
    {
        return $this->requestTriggers;
    }

    /** @return string|null */
    public function getHandler(): ?string
    {
        return $this->handler;
    }
}
