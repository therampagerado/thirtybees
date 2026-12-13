<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Thirtybees\Core\Security\AdminAuthorization;

/**
 * Immutable database-backed resolution of an operation to shop boundaries.
 */
class AdminScopeResolution
{
    /** @var bool */
    private $resolved;

    /** @var int[] */
    private $shopIds;

    /** @var int[] */
    private $shopGroupIds;

    /** @var string */
    private $reason;

    /**
     * @param bool $resolved
     * @param int[] $shopIds
     * @param int[] $shopGroupIds
     * @param string $reason
     */
    public function __construct(bool $resolved, array $shopIds = [], array $shopGroupIds = [], string $reason = '')
    {
        $this->resolved = $resolved;
        $this->shopIds = $this->normalizeIds($shopIds);
        $this->shopGroupIds = $this->normalizeIds($shopGroupIds);
        $this->reason = $reason;

        if ($resolved && !$this->shopIds && !$this->shopGroupIds) {
            throw new \InvalidArgumentException('A resolved admin scope must contain at least one shop or shop group');
        }
    }

    /** @return self */
    public static function unresolved(string $reason): self
    {
        return new static(false, [], [], $reason);
    }

    /** @return self */
    public static function shops(array $shopIds): self
    {
        return new static(true, $shopIds);
    }

    /** @return self */
    public static function shopGroups(array $shopGroupIds): self
    {
        return new static(true, [], $shopGroupIds);
    }

    /** @return bool */
    public function isResolved(): bool
    {
        return $this->resolved;
    }

    /** @return int[] */
    public function getShopIds(): array
    {
        return $this->shopIds;
    }

    /** @return int[] */
    public function getShopGroupIds(): array
    {
        return $this->shopGroupIds;
    }

    /** @return string */
    public function getReason(): string
    {
        return $this->reason;
    }

    /** @param array $ids @return int[] */
    private function normalizeIds(array $ids): array
    {
        $normalized = [];
        foreach ($ids as $id) {
            $id = (int)$id;
            if ($id > 0) {
                $normalized[$id] = $id;
            }
        }
        return array_values($normalized);
    }
}
