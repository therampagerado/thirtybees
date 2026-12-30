<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Thirtybees\Core\Security\AdminAuthorization;

/**
 * Declares the object identifiers needed by package-3 shop-scope checks.
 *
 * Identifier extraction is kept separate from Package 3's database-backed
 * resolver so operation discovery never mistakes request data for authority.
 */
class AdminScopeResolverRegistry
{
    const DEFINITIONS = [
        'attachment_shop' => [
            'strategy' => 'attachment_products',
            'parameters' => ['id_attachment', 'id_product'],
        ],
        'cart_shop' => [
            'strategy' => 'cart',
            'parameters' => ['id_cart'],
        ],
        'current_shop' => [
            'strategy' => 'context_shop',
            'parameters' => [],
        ],
        'customization_file_shop' => [
            'strategy' => 'customization_file',
            'parameters' => ['id_customization', 'customization_index', 'id_cart', 'id_order', 'id_order_return'],
        ],
        'download_shop' => [
            'strategy' => 'product_download',
            'parameters' => ['id_product_download', 'id_product'],
        ],
        'order_shop' => [
            'strategy' => 'order',
            'parameters' => ['id_order', 'id_order_detail', 'id_order_invoice', 'id_order_slip'],
        ],
        'product_image_shop' => [
            'strategy' => 'product_image_shop',
            'parameters' => ['id_product', 'id_image', 'id_shop'],
        ],
        'product_shop' => [
            'strategy' => 'product_or_image',
            'parameters' => ['id_product', 'id_image', 'id_product_attribute'],
        ],
        'related_document_shop' => [
            'strategy' => 'order_or_supply_document',
            'parameters' => ['id_order', 'id_order_invoice', 'id_order_slip', 'id_delivery', 'id_supply_order'],
        ],
        'requested_shop' => [
            'strategy' => 'shop',
            'parameters' => ['id_shop', 'id_shop_url', 'id_shop_group'],
        ],
        'shop_group' => [
            'strategy' => 'shop_group',
            'parameters' => ['id_shop_group'],
        ],
        'supply_order_shop' => [
            'strategy' => 'supply_order_warehouse',
            'parameters' => ['id_supply_order', 'id_warehouse'],
        ],
        'warehouse_shop' => [
            'strategy' => 'warehouse',
            'parameters' => ['id_warehouse', 'id_stock', 'id_warehouse_to', 'id_product', 'id_product_attribute'],
        ],
    ];

    /**
     * @param string $resolver
     * @return bool
     */
    public static function supports(string $resolver): bool
    {
        return isset(static::DEFINITIONS[$resolver]);
    }

    /**
     * @param string $resolver
     * @return array
     */
    public static function getDefinition(string $resolver): array
    {
        if (!static::supports($resolver)) {
            throw new \InvalidArgumentException("Unknown admin scope resolver '$resolver'");
        }
        return static::DEFINITIONS[$resolver];
    }

    /**
     * @return array
     */
    public static function getDefinitions(): array
    {
        return static::DEFINITIONS;
    }

    /** Controller-local extensions cannot replace framework scope definitions. */
    public static function validateModuleResolvers(array $resolvers): void
    {
        foreach ($resolvers as $name => $resolver) {
            if (!is_string($name) || !preg_match('/^[a-z][a-z0-9_]*\.[a-z][a-z0-9_.]*$/D', $name)
                || static::supports($name) || !$resolver instanceof AdminModuleScopeResolver) {
                throw new \InvalidArgumentException('Module scopes require a module-prefixed name and an AdminModuleScopeResolver');
            }
        }
    }

    /**
     * Extract positive identifiers without loading objects or trusting them as
     * authorization evidence. AdminScopeResolver maps them to authoritative
     * shops and AdminScopeAuthorizer verifies employee authority.
     *
     * @param AdminRequestContext $context
     * @param string $resolver
     * @return array<string, int>
     */
    public static function resolveIdentifiers(AdminRequestContext $context, string $resolver): array
    {
        $definition = static::getDefinition($resolver);
        $identifiers = [];
        foreach ($definition['parameters'] as $parameter) {
            $value = $context->getRequestValue($parameter, 0);
            if (is_scalar($value) && (int)$value > 0) {
                $identifiers[$parameter] = (int)$value;
            }
        }
        return $identifiers;
    }
}
