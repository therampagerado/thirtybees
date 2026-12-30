<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 * @license Open Software License (OSL 3.0)
 */

namespace Thirtybees\Core\Security\AdminAuthorization;

use Configuration;
use Customer;
use Db;
use Employee;
use Product;
use Shop;
use ShopGroup;
use Validate;

/** Authorizes the complete import before any row or truncate operation runs. */
class AdminImportAuthorization
{
    private $employee;

    public function __construct(Employee $employee)
    {
        $this->employee = $employee;
    }

    public function authorizeEntity(string $entity, bool $truncate): void
    {
        $resources = [
            'categories' => 'AdminCategoriesController',
            'products' => 'AdminProductsController',
            'combinations' => 'AdminProductsController',
            'customers' => 'AdminCustomersController',
            'addresses' => 'AdminAddressesController',
            'manufacturers' => 'AdminManufacturersController',
            'suppliers' => 'AdminSuppliersController',
            'alias' => 'AdminSearchConfController',
            'store_contacts' => 'AdminStoresController',
            'supply_orders' => 'AdminSupplyOrdersController',
            'supply_order_details' => 'AdminSupplyOrdersController',
        ];
        if (!isset($resources[$entity])) {
            if (!$this->employee->isSuperAdmin()) {
                throw new AdminImportAuthorizationException(AdminAuthorizationDecision::DENY_PERMISSION, 'Custom imports require superadmin authority');
            }
        } else {
            // A CSV can both create and update records, including implicit
            // matches. Require both authorities before processing the file.
            foreach ($truncate ? ['add', 'edit', 'delete'] : ['add', 'edit'] as $permission) {
                if (!$this->employee->hasAccess($resources[$entity], $permission)) {
                    throw new AdminImportAuthorizationException(AdminAuthorizationDecision::DENY_PERMISSION, 'Import requires write permission for the selected entity');
                }
            }
        }
        if ($truncate && !$this->employee->isSuperAdmin()) {
            throw new AdminImportAuthorizationException(AdminAuthorizationDecision::DENY_PERMISSION, 'Truncating import data requires superadmin authority');
        }
        // Other importers mutate shared/global records and have no row-level
        // shop contract. Keep those operations within full-shop authority.
        if ($truncate || !in_array($entity, ['products', 'customers'], true)) {
            $this->authorizeShops(Shop::getCompleteListOfShopsID());
        }
    }

    public function authorizeRow(string $entity, array $row, string $separator): void
    {
        if ($entity === 'customers') {
            if (!empty($row['id'])) {
                $customer = new Customer((int)$row['id']);
                if (Validate::isLoadedObject($customer)) {
                    $shops = [(int)$customer->id_shop];
                    $group = new ShopGroup((int)$customer->id_shop_group);
                    if ($group->share_customer) {
                        $shops = ShopGroup::getShopsFromGroup((int)$group->id);
                    }
                    $this->authorizeShops($shops);
                }
            }
            $this->authorizeShops($this->shopIds(
                $row['id_shop'] ?? Configuration::get('PS_SHOP_DEFAULT'), $separator, false
            ));
        } elseif ($entity === 'products') {
            $ids = !empty($row['id']) ? [(int)$row['id']] : [];
            if (!empty($row['reference'])) {
                $matches = Db::getInstance()->executeS(
                    'SELECT id_product FROM `'._DB_PREFIX_.'product` WHERE reference = \''.pSQL($row['reference']).'\''
                );
                $ids = array_merge($ids, array_column($matches, 'id_product'));
            }
            foreach (array_unique($ids) as $id) {
                if (Validate::isLoadedObject(new Product((int)$id))) {
                    $this->authorizeShops(array_column(Product::getShopsByProduct((int)$id), 'id_shop'));
                }
            }
            $this->authorizeShops(empty($row['shop'])
                ? Shop::getContextListShopID()
                : $this->shopIds($row['shop'], $separator, true));
        }
    }

    private function shopIds($value, string $separator, bool $allowNames): array
    {
        $ids = [];
        foreach (explode($separator, (string)$value) as $shop) {
            $shop = trim($shop);
            $id = ctype_digit($shop) ? (int)$shop : ($allowNames ? (int)Shop::getIdByName($shop) : 0);
            if ($id <= 0) {
                throw new AdminImportAuthorizationException(AdminAuthorizationDecision::DENY_SCOPE_UNRESOLVED, 'Invalid import shop');
            }
            $ids[] = $id;
        }
        return $ids;
    }

    private function authorizeShops(array $ids): void
    {
        $contextIds = array_map('intval', Shop::getContextListShopID());
        if (!$ids) {
            throw new AdminImportAuthorizationException(AdminAuthorizationDecision::DENY_SCOPE_UNRESOLVED, 'Unable to resolve import shop scope');
        }
        foreach (array_unique(array_map('intval', $ids)) as $id) {
            if ($id <= 0 || !Shop::getShop($id) || !in_array($id, $contextIds, true)
                || !$this->employee->hasAuthOnShop($id)
            ) {
                throw new AdminImportAuthorizationException(AdminAuthorizationDecision::DENY_SCOPE, 'Import target is outside the authorized shop scope');
            }
        }
    }
}
