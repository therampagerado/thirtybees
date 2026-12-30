<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Thirtybees\Core\Security\AdminAuthorization;

use Attachment;
use Cart;
use Combination;
use Customization;
use Db;
use DbQuery;
use Image;
use Order;
use OrderDetail;
use OrderInvoice;
use OrderReturn;
use OrderSlip;
use Product;
use ProductDownload;
use Shop;
use ShopGroup;
use ShopUrl;
use SupplyOrder;
use Stock;
use Validate;
use Warehouse;

/**
 * Loads request targets and translates them into authoritative shop scopes.
 *
 * No request identifier is treated as authorization evidence by itself. Each
 * identifier is loaded, related identifiers must agree, and the active
 * multistore context narrows the resulting target set.
 */
class AdminScopeResolver
{
    /** Apply the same active multistore boundary to module-provided scopes. */
    public function restrictToContext(AdminRequestContext $context, AdminScopeResolution $scope): AdminScopeResolution
    {
        if ($scope->getShopIds()) {
            $shops = $this->narrowShopsToContext($context, $scope->getShopIds());
            if (!$shops->isResolved()) { return $shops; }
        }
        if ($scope->getShopGroupIds()) {
            $groups = $this->narrowGroupsToContext($context, $scope->getShopGroupIds());
            if (!$groups->isResolved()) { return $groups; }
        }
        return $scope;
    }

    public function resolve(AdminRequestContext $context, string $resolver): AdminScopeResolution
    {
        $definition = AdminScopeResolverRegistry::getDefinition($resolver);
        foreach ($definition['parameters'] as $parameter) {
            $value = $context->getRequestValue($parameter, null);
            if ($value !== null && !is_scalar($value)) {
                // Legacy singular handlers cast arrays to 1. Treating the
                // array's members as targets would authorize another object.
                return AdminScopeResolution::unresolved('invalid_identifier_shape');
            }
        }
        foreach (array_unique([(string)$context->getControllerMetadata('table', '').'Box',
            (string)$context->getControllerMetadata('listId', '').'Box']) as $selection) {
            if ($selection === 'Box') { continue; }
            $values = $context->getRequestValue($selection, null);
            if ($values === null) { continue; }
            if (!is_array($values)) { return AdminScopeResolution::unresolved('invalid_bulk_selection'); }
            foreach ($values as $value) {
                if (!is_scalar($value) || !ctype_digit((string)$value) || (int)$value <= 0) {
                    return AdminScopeResolution::unresolved('invalid_bulk_identifier');
                }
            }
        }
        switch ($definition['strategy']) {
            case 'context_shop':
                return $this->resolveContext($context);
            case 'customization_file':
                return $this->resolveCustomizationFile($context);
            case 'shop':
                return $this->resolveRequestedShop($context);
            case 'shop_group':
                return $this->resolveShopGroup($context);
            case 'cart':
                return $this->resolveCarts($context);
            case 'product_image_shop':
                return $this->resolveProductImageShop($context);
            case 'product_or_image':
                return $this->resolveProducts($context);
            case 'product_download':
                return $this->resolveDownloads($context);
            case 'attachment_products':
                return $this->resolveAttachments($context);
            case 'order':
                return $this->resolveOrders($context);
            case 'order_or_supply_document':
                return $this->resolveRelatedDocuments($context);
            case 'supply_order_warehouse':
                return $this->resolveSupplyOrders($context);
            case 'warehouse':
                return $this->resolveWarehouses($context);
        }
        return AdminScopeResolution::unresolved('unsupported_scope_strategy');
    }

    private function resolveContext(AdminRequestContext $context): AdminScopeResolution
    {
        $type = (int)$context->getControllerMetadata('contextType', Shop::getContext());
        if ($type === Shop::CONTEXT_SHOP) {
            $shopId = (int)$context->getControllerMetadata('contextShopId', Shop::getContextShopID());
            return $this->validObject(new Shop($shopId))
                ? AdminScopeResolution::shops([$shopId])
                : AdminScopeResolution::unresolved('invalid_context_shop');
        }
        if ($type === Shop::CONTEXT_GROUP) {
            $groupId = (int)$context->getControllerMetadata('contextShopGroupId', Shop::getContextShopGroupID());
            return $this->validObject(new ShopGroup($groupId))
                ? AdminScopeResolution::shopGroups([$groupId])
                : AdminScopeResolution::unresolved('invalid_context_shop_group');
        }
        if ($type !== Shop::CONTEXT_ALL) {
            return AdminScopeResolution::unresolved('invalid_context_type');
        }

        $shopIds = array_map('intval', Shop::getShops(false, null, true));
        return $shopIds
            ? AdminScopeResolution::shops($shopIds)
            : AdminScopeResolution::unresolved('no_context_shops');
    }

    private function resolveCustomizationFile(AdminRequestContext $context): AdminScopeResolution
    {
        $customizationIds = $this->requestIds($context, 'id_customization');
        if (count($customizationIds) !== 1) {
            return AdminScopeResolution::unresolved('invalid_customization');
        }

        $rawIndex = $context->getRequestValue('customization_index', null);
        if (!is_scalar($rawIndex) || !preg_match('/^\d+$/', (string)$rawIndex)) {
            return AdminScopeResolution::unresolved('invalid_customization_file');
        }

        $customization = new Customization($customizationIds[0]);
        if (!$this->validObject($customization) || (int)$customization->id_cart <= 0) {
            return AdminScopeResolution::unresolved('invalid_customization');
        }

        $value = Db::readOnly()->getValue(
            (new DbQuery())
                ->select('`value`')
                ->from('customized_data')
                ->where('`id_customization` = '.(int)$customization->id)
                ->where('`type` = '.(int)Product::CUSTOMIZE_FILE)
                ->where('`index` = '.(int)$rawIndex)
        );
        if (!is_string($value) || !Validate::isMd5($value)) {
            return AdminScopeResolution::unresolved('invalid_customization_file');
        }

        $cart = new Cart((int)$customization->id_cart);
        if (!$this->validObject($cart) || (int)$cart->id_shop <= 0) {
            return AdminScopeResolution::unresolved('invalid_customization_cart');
        }

        $hasContext = false;
        $cartIds = $this->requestIds($context, 'id_cart');
        if ($cartIds) {
            $hasContext = true;
            if (count($cartIds) !== 1 || $cartIds[0] !== (int)$customization->id_cart) {
                return AdminScopeResolution::unresolved('customization_cart_mismatch');
            }
        }

        $orderIds = $this->requestIds($context, 'id_order');
        foreach ($this->requestIds($context, 'id_order_return') as $returnId) {
            $hasContext = true;
            $orderReturn = new OrderReturn($returnId);
            if (!$this->validObject($orderReturn) || (int)$orderReturn->id_order <= 0) {
                return AdminScopeResolution::unresolved('invalid_customization_return');
            }
            $linked = Db::readOnly()->getValue(
                (new DbQuery())
                    ->select('1')
                    ->from('order_return_detail')
                    ->where('`id_order_return` = '.(int)$returnId)
                    ->where('`id_customization` = '.(int)$customization->id)
            );
            if (!$linked) {
                return AdminScopeResolution::unresolved('customization_return_mismatch');
            }
            $orderIds[] = (int)$orderReturn->id_order;
        }

        foreach ($this->uniqueIds($orderIds) as $orderId) {
            $hasContext = true;
            $order = new Order($orderId);
            if (!$this->validObject($order)
                || (int)$order->id_cart !== (int)$customization->id_cart
                || (int)$order->id_shop !== (int)$cart->id_shop
            ) {
                return AdminScopeResolution::unresolved('customization_order_mismatch');
            }
        }

        if (!$hasContext) {
            return AdminScopeResolution::unresolved('missing_customization_context');
        }
        return $this->narrowShopsToContext($context, [(int)$cart->id_shop]);
    }

    private function resolveRequestedShop(AdminRequestContext $context): AdminScopeResolution
    {
        $shopIds = $this->requestIds($context, 'id_shop');
        foreach ($this->requestIds($context, 'id_shop_url') as $shopUrlId) {
            $shopUrl = new ShopUrl($shopUrlId);
            if (!$this->validObject($shopUrl) || (int)$shopUrl->id_shop <= 0) {
                return AdminScopeResolution::unresolved('invalid_shop_url');
            }
            $shopIds[] = (int)$shopUrl->id_shop;
        }
        if ($this->isTable($context, ['shop', 'shop_url'])) {
            $shopIds = array_merge($shopIds, $this->selectedObjectIds($context));
        }
        $shopIds = $this->uniqueIds($shopIds);
        if ($shopIds) {
            foreach ($shopIds as $shopId) {
                if (!$this->validObject(new Shop($shopId))) {
                    return AdminScopeResolution::unresolved('invalid_requested_shop');
                }
            }
            return $this->narrowShopsToContext($context, $shopIds);
        }

        $groupIds = $this->requestIds($context, 'id_shop_group');
        if ($groupIds) {
            foreach ($groupIds as $groupId) {
                if (!$this->validObject(new ShopGroup($groupId))) {
                    return AdminScopeResolution::unresolved('invalid_requested_shop_group');
                }
            }
            return $this->narrowGroupsToContext($context, $groupIds);
        }
        return $this->resolveContext($context);
    }

    private function resolveShopGroup(AdminRequestContext $context): AdminScopeResolution
    {
        $groupIds = $this->requestIds($context, 'id_shop_group');
        if ($this->isTable($context, ['shop_group'])) {
            $groupIds = array_merge($groupIds, $this->selectedObjectIds($context));
        }
        $groupIds = $this->uniqueIds($groupIds);
        if (!$groupIds) {
            return $this->resolveContext($context);
        }
        foreach ($groupIds as $groupId) {
            if (!$this->validObject(new ShopGroup($groupId))) {
                return AdminScopeResolution::unresolved('invalid_shop_group');
            }
        }
        return $this->narrowGroupsToContext($context, $groupIds);
    }

    private function resolveCarts(AdminRequestContext $context): AdminScopeResolution
    {
        $cartIds = $this->requestIds($context, 'id_cart');
        if ($this->isTable($context, ['cart'])) {
            $cartIds = array_merge($cartIds, $this->selectedObjectIds($context));
        }
        $cartIds = $this->uniqueIds($cartIds);
        if (!$cartIds) {
            return $this->resolveContext($context);
        }

        $shopIds = [];
        foreach ($cartIds as $cartId) {
            $cart = new Cart($cartId);
            if (!$this->validObject($cart) || (int)$cart->id_shop <= 0) {
                return AdminScopeResolution::unresolved('invalid_cart');
            }
            $shopIds[] = (int)$cart->id_shop;
        }
        return $this->narrowShopsToContext($context, $shopIds);
    }

    private function resolveProductImageShop(AdminRequestContext $context): AdminScopeResolution
    {
        $productId = $context->getRequestValue('id_product');
        $imageId = $context->getRequestValue('id_image');
        $shopId = $context->getRequestValue('id_shop');
        foreach ([$productId, $imageId, $shopId] as $id) {
            if (!is_scalar($id) || !Validate::isUnsignedId($id) || (int)$id <= 0) {
                return AdminScopeResolution::unresolved('invalid_image_shop_identifiers');
            }
        }
        // An image may legitimately be unassociated from the target shop.
        // Read its authoritative parent independently of shop-context loading.
        $imageProductId = (int)Db::getInstance()->getValue(
            (new DbQuery())->select('id_product')->from('image')->where('id_image='.(int)$imageId)
        );
        $product = new Product((int)$productId);
        $shop = new Shop((int)$shopId);
        if (!$imageProductId || !$this->validObject($product) || !$this->validObject($shop)
            || $imageProductId !== (int)$productId
            || !$product->isAssociatedToShop((int)$shopId)
        ) {
            return AdminScopeResolution::unresolved('inconsistent_image_shop');
        }
        return $this->narrowShopsToContext($context, [(int)$shopId]);
    }

    private function resolveProducts(AdminRequestContext $context): AdminScopeResolution
    {
        $directProductIds = $this->requestIds($context, 'id_product');
        foreach ($this->requestIds($context, 'id_image') as $imageId) {
            $image = new Image($imageId);
            if (!$this->validObject($image) || (int)$image->id_product <= 0) {
                return AdminScopeResolution::unresolved('invalid_product_image');
            }
            $directProductIds[] = (int)$image->id_product;
        }
        foreach ($this->requestIds($context, 'id_product_attribute') as $combinationId) {
            $combination = new Combination($combinationId);
            if (!$this->validObject($combination) || (int)$combination->id_product <= 0) {
                return AdminScopeResolution::unresolved('invalid_product_combination');
            }
            $directProductIds[] = (int)$combination->id_product;
        }
        $directProductIds = $this->uniqueIds($directProductIds);
        if (count($directProductIds) > 1) {
            return AdminScopeResolution::unresolved('inconsistent_product_identifiers');
        }

        $productIds = $directProductIds;
        if ($this->isTable($context, ['product'])) {
            $productIds = array_merge($productIds, $this->selectedObjectIds($context));
        }
        return $productIds
            ? $this->resolveProductShopIds($context, $productIds)
            : $this->resolveContext($context);
    }

    private function resolveDownloads(AdminRequestContext $context): AdminScopeResolution
    {
        $productIds = $this->requestIds($context, 'id_product');
        foreach ($this->requestIds($context, 'id_product_download') as $downloadId) {
            $download = new ProductDownload($downloadId);
            if (!$this->validObject($download) || (int)$download->id_product <= 0) {
                return AdminScopeResolution::unresolved('invalid_product_download');
            }
            $productIds[] = (int)$download->id_product;
        }
        $productIds = $this->uniqueIds($productIds);
        if (count($productIds) > 1) {
            return AdminScopeResolution::unresolved('inconsistent_download_identifiers');
        }
        return $productIds
            ? $this->resolveProductShopIds($context, $productIds)
            : $this->resolveContext($context);
    }

    private function resolveAttachments(AdminRequestContext $context): AdminScopeResolution
    {
        $productIds = $this->requestIds($context, 'id_product');
        $attachmentIds = $this->requestIds($context, 'id_attachment');
        if ($this->isTable($context, ['attachment'])) {
            $attachmentIds = array_merge($attachmentIds, $this->selectedObjectIds($context));
        }
        foreach ($this->uniqueIds($attachmentIds) as $attachmentId) {
            $attachment = new Attachment($attachmentId);
            if (!$this->validObject($attachment)) {
                return AdminScopeResolution::unresolved('invalid_attachment');
            }
            $rows = Db::readOnly()->getArray(
                (new DbQuery())
                    ->select('`id_product`')
                    ->from('product_attachment')
                    ->where('`id_attachment` = '.(int)$attachmentId)
            );
            foreach ($rows as $row) {
                $productIds[] = (int)$row['id_product'];
            }
        }
        $productIds = $this->uniqueIds($productIds);
        return $productIds
            ? $this->resolveProductShopIds($context, $productIds)
            : $this->resolveContext($context);
    }

    private function resolveOrders(AdminRequestContext $context): AdminScopeResolution
    {
        $directOrderIds = $this->resolveOrderReferenceIds($context);
        if ($directOrderIds === false) {
            return AdminScopeResolution::unresolved('invalid_order_reference');
        }
        if (count($directOrderIds) > 1) {
            return AdminScopeResolution::unresolved('inconsistent_order_identifiers');
        }
        $orderIds = $directOrderIds;
        if ($this->isTable($context, ['orders', 'order'])) {
            $orderIds = array_merge($orderIds, $this->selectedObjectIds($context));
        }
        return $orderIds
            ? $this->resolveOrderShopIds($context, $orderIds)
            : $this->resolveContext($context);
    }

    private function resolveRelatedDocuments(AdminRequestContext $context): AdminScopeResolution
    {
        $orderIds = $this->resolveOrderReferenceIds($context, true);
        if ($orderIds === false) {
            return AdminScopeResolution::unresolved('invalid_related_order_reference');
        }

        $supplyOrderIds = $this->requestIds($context, 'id_supply_order');
        if ($orderIds && $supplyOrderIds) {
            return AdminScopeResolution::unresolved('mixed_document_identifiers');
        }
        if ($supplyOrderIds) {
            return $this->resolveSupplyOrderIds($context, $supplyOrderIds, []);
        }
        if ($orderIds) {
            return $this->resolveOrderShopIds($context, $orderIds);
        }
        return $this->resolveContext($context);
    }

    private function resolveSupplyOrders(AdminRequestContext $context): AdminScopeResolution
    {
        $supplyOrderIds = $this->requestIds($context, 'id_supply_order');
        if ($this->isTable($context, ['supply_order'])) {
            $supplyOrderIds = array_merge($supplyOrderIds, $this->selectedObjectIds($context));
        }
        return $this->resolveSupplyOrderIds(
            $context,
            $this->uniqueIds($supplyOrderIds),
            $this->requestIds($context, 'id_warehouse')
        );
    }

    private function resolveWarehouses(AdminRequestContext $context): AdminScopeResolution
    {
        $newWarehouse = $this->isTable($context, ['warehouse'])
            && ($context->isSubmitted('submitAddwarehouse') || $context->isSubmitted('submitAddwarehouseAndStay')
                || in_array($context->getRequestValue('action'), ['save', 'add'], true))
            && !(int)$context->getControllerMetadata('objectId', 0);
        foreach (['id_warehouse', 'id_stock', 'id_warehouse_to'] as $identifier) {
            $value = $context->getRequestValue($identifier, null);
            if (is_scalar($value) && (string)$value === '0'
                && ($identifier === 'id_stock' || ($identifier === 'id_warehouse' && $newWarehouse))) {
                continue;
            }
            if ($context->getRequestValue($identifier, null) !== null
                && (!is_scalar($context->getRequestValue($identifier))
                    || !preg_match('/^[1-9][0-9]*$/D', (string)$context->getRequestValue($identifier)))) {
                return AdminScopeResolution::unresolved('invalid_warehouse_identifier');
            }
        }
        $warehouseIds = $this->requestIds($context, 'id_warehouse');
        if ($this->isTable($context, ['warehouse'])) {
            $warehouseIds = array_merge($warehouseIds, $this->selectedObjectIds($context));
        }
        foreach ($this->requestIds($context, 'id_stock') as $stockId) {
            $stock = new Stock($stockId);
            if (!$this->validObject($stock)
                || ($warehouseIds && !in_array((int)$stock->id_warehouse, $warehouseIds, true))
                || ($this->requestIds($context, 'id_product')
                    && $this->requestIds($context, 'id_product') !== [(int)$stock->id_product])
                || ($context->getRequestValue('id_product_attribute', null) !== null
                    && (int)$context->getRequestValue('id_product_attribute') !== (int)$stock->id_product_attribute)
            ) {
                return AdminScopeResolution::unresolved('inconsistent_stock_identifiers');
            }
            $warehouseIds[] = (int)$stock->id_warehouse;
        }
        $warehouseIds = array_merge($warehouseIds, $this->requestIds($context, 'id_warehouse_to'));
        $scope = $warehouseIds ? $this->resolveSupplyOrderIds($context, [], $warehouseIds) : null;
        if ($scope && !$scope->isResolved()) { return $scope; }
        if ($context->hasBodyValue('checkBoxShopAsso_warehouse')) {
            $associations = $context->getRequestValue('checkBoxShopAsso_warehouse');
            if (!is_array($associations)) {
                return AdminScopeResolution::unresolved('invalid_warehouse_associations');
            }
            $shopIds = $scope ? $scope->getShopIds() : [];
            foreach (array_keys($associations) as $shopId) {
                if (!ctype_digit((string)$shopId) || !$this->validObject(new Shop((int)$shopId))) {
                    return AdminScopeResolution::unresolved('invalid_warehouse_shop');
                }
                $shopIds[] = (int)$shopId;
            }
            return $this->narrowShopsToContext($context, $shopIds);
        }
        return $scope ?: $this->resolveContext($context);
    }

    /** @return int[]|false */
    private function resolveOrderReferenceIds(AdminRequestContext $context, bool $includeDelivery = false)
    {
        $orderIds = $this->requestIds($context, 'id_order');
        foreach ($this->requestIds($context, 'id_order_detail') as $detailId) {
            $detail = new OrderDetail($detailId);
            if (!$this->validObject($detail) || (int)$detail->id_order <= 0) {
                return false;
            }
            $order = new Order((int)$detail->id_order);
            if (!$this->validObject($order) || (int)$detail->id_shop !== (int)$order->id_shop) {
                return false;
            }
            $orderIds[] = (int)$detail->id_order;
        }
        foreach ($this->requestIds($context, 'id_order_invoice') as $invoiceId) {
            $invoice = new OrderInvoice($invoiceId);
            if (!$this->validObject($invoice) || (int)$invoice->id_order <= 0) {
                return false;
            }
            $orderIds[] = (int)$invoice->id_order;
        }
        foreach ($this->requestIds($context, 'id_order_slip') as $slipId) {
            $slip = new OrderSlip($slipId);
            if (!$this->validObject($slip) || (int)$slip->id_order <= 0) {
                return false;
            }
            $orderIds[] = (int)$slip->id_order;
        }
        if ($includeDelivery) {
            foreach ($this->requestIds($context, 'id_delivery') as $deliveryNumber) {
                $rows = Db::readOnly()->getArray(
                    (new DbQuery())
                        ->select('`id_order`')
                        ->from('orders')
                        ->where('`delivery_number` = '.(int)$deliveryNumber)
                );
                if (!$rows) {
                    return false;
                }
                foreach ($rows as $row) {
                    $orderIds[] = (int)$row['id_order'];
                }
            }
        }
        return $this->uniqueIds($orderIds);
    }

    private function resolveOrderShopIds(AdminRequestContext $context, array $orderIds): AdminScopeResolution
    {
        $shopIds = [];
        foreach ($this->uniqueIds($orderIds) as $orderId) {
            $order = new Order($orderId);
            if (!$this->validObject($order) || (int)$order->id_shop <= 0) {
                return AdminScopeResolution::unresolved('invalid_order');
            }
            $shopIds[] = (int)$order->id_shop;
        }
        return $this->narrowShopsToContext($context, $shopIds);
    }

    private function resolveSupplyOrderIds(
        AdminRequestContext $context,
        array $supplyOrderIds,
        array $warehouseIds
    ): AdminScopeResolution {
        foreach ($this->uniqueIds($supplyOrderIds) as $supplyOrderId) {
            $supplyOrder = new SupplyOrder($supplyOrderId);
            if (!$this->validObject($supplyOrder) || (int)$supplyOrder->id_warehouse <= 0) {
                return AdminScopeResolution::unresolved('invalid_supply_order');
            }
            $warehouseIds[] = (int)$supplyOrder->id_warehouse;
        }
        $warehouseIds = $this->uniqueIds($warehouseIds);
        if (!$warehouseIds) {
            return $this->resolveContext($context);
        }
        if (count($warehouseIds) > 1 && $supplyOrderIds && $this->requestIds($context, 'id_warehouse')) {
            return AdminScopeResolution::unresolved('inconsistent_supply_order_identifiers');
        }

        $shopIds = [];
        foreach ($warehouseIds as $warehouseId) {
            $warehouse = new Warehouse($warehouseId);
            if (!$this->validObject($warehouse)) {
                return AdminScopeResolution::unresolved('invalid_warehouse');
            }
            $shops = $warehouse->getShops();
            if (!$shops) {
                return AdminScopeResolution::unresolved('warehouse_without_shop');
            }
            foreach ($shops as $shop) {
                $shopIds[] = (int)$shop['id_shop'];
            }
        }
        return $this->narrowShopsToContext($context, $shopIds);
    }

    private function resolveProductShopIds(AdminRequestContext $context, array $productIds): AdminScopeResolution
    {
        $shopIds = [];
        foreach ($this->uniqueIds($productIds) as $productId) {
            if (!$this->validObject(new Product($productId))) {
                return AdminScopeResolution::unresolved('invalid_product');
            }
            $rows = Product::getShopsByProduct($productId);
            if (!$rows) {
                return AdminScopeResolution::unresolved('product_without_shop');
            }
            $productShopIds = [];
            foreach ($rows as $row) {
                $productShopIds[] = (int)$row['id_shop'];
            }
            $narrowed = $this->narrowShopIds($context, $productShopIds);
            if (!$narrowed) {
                return AdminScopeResolution::unresolved('product_outside_context');
            }
            $shopIds = array_merge($shopIds, $narrowed);
        }
        return AdminScopeResolution::shops($shopIds);
    }

    private function narrowShopsToContext(AdminRequestContext $context, array $shopIds): AdminScopeResolution
    {
        $targets = $this->uniqueIds($shopIds);
        $allowed = $this->narrowShopIds($context, $targets);
        // These are independent targets, unlike the alternative shop
        // associations of a shared product. Never discard a bulk target.
        return $targets && count($allowed) === count($targets)
            ? AdminScopeResolution::shops($targets)
            : AdminScopeResolution::unresolved('scope_outside_context');
    }

    /** @return int[] */
    private function narrowShopIds(AdminRequestContext $context, array $shopIds): array
    {
        $shopIds = $this->uniqueIds($shopIds);
        $type = (int)$context->getControllerMetadata('contextType', Shop::getContext());
        if ($type === Shop::CONTEXT_SHOP) {
            $contextShopId = (int)$context->getControllerMetadata('contextShopId', Shop::getContextShopID());
            return in_array($contextShopId, $shopIds, true) ? [$contextShopId] : [];
        }
        if ($type === Shop::CONTEXT_GROUP) {
            $contextGroupId = (int)$context->getControllerMetadata('contextShopGroupId', Shop::getContextShopGroupID());
            return array_values(array_filter($shopIds, static function ($shopId) use ($contextGroupId) {
                $shop = new Shop((int)$shopId);
                return Validate::isLoadedObject($shop) && (int)$shop->id_shop_group === $contextGroupId;
            }));
        }
        return $type === Shop::CONTEXT_ALL ? $shopIds : [];
    }

    private function narrowGroupsToContext(AdminRequestContext $context, array $groupIds): AdminScopeResolution
    {
        $groupIds = $this->uniqueIds($groupIds);
        $targetCount = count($groupIds);
        $type = (int)$context->getControllerMetadata('contextType', Shop::getContext());
        if ($type === Shop::CONTEXT_SHOP) {
            $shopId = (int)$context->getControllerMetadata('contextShopId', Shop::getContextShopID());
            $shop = new Shop($shopId);
            $groupId = $this->validObject($shop) ? (int)$shop->id_shop_group : 0;
            $groupIds = in_array($groupId, $groupIds, true) ? [$groupId] : [];
        } elseif ($type === Shop::CONTEXT_GROUP) {
            $groupId = (int)$context->getControllerMetadata('contextShopGroupId', Shop::getContextShopGroupID());
            $groupIds = in_array($groupId, $groupIds, true) ? [$groupId] : [];
        } elseif ($type !== Shop::CONTEXT_ALL) {
            $groupIds = [];
        }
        return $groupIds && count($groupIds) === $targetCount
            ? AdminScopeResolution::shopGroups($groupIds)
            : AdminScopeResolution::unresolved('shop_group_outside_context');
    }

    /** @return int[] */
    private function requestIds(AdminRequestContext $context, string $name): array
    {
        $value = $context->getRequestValue($name, []);
        $values = is_array($value) ? $value : [$value];
        return $this->uniqueIds($values);
    }

    /** @return int[] */
    private function selectedObjectIds(AdminRequestContext $context): array
    {
        $ids = $context->getControllerMetadata('selectedObjectIds', []);
        return is_array($ids) ? $this->uniqueIds($ids) : [];
    }

    private function isTable(AdminRequestContext $context, array $tables): bool
    {
        return in_array((string)$context->getControllerMetadata('table', ''), $tables, true);
    }

    /** @return int[] */
    private function uniqueIds(array $ids): array
    {
        $result = [];
        foreach ($ids as $id) {
            if (is_scalar($id) && (int)$id > 0) {
                $result[(int)$id] = (int)$id;
            }
        }
        return array_values($result);
    }

    private function validObject($object): bool
    {
        return is_object($object) && Validate::isLoadedObject($object);
    }
}
