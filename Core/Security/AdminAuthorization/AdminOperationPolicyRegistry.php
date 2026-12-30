<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Thirtybees\Core\Security\AdminAuthorization;

/**
 * Reviewed, data-only inventory of core and pinned bundled admin handlers.
 */
class AdminOperationPolicyRegistry
{
    const DEFINITIONS = [
        'AdminAccessController' => [
            ['handler' => 'ajaxProcessUpdateAccess', 'key' => 'ajax:updateaccess', 'permissions' => ['super_admin'], 'resource' => 'AdminAccessController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:updateaccess']],
            ['handler' => 'ajaxProcessUpdateModuleAccess', 'key' => 'ajax:updatemoduleaccess', 'permissions' => ['super_admin'], 'resource' => 'AdminAccessController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:updatemoduleaccess']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['super_admin'], 'resource' => 'AdminAccessController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitSaveController']],
        ],
        'AdminAddonsCatalogController' => [
            ['handler' => 'processModule', 'key' => 'process:module', 'permissions' => ['view'], 'resource' => 'AdminAddonsCatalogController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:module']],
            ['handler' => 'processSection', 'key' => 'process:section', 'permissions' => ['view'], 'resource' => 'AdminAddonsCatalogController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:section']],
        ],
        'AdminAddressesController' => [
            ['handler' => 'ajaxProcess', 'key' => 'ajax:default', 'permissions' => ['view'], 'resource' => 'AdminAddressesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:default']],
            ['handler' => 'processAdd', 'key' => 'process:add', 'permissions' => ['add'], 'resource' => 'AdminAddressesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:add']],
            ['handler' => 'processAddressFormat', 'key' => 'process:addressformat', 'permissions' => ['add'], 'resource' => 'AdminAddressesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:addressformat']],
            ['handler' => 'processBulkDelete', 'key' => 'process:bulkdelete', 'permissions' => ['delete'], 'resource' => 'AdminAddressesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:bulkdelete']],
            ['handler' => 'processDelete', 'key' => 'process:delete', 'permissions' => ['delete'], 'resource' => 'AdminAddressesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:delete']],
            ['handler' => 'processSave', 'key' => 'process:save', 'permissions' => ['edit'], 'resource' => 'AdminAddressesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:save']],
        ],
        'AdminAdminPreferencesController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess', 'permissions' => ['view'], 'resource' => 'AdminAdminPreferencesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
        ],
        'AdminAuthorizationController' => [
            ['handler' => 'postProcess', 'key' => 'view:list', 'permissions' => ['super_admin'], 'resource' => 'AdminAuthorizationController', 'mutates' => false, 'methods' => ['GET'], 'tokenRequired' => false, 'scope' => null, 'triggers' => []],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.changemode', 'permissions' => ['super_admin'], 'resource' => 'AdminAuthorizationController', 'mutates' => true, 'methods' => ['POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitAdminAuthorizationMode']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.resetobservations', 'permissions' => ['super_admin'], 'resource' => 'AdminAuthorizationController', 'mutates' => true, 'methods' => ['POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitResetAdminAuthorizationObservations']],
        ],
        'AdminAttachmentsController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminAttachmentsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'attachment_shop', 'triggers' => ['submit:submitAdd']],
        ],
        'AdminAttributeGeneratorController' => [
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminAttributeGeneratorController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:generate']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess', 'permissions' => ['view'], 'resource' => 'AdminAttributeGeneratorController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'processGenerate', 'key' => 'process:generate', 'permissions' => ['edit'], 'resource' => 'AdminAttributeGeneratorController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['action:generate']],
        ],
        'AdminAttributesGroupsController' => [
            ['handler' => 'ajaxProcessUpdateAttributesPositions', 'key' => 'ajax:updateattributespositions', 'permissions' => ['edit'], 'resource' => 'AdminAttributesGroupsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:updateattributespositions']],
            ['handler' => 'ajaxProcessUpdateGroupsPositions', 'key' => 'ajax:updategroupspositions', 'permissions' => ['edit'], 'resource' => 'AdminAttributesGroupsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:updategroupspositions']],
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminAttributesGroupsController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitReset']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminAttributesGroupsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitAddattribute', 'submit:submitAdd']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.delete', 'permissions' => ['delete'], 'resource' => 'AdminAttributesGroupsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:deleteTexture', 'value:deleteattribute', 'submit:submitBulkdelete', 'value:delete']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminAttributesGroupsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:updateattribute', 'value:position']],
            ['handler' => 'processAdd', 'key' => 'process:add', 'permissions' => ['add'], 'resource' => 'AdminAttributesGroupsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:add']],
            ['handler' => 'processBulkDelete', 'key' => 'process:bulkdelete', 'permissions' => ['delete'], 'resource' => 'AdminAttributesGroupsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:bulkdelete']],
            ['handler' => 'processPosition', 'key' => 'process:position', 'permissions' => ['edit'], 'resource' => 'AdminAttributesGroupsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:position']],
            ['handler' => 'processSave', 'key' => 'process:save', 'permissions' => ['edit'], 'resource' => 'AdminAttributesGroupsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:save']],
            ['handler' => 'processUpdate', 'key' => 'process:update', 'permissions' => ['edit'], 'resource' => 'AdminAttributesGroupsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:update']],
        ],
        'AdminBackupController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess', 'permissions' => ['edit'], 'resource' => 'AdminBackupController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'processFilter', 'key' => 'process:filter', 'permissions' => ['view'], 'resource' => 'AdminBackupController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:filter']],
        ],
        'AdminBeesBlogCategoryController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.delete', 'permissions' => ['delete'], 'resource' => 'AdminBeesBlogCategoryController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['value:deleteImage']],
            ['handler' => 'processAdd', 'key' => 'process:add', 'permissions' => ['add'], 'resource' => 'AdminBeesBlogCategoryController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['action:add']],
            ['handler' => 'processDelete', 'key' => 'process:delete', 'permissions' => ['delete'], 'resource' => 'AdminBeesBlogCategoryController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['action:delete']],
            ['handler' => 'processForceDeleteImage', 'key' => 'process:forcedeleteimage', 'permissions' => ['delete'], 'resource' => 'AdminBeesBlogCategoryController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['action:forcedeleteimage']],
            ['handler' => 'processImage', 'key' => 'process:image', 'permissions' => ['edit'], 'resource' => 'AdminBeesBlogCategoryController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['action:image']],
            ['handler' => 'processUpdate', 'key' => 'process:update', 'permissions' => ['edit'], 'resource' => 'AdminBeesBlogCategoryController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['action:update']],
        ],
        'AdminBeesBlogImagesController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminBeesBlogImagesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitRegenerate']],
        ],
        'AdminBeesBlogPostController' => [
            ['handler' => 'ajaxProcessSearchProducts', 'key' => 'ajax:searchproducts', 'permissions' => ['view'], 'resource' => 'AdminBeesBlogPostController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['ajax:searchproducts']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.delete', 'permissions' => ['delete'], 'resource' => 'AdminBeesBlogPostController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['value:deleteImage']],
            ['handler' => 'processAdd', 'key' => 'process:add', 'permissions' => ['add'], 'resource' => 'AdminBeesBlogPostController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['action:add']],
            ['handler' => 'processDelete', 'key' => 'process:delete', 'permissions' => ['delete'], 'resource' => 'AdminBeesBlogPostController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['action:delete']],
            ['handler' => 'processForceDeleteImage', 'key' => 'process:forcedeleteimage', 'permissions' => ['delete'], 'resource' => 'AdminBeesBlogPostController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['action:forcedeleteimage']],
            ['handler' => 'processImage', 'key' => 'process:image', 'permissions' => ['edit'], 'resource' => 'AdminBeesBlogPostController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['action:image']],
            ['handler' => 'processProducts', 'key' => 'process:products', 'permissions' => ['edit'], 'resource' => 'AdminBeesBlogPostController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['action:products']],
            ['handler' => 'processUpdate', 'key' => 'process:update', 'permissions' => ['edit'], 'resource' => 'AdminBeesBlogPostController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['action:update']],
        ],
        'AdminBlockCategoriesController' => [
            ['handler' => 'ajaxProcessuploadThumbnailImages', 'key' => 'ajax:uploadthumbnailimages', 'permissions' => ['add'], 'resource' => 'AdminBlockCategoriesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['ajax:uploadthumbnailimages']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.delete', 'permissions' => ['delete'], 'resource' => 'AdminBlockCategoriesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['value:deleteThumb']],
        ],
        'AdminCarrierWizardController' => [
            ['handler' => 'ajaxProcessChangeRanges', 'key' => 'ajax:changeranges', 'permissions' => ['view'], 'resource' => 'AdminCarrierWizardController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:changeranges']],
            ['handler' => 'ajaxProcessFinishStep', 'key' => 'ajax:finishstep', 'permissions' => ['edit'], 'resource' => 'AdminCarrierWizardController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['ajax:finishstep']],
            ['handler' => 'ajaxProcessUploadLogo', 'key' => 'ajax:uploadlogo', 'permissions' => ['add'], 'resource' => 'AdminCarrierWizardController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:uploadlogo']],
            ['handler' => 'ajaxProcessValidateStep', 'key' => 'ajax:validatestep', 'permissions' => ['view'], 'resource' => 'AdminCarrierWizardController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:validatestep']],
            ['handler' => 'processRanges', 'key' => 'process:ranges', 'permissions' => ['edit'], 'resource' => 'AdminCarrierWizardController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:ranges']],
        ],
        'AdminCarriersController' => [
            ['handler' => 'ajaxProcessUpdatePositions', 'key' => 'ajax:updatepositions', 'permissions' => ['edit'], 'resource' => 'AdminCarriersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:updatepositions']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminCarriersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitAdd']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.delete', 'permissions' => ['delete'], 'resource' => 'AdminCarriersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:delete']],
            ['handler' => 'processIsFree', 'key' => 'process:isfree', 'permissions' => ['edit'], 'resource' => 'AdminCarriersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:isfree']],
        ],
        'AdminCartRulesController' => [
            ['handler' => 'ajaxProcess', 'key' => 'ajax:default', 'permissions' => ['view'], 'resource' => 'AdminCartRulesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:default']],
            ['handler' => 'ajaxProcessLoadCartRules', 'key' => 'ajax:loadcartrules', 'permissions' => ['view'], 'resource' => 'AdminCartRulesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:loadcartrules']],
            ['handler' => 'ajaxProcessSearchProducts', 'key' => 'ajax:searchproducts', 'permissions' => ['view'], 'resource' => 'AdminCartRulesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:searchproducts']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminCartRulesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitAddcart_rule', 'submit:submitAddcart_ruleAndStay']],
            ['handler' => 'processAdd', 'key' => 'process:add', 'permissions' => ['add'], 'resource' => 'AdminCartRulesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:add']],
            ['handler' => 'processDelete', 'key' => 'process:delete', 'permissions' => ['delete'], 'resource' => 'AdminCartRulesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:delete']],
        ],
        'AdminCartsController' => [
            ['handler' => 'ajaxPreProcess', 'key' => 'handler:ajaxpreprocess', 'permissions' => ['edit'], 'resource' => 'AdminCartsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'cart_shop', 'triggers' => []],
            ['handler' => 'ajaxProcessAddVoucher', 'key' => 'ajax:addvoucher', 'permissions' => ['add'], 'resource' => 'AdminCartsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'cart_shop', 'triggers' => ['ajax:addvoucher']],
            ['handler' => 'ajaxProcessDeleteProduct', 'key' => 'ajax:deleteproduct', 'permissions' => ['delete'], 'resource' => 'AdminCartsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'cart_shop', 'triggers' => ['ajax:deleteproduct']],
            ['handler' => 'ajaxProcessDeleteVoucher', 'key' => 'ajax:deletevoucher', 'permissions' => ['delete'], 'resource' => 'AdminCartsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'cart_shop', 'triggers' => ['ajax:deletevoucher']],
            ['handler' => 'ajaxProcessDuplicateOrder', 'key' => 'ajax:duplicateorder', 'permissions' => ['add'], 'resource' => 'AdminCartsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'cart_shop', 'triggers' => ['ajax:duplicateorder']],
            ['handler' => 'ajaxProcessUpdateAddress', 'key' => 'ajax:updateaddress', 'permissions' => ['edit'], 'resource' => 'AdminCartsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'cart_shop', 'triggers' => ['ajax:updateaddress']],
            ['handler' => 'ajaxProcessUpdateAddresses', 'key' => 'ajax:updateaddresses', 'permissions' => ['edit'], 'resource' => 'AdminCartsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'cart_shop', 'triggers' => ['ajax:updateaddresses']],
            ['handler' => 'ajaxProcessUpdateCurrency', 'key' => 'ajax:updatecurrency', 'permissions' => ['edit'], 'resource' => 'AdminCartsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'cart_shop', 'triggers' => ['ajax:updatecurrency']],
            ['handler' => 'ajaxProcessUpdateCustomizationFields', 'key' => 'ajax:updatecustomizationfields', 'permissions' => ['edit'], 'resource' => 'AdminCartsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'cart_shop', 'triggers' => ['ajax:updatecustomizationfields']],
            ['handler' => 'ajaxProcessUpdateDeliveryOption', 'key' => 'ajax:updatedeliveryoption', 'permissions' => ['edit'], 'resource' => 'AdminCartsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'cart_shop', 'triggers' => ['ajax:updatedeliveryoption']],
            ['handler' => 'ajaxProcessupdateFreeShipping', 'key' => 'ajax:updatefreeshipping', 'permissions' => ['edit'], 'resource' => 'AdminCartsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'cart_shop', 'triggers' => ['ajax:updatefreeshipping']],
            ['handler' => 'ajaxProcessUpdateLang', 'key' => 'ajax:updatelang', 'permissions' => ['edit'], 'resource' => 'AdminCartsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'cart_shop', 'triggers' => ['ajax:updatelang']],
            ['handler' => 'ajaxProcessUpdateOrderMessage', 'key' => 'ajax:updateordermessage', 'permissions' => ['edit'], 'resource' => 'AdminCartsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'cart_shop', 'triggers' => ['ajax:updateordermessage']],
            ['handler' => 'ajaxProcessUpdateProductPrice', 'key' => 'ajax:updateproductprice', 'permissions' => ['edit'], 'resource' => 'AdminCartsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'cart_shop', 'triggers' => ['ajax:updateproductprice']],
            ['handler' => 'ajaxProcessUpdateQty', 'key' => 'ajax:updateqty', 'permissions' => ['edit'], 'resource' => 'AdminCartsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'cart_shop', 'triggers' => ['ajax:updateqty']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.delete', 'permissions' => ['delete'], 'resource' => 'AdminCartsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'cart_shop', 'triggers' => ['submit:delete_empty_carts', 'submit:deleteoldcarts']],
            ['handler' => 'processBulkDelete', 'key' => 'process:bulkdelete', 'permissions' => ['delete'], 'resource' => 'AdminCartsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'cart_shop', 'triggers' => ['action:bulkdelete']],
            ['handler' => 'processDelete', 'key' => 'process:delete', 'permissions' => ['delete'], 'resource' => 'AdminCartsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'cart_shop', 'triggers' => ['action:delete']],
            ['handler' => 'processDeleteEmptyCarts', 'key' => 'process:deleteemptycarts', 'permissions' => ['delete'], 'resource' => 'AdminCartsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'cart_shop', 'triggers' => ['action:deleteemptycarts']],
            ['handler' => 'processDeleteOldCarts', 'key' => 'process:deleteoldcarts', 'permissions' => ['delete'], 'resource' => 'AdminCartsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'cart_shop', 'triggers' => ['action:deleteoldcarts']],
        ],
        'AdminCategoriesController' => [
            ['handler' => 'ajaxProcessStatusCategory', 'key' => 'ajax:statuscategory', 'permissions' => ['edit'], 'resource' => 'AdminCategoriesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:statuscategory']],
            ['handler' => 'ajaxProcessUpdatePositions', 'key' => 'ajax:updatepositions', 'permissions' => ['edit'], 'resource' => 'AdminCategoriesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:updatepositions']],
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminCategoriesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess', 'permissions' => ['view'], 'resource' => 'AdminCategoriesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'processAdd', 'key' => 'process:add', 'permissions' => ['add'], 'resource' => 'AdminCategoriesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:add']],
            ['handler' => 'processBulkDelete', 'key' => 'process:bulkdelete', 'permissions' => ['delete'], 'resource' => 'AdminCategoriesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:bulkdelete']],
            ['handler' => 'processDelete', 'key' => 'process:delete', 'permissions' => ['delete'], 'resource' => 'AdminCategoriesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:delete']],
            ['handler' => 'processFatherlessProducts', 'key' => 'process:fatherlessproducts', 'permissions' => ['edit'], 'resource' => 'AdminCategoriesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['action:fatherlessproducts']],
            ['handler' => 'processPosition', 'key' => 'process:position', 'permissions' => ['edit'], 'resource' => 'AdminCategoriesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:position']],
        ],
        'AdminCmsCategoriesController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminCmsCategoriesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitAdd']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.delete', 'permissions' => ['delete'], 'resource' => 'AdminCmsCategoriesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:delete', 'submit:submitBulkdelete']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminCmsCategoriesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:statuscms_category', 'value:position', 'submit:submitDel']],
        ],
        'AdminCmsContentController' => [
            ['handler' => 'ajaxProcessPublishCMS', 'key' => 'ajax:publishcms', 'permissions' => ['edit'], 'resource' => 'AdminCmsContentController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:publishcms']],
            ['handler' => 'ajaxProcessUpdateCmsCategoriesPositions', 'key' => 'ajax:updatecmscategoriespositions', 'permissions' => ['edit'], 'resource' => 'AdminCmsContentController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:updatecmscategoriespositions']],
            ['handler' => 'ajaxProcessUpdateCmsPositions', 'key' => 'ajax:updatecmspositions', 'permissions' => ['edit'], 'resource' => 'AdminCmsContentController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:updatecmspositions']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminCmsContentController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitAddcms_category', 'submit:submitAddcms_categoryAndStay', 'value:addcms_category', 'submit:submitAddcms', 'submit:submitAddcmsAndStay', 'value:addcms']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminCmsContentController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:updatecms_category', 'value:updatecms']],
        ],
        'AdminCmsController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminCmsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitAddcms', 'submit:submitAddcmsAndPreview', 'submit:submitAdd']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.delete', 'permissions' => ['delete'], 'resource' => 'AdminCmsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:deletecms', 'submit:submitBulkdeletecms']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminCmsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitDel', 'value:position', 'value:statuscms']],
        ],
        'AdminCollectLogsBackendController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminCollectLogsBackendController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:create_github_issue']],
            ['handler' => 'processBulkDelete', 'key' => 'process:bulkdelete', 'permissions' => ['delete'], 'resource' => 'AdminCollectLogsBackendController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:bulkdelete']],
            ['handler' => 'processCreateGithubIssue', 'key' => 'process:creategithubissue', 'permissions' => ['add'], 'resource' => 'AdminCollectLogsBackendController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:creategithubissue']],
            ['handler' => 'processDelete', 'key' => 'process:delete', 'permissions' => ['delete'], 'resource' => 'AdminCollectLogsBackendController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:delete']],
        ],
        'AdminConnectController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess', 'permissions' => ['view'], 'resource' => 'AdminConnectController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
        ],
        'AdminContactsController' => [
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminContactsController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:changeContactActiveVal', 'value:changeContactSendConfirm']],
            ['handler' => 'processChangeContactActiveVal', 'key' => 'process:changecontactactiveval', 'permissions' => ['edit'], 'resource' => 'AdminContactsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:changecontactactiveval']],
            ['handler' => 'processChangeContactSendConfirm', 'key' => 'process:changecontactsendconfirm', 'permissions' => ['edit'], 'resource' => 'AdminContactsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:changecontactsendconfirm']],
        ],
        'AdminCoreUpdaterController' => [
            ['handler' => 'ajaxProcess', 'key' => 'ajax:default', 'permissions' => ['super_admin'], 'resource' => 'AdminCoreUpdaterController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:default']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess', 'permissions' => ['super_admin'], 'resource' => 'AdminCoreUpdaterController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'processAction', 'key' => 'process:action', 'permissions' => ['super_admin'], 'resource' => 'AdminCoreUpdaterController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:action']],
        ],
        'AdminCountriesController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess', 'permissions' => ['view'], 'resource' => 'AdminCountriesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'processBulkStatusSelection', 'key' => 'process:bulkstatusselection', 'permissions' => ['edit'], 'resource' => 'AdminCountriesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:bulkstatusselection']],
            ['handler' => 'processSave', 'key' => 'process:save', 'permissions' => ['edit'], 'resource' => 'AdminCountriesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:save']],
            ['handler' => 'processStatus', 'key' => 'process:status', 'permissions' => ['edit'], 'resource' => 'AdminCountriesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:status']],
            ['handler' => 'processUpdate', 'key' => 'process:update', 'permissions' => ['edit'], 'resource' => 'AdminCountriesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:update']],
        ],
        'AdminCurrenciesController' => [
            ['handler' => 'ajaxProcessUpdateFxService', 'key' => 'ajax:updatefxservice', 'permissions' => ['edit'], 'resource' => 'AdminCurrenciesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:updatefxservice']],
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminCurrenciesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:SubmitExchangesRates', 'submit:submitAddcurrency']],
            ['handler' => 'processBulkDelete', 'key' => 'process:bulkdelete', 'permissions' => ['delete'], 'resource' => 'AdminCurrenciesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:bulkdelete']],
            ['handler' => 'processBulkDisableSelection', 'key' => 'process:bulkdisableselection', 'permissions' => ['edit'], 'resource' => 'AdminCurrenciesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:bulkdisableselection']],
            ['handler' => 'processDelete', 'key' => 'process:delete', 'permissions' => ['delete'], 'resource' => 'AdminCurrenciesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:delete']],
            ['handler' => 'processExchangeRates', 'key' => 'process:exchangerates', 'permissions' => ['edit'], 'resource' => 'AdminCurrenciesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:exchangerates']],
            ['handler' => 'processStatus', 'key' => 'process:status', 'permissions' => ['edit'], 'resource' => 'AdminCurrenciesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:status']],
        ],
        'AdminCustomerMergeController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminCustomerMergeController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitMerge']],
        ],
        'AdminCustomerThreadsController' => [
            ['handler' => 'ajaxProcessMarkAsRead', 'key' => 'ajax:markasread', 'permissions' => ['edit'], 'resource' => 'AdminCustomerThreadsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:markasread']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminCustomerThreadsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['value:action', 'value:setstatus', 'submit:submitReply']],
            ['handler' => 'processCloseOldThreads', 'key' => 'process:closeoldthreads', 'permissions' => ['edit'], 'resource' => 'AdminCustomerThreadsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:closeoldthreads']],
        ],
        'AdminCustomersController' => [
            ['handler' => 'ajaxProcessSearchCustomers', 'key' => 'ajax:searchcustomers', 'permissions' => ['view'], 'resource' => 'AdminCustomersController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:searchcustomers']],
            ['handler' => 'ajaxProcessUpdateCustomerNote', 'key' => 'ajax:updatecustomernote', 'permissions' => ['edit'], 'resource' => 'AdminCustomersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:updatecustomernote']],
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminCustomersController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess', 'permissions' => ['view'], 'resource' => 'AdminCustomersController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'processAdd', 'key' => 'process:add', 'permissions' => ['add'], 'resource' => 'AdminCustomersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:add']],
            ['handler' => 'processBulkDelete', 'key' => 'process:bulkdelete', 'permissions' => ['delete'], 'resource' => 'AdminCustomersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:bulkdelete']],
            ['handler' => 'processChangeNewsletterVal', 'key' => 'process:changenewsletterval', 'permissions' => ['edit'], 'resource' => 'AdminCustomersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:changenewsletterval', 'submit:changeNewsletterVal']],
            ['handler' => 'processChangeOptinVal', 'key' => 'process:changeoptinval', 'permissions' => ['edit'], 'resource' => 'AdminCustomersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:changeoptinval', 'submit:changeOptinVal']],
            ['handler' => 'processDelete', 'key' => 'process:delete', 'permissions' => ['delete'], 'resource' => 'AdminCustomersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:delete']],
            ['handler' => 'processGuestToCustomer', 'key' => 'process:guesttocustomer', 'permissions' => ['edit'], 'resource' => 'AdminCustomersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:guesttocustomer', 'submit:submitGuestToCustomer']],
            ['handler' => 'processSave', 'key' => 'process:save', 'permissions' => ['edit'], 'resource' => 'AdminCustomersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:save']],
            ['handler' => 'processUpdate', 'key' => 'process:update', 'permissions' => ['edit'], 'resource' => 'AdminCustomersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:update']],
        ],
        'AdminDashboardController' => [
            ['handler' => 'ajaxProcessGetBlogRss', 'key' => 'ajax:getblogrss', 'permissions' => ['view'], 'resource' => 'AdminDashboardController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:getblogrss']],
            ['handler' => 'ajaxProcessRefreshDashboard', 'key' => 'ajax:refreshdashboard', 'permissions' => ['view'], 'resource' => 'AdminDashboardController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:refreshdashboard']],
            ['handler' => 'ajaxProcessSaveDashConfig', 'key' => 'ajax:savedashconfig', 'permissions' => ['edit'], 'resource' => 'AdminDashboardController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:savedashconfig']],
            ['handler' => 'ajaxProcessSetSimulationMode', 'key' => 'ajax:setsimulationmode', 'permissions' => ['edit'], 'resource' => 'AdminDashboardController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:setsimulationmode']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminDashboardController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitDateRange']],
        ],
        'AdminDashgoalsController' => [
            ['handler' => 'ajaxProcessChangeConfYear', 'key' => 'ajax:changeconfyear', 'permissions' => ['edit'], 'resource' => 'AdminDashgoalsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:changeconfyear']],
        ],
        'AdminDeliverySlipController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminDeliverySlipController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitAdddelivery']],
        ],
        'AdminDuplicateUrlsController' => [
            ['handler' => 'processItem', 'key' => 'process:item', 'permissions' => ['edit'], 'resource' => 'AdminDuplicateUrlsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:item']],
        ],
        'AdminEmailsController' => [
            ['handler' => 'ajaxProcessSendTestEmail', 'key' => 'ajax:sendtestemail', 'permissions' => ['edit'], 'resource' => 'AdminEmailsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:sendtestemail']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess', 'permissions' => ['view'], 'resource' => 'AdminEmailsController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'processDelete', 'key' => 'process:delete', 'permissions' => ['delete'], 'resource' => 'AdminEmailsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:delete']],
        ],
        'AdminEmployeesController' => [
            ['handler' => 'ajaxProcessDisableCampaign', 'key' => 'ajax:disablecampaign', 'permissions' => ['self'], 'resource' => 'AdminEmployeesController', 'mutates' => true, 'methods' => ['POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:disablecampaign']],
            ['handler' => 'ajaxProcessFormLanguage', 'key' => 'ajax:formlanguage', 'permissions' => ['self'], 'resource' => 'AdminEmployeesController', 'mutates' => true, 'methods' => ['POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:formlanguage']],
            ['handler' => 'ajaxProcessGetTabByIdProfile', 'key' => 'ajax:gettabbyidprofile', 'permissions' => ['view'], 'resource' => 'AdminEmployeesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:gettabbyidprofile']],
            ['handler' => 'ajaxProcessToggleMenu', 'key' => 'ajax:togglemenu', 'permissions' => ['self'], 'resource' => 'AdminEmployeesController', 'mutates' => true, 'methods' => ['POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:togglemenu']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminEmployeesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitAddemployee']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.delete', 'permissions' => ['delete'], 'resource' => 'AdminEmployeesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitBulkdeleteemployee', 'value:deleteemployee']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminEmployeesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitBulkdisableSelectionemployee', 'value:status', 'value:statusemployee']],
            ['handler' => 'processAdd', 'key' => 'process:add', 'permissions' => ['add'], 'resource' => 'AdminEmployeesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:add']],
            ['handler' => 'processBulkDelete', 'key' => 'process:bulkdelete', 'permissions' => ['delete'], 'resource' => 'AdminEmployeesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:bulkdelete']],
            ['handler' => 'processDelete', 'key' => 'process:delete', 'permissions' => ['delete'], 'resource' => 'AdminEmployeesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:delete']],
            ['handler' => 'processSave', 'key' => 'process:save', 'permissions' => ['edit'], 'resource' => 'AdminEmployeesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['action:save']],
            ['handler' => 'processStatus', 'key' => 'process:status', 'permissions' => ['edit'], 'resource' => 'AdminEmployeesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:status']],
        ],
        'AdminEndpointController' => [
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['self'], 'resource' => 'AdminEndpointController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess', 'permissions' => ['self'], 'resource' => 'AdminEndpointController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'ajaxProcessReferrerProduct', 'key' => 'ajax:referrerproduct', 'permissions' => ['view'], 'resource' => 'AdminReferrersController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['ajax:referrerproduct']],
            ['handler' => 'ajaxProcessReferrerProducts', 'key' => 'ajax:referrerproducts', 'permissions' => ['view'], 'resource' => 'AdminReferrersController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['ajax:referrerproducts']],
            ['handler' => 'ajaxProcessImportFields', 'key' => 'ajax:importfields', 'permissions' => ['view'], 'resource' => 'AdminImportController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:importfields']],
            ['handler' => 'ajaxProcessProductPackItems', 'key' => 'ajax:productpackitems', 'permissions' => ['view'], 'resource' => 'AdminProductsController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['ajax:productpackitems']],
            ['handler' => 'ajaxProcessCategoryChildren', 'key' => 'ajax:categorychildren', 'permissions' => ['view'], 'resource' => 'AdminCategoriesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['ajax:categorychildren']],
            ['handler' => 'ajaxProcessNotifications', 'key' => 'ajax:notifications', 'permissions' => ['view'], 'resource' => 'AdminDashboardController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:notifications']],
            ['handler' => 'ajaxProcessMarkNotificationsRead', 'key' => 'ajax:marknotificationsread', 'permissions' => ['self'], 'resource' => 'AdminEndpointController', 'mutates' => true, 'methods' => ['POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:marknotificationsread']],
            ['handler' => 'ajaxProcessCategorySearch', 'key' => 'ajax:categorysearch', 'permissions' => ['view'], 'resource' => 'AdminCategoriesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['ajax:categorysearch']],
            ['handler' => 'ajaxProcessCategoryParents', 'key' => 'ajax:categoryparents', 'permissions' => ['view'], 'resource' => 'AdminCategoriesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['ajax:categoryparents']],
            ['handler' => 'ajaxProcessCountryZones', 'key' => 'ajax:countryzones', 'permissions' => ['view'], 'resource' => 'AdminCountriesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:countryzones']],
            ['handler' => 'ajaxProcessStateZones', 'key' => 'ajax:statezones', 'permissions' => ['view'], 'resource' => 'AdminStatesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:statezones']],
            ['handler' => 'ajaxProcessEmailHtml', 'key' => 'ajax:emailhtml', 'permissions' => ['view'], 'resource' => 'AdminTranslationsController', 'mutates' => false, 'methods' => ['POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:emailhtml']],
            ['handler' => 'ajaxProcessRenderStatsGraph', 'key' => 'ajax:renderstatsgraph', 'permissions' => ['view'], 'resource' => 'AdminStatsTabController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['ajax:renderstatsgraph']],
            ['handler' => 'ajaxProcessRenderStatsGrid', 'key' => 'ajax:renderstatsgrid', 'permissions' => ['view'], 'resource' => 'AdminStatsTabController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['ajax:renderstatsgrid']],
            ['handler' => 'processDownloadProductFile', 'key' => 'process:downloadproductfile', 'permissions' => ['view'], 'resource' => 'AdminProductsController', 'mutates' => false, 'methods' => ['GET'], 'tokenRequired' => true, 'scope' => 'download_shop', 'triggers' => ['action:downloadproductfile']],
            ['handler' => 'processDownloadOrderCustomization', 'key' => 'process:downloadordercustomization', 'permissions' => ['view'], 'resource' => 'AdminOrdersController', 'mutates' => false, 'methods' => ['GET'], 'tokenRequired' => true, 'scope' => 'customization_file_shop', 'triggers' => ['action:downloadordercustomization']],
            ['handler' => 'processDownloadCartCustomization', 'key' => 'process:downloadcartcustomization', 'permissions' => ['view'], 'resource' => 'AdminCartsController', 'mutates' => false, 'methods' => ['GET'], 'tokenRequired' => true, 'scope' => 'customization_file_shop', 'triggers' => ['action:downloadcartcustomization']],
            ['handler' => 'processDownloadReturnCustomization', 'key' => 'process:downloadreturncustomization', 'permissions' => ['view'], 'resource' => 'AdminReturnController', 'mutates' => false, 'methods' => ['GET'], 'tokenRequired' => true, 'scope' => 'customization_file_shop', 'triggers' => ['action:downloadreturncustomization']],
        ],
        'AdminFeaturesController' => [
            ['handler' => 'ajaxProcessSetAllowMultipleValuesFeature', 'key' => 'ajax:setallowmultiplevaluesfeature', 'permissions' => ['edit'], 'resource' => 'AdminFeaturesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:setallowmultiplevaluesfeature']],
            ['handler' => 'ajaxProcessUpdatePositions', 'key' => 'ajax:updatepositions', 'permissions' => ['edit'], 'resource' => 'AdminFeaturesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:updatepositions']],
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminFeaturesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:deletefeature_value', 'submit:submitAddfeature_value', 'value:addfeature_value', 'value:updatefeature_value', 'submit:submitBulkdeletefeature_value', 'submit:submitReset', 'submit:submitFilter']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess', 'permissions' => ['view'], 'resource' => 'AdminFeaturesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'processAdd', 'key' => 'process:add', 'permissions' => ['add'], 'resource' => 'AdminFeaturesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:add']],
            ['handler' => 'processSave', 'key' => 'process:save', 'permissions' => ['edit'], 'resource' => 'AdminFeaturesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:save']],
            ['handler' => 'processUpdate', 'key' => 'process:update', 'permissions' => ['edit'], 'resource' => 'AdminFeaturesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:update']],
        ],
        'AdminGeolocationController' => [
            ['handler' => 'processUpdateOptions', 'key' => 'process:updateoptions', 'permissions' => ['edit'], 'resource' => 'AdminGeolocationController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:updateoptions']],
        ],
        'AdminGroupsController' => [
            ['handler' => 'ajaxProcessAddCategoryReduction', 'key' => 'ajax:addcategoryreduction', 'permissions' => ['add'], 'resource' => 'AdminGroupsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:addcategoryreduction']],
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminGroupsController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:changeShowPricesVal', 'submit:submitFilter', 'submit:submitReset']],
            ['handler' => 'processChangeShowPricesVal', 'key' => 'process:changeshowpricesval', 'permissions' => ['edit'], 'resource' => 'AdminGroupsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:changeshowpricesval']],
            ['handler' => 'processSave', 'key' => 'process:save', 'permissions' => ['edit'], 'resource' => 'AdminGroupsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:save']],
        ],
        'AdminHTMLBlockController' => [
            ['handler' => 'ajaxProcessUpdatePositions', 'key' => 'ajax:updatepositions', 'permissions' => ['edit'], 'resource' => 'AdminHTMLBlockController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['ajax:updatepositions']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminHTMLBlockController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['submit:submitAddBlock']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.delete', 'permissions' => ['delete'], 'resource' => 'AdminHTMLBlockController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['value:delete']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminHTMLBlockController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['value:action', 'submit:submitEditBlock', 'value:status']],
            ['handler' => 'processAdd', 'key' => 'process:add', 'permissions' => ['add'], 'resource' => 'AdminHTMLBlockController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['action:add']],
            ['handler' => 'processDelete', 'key' => 'process:delete', 'permissions' => ['delete'], 'resource' => 'AdminHTMLBlockController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['action:delete']],
            ['handler' => 'processUpdate', 'key' => 'process:update', 'permissions' => ['edit'], 'resource' => 'AdminHTMLBlockController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['action:update']],
        ],
        'AdminImagesController' => [
            ['handler' => 'ajaxProcessDeleteOldImages', 'key' => 'ajax:deleteoldimages', 'permissions' => ['delete'], 'resource' => 'AdminImagesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:deleteoldimages']],
            ['handler' => 'ajaxProcessRegenerateThumbnails', 'key' => 'ajax:regeneratethumbnails', 'permissions' => ['edit'], 'resource' => 'AdminImagesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:regeneratethumbnails']],
            ['handler' => 'ajaxProcessResetImageStats', 'key' => 'ajax:resetimagestats', 'permissions' => ['edit'], 'resource' => 'AdminImagesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:resetimagestats']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminImagesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitAdd']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminImagesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitRegenerate', 'submit:submitOptions']],
        ],
        'AdminImportController' => [
            ['handler' => 'postProcess', 'key' => 'view:importpreview', 'permissions' => ['view'], 'resource' => 'AdminImportController', 'mutates' => false, 'methods' => ['POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitImportFile']],
            ['handler' => 'ajaxProcessDeleteImportMatchs', 'key' => 'ajax:deleteimportmatchs', 'permissions' => ['delete'], 'resource' => 'AdminImportController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:deleteimportmatchs']],
            ['handler' => 'ajaxProcessImport', 'key' => 'ajax:import', 'permissions' => ['add'], 'resource' => 'AdminImportController', 'mutates' => true, 'methods' => ['POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:import']],
            ['handler' => 'ajaxProcessLoadImportMatchs', 'key' => 'ajax:loadimportmatchs', 'permissions' => ['add'], 'resource' => 'AdminImportController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:loadimportmatchs']],
            ['handler' => 'ajaxProcessSaveImportMatchs', 'key' => 'ajax:saveimportmatchs', 'permissions' => ['add'], 'resource' => 'AdminImportController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:saveimportmatchs']],
            ['handler' => 'ajaxProcessuploadCsv', 'key' => 'ajax:uploadcsv', 'permissions' => ['add'], 'resource' => 'AdminImportController', 'mutates' => true, 'methods' => ['POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:uploadcsv']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminImportController', 'mutates' => true, 'methods' => ['POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:import']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.delete', 'permissions' => ['delete'], 'resource' => 'AdminImportController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:delete']],
        ],
        'AdminInvoicesController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminInvoicesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitAddinvoice_date', 'submit:submitAddinvoice_status']],
        ],
        'AdminLanguagesController' => [
            ['handler' => 'ajaxProcessCheckLangPack', 'key' => 'ajax:checklangpack', 'permissions' => ['view'], 'resource' => 'AdminLanguagesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:checklangpack']],
            ['handler' => 'processAdd', 'key' => 'process:add', 'permissions' => ['add'], 'resource' => 'AdminLanguagesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:add']],
            ['handler' => 'processBulkDelete', 'key' => 'process:bulkdelete', 'permissions' => ['delete'], 'resource' => 'AdminLanguagesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:bulkdelete']],
            ['handler' => 'processBulkDisableSelection', 'key' => 'process:bulkdisableselection', 'permissions' => ['edit'], 'resource' => 'AdminLanguagesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:bulkdisableselection']],
            ['handler' => 'processDelete', 'key' => 'process:delete', 'permissions' => ['delete'], 'resource' => 'AdminLanguagesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:delete']],
            ['handler' => 'processStatus', 'key' => 'process:status', 'permissions' => ['edit'], 'resource' => 'AdminLanguagesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:status']],
            ['handler' => 'processUpdate', 'key' => 'process:update', 'permissions' => ['edit'], 'resource' => 'AdminLanguagesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:update']],
        ],
        'AdminLocalizationController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminLocalizationController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitLocalizationPack']],
        ],
        'AdminLoginController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess', 'permissions' => ['view'], 'resource' => 'AdminLoginController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => false, 'scope' => null, 'triggers' => ['submit:submitLogin', 'submit:submitForgot']],
            ['handler' => 'processForgot', 'key' => 'process:forgot', 'permissions' => ['view'], 'resource' => 'AdminLoginController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => false, 'scope' => null, 'triggers' => ['action:forgot']],
            ['handler' => 'processLogin', 'key' => 'process:login', 'permissions' => ['view'], 'resource' => 'AdminLoginController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => false, 'scope' => null, 'triggers' => ['action:login']],
        ],
        'AdminLogsController' => [
            ['handler' => 'processDelete', 'key' => 'process:delete', 'permissions' => ['delete'], 'resource' => 'AdminLogsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:delete']],
        ],
        'AdminManufacturersController' => [
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminManufacturersController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitAddaddress', 'value:deleteaddress', 'submit:submitBulkdeleteaddress', 'value:exportaddress']],
            ['handler' => 'processExport', 'key' => 'process:export', 'permissions' => ['view'], 'resource' => 'AdminManufacturersController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:export']],
            ['handler' => 'processSave', 'key' => 'process:save', 'permissions' => ['edit'], 'resource' => 'AdminManufacturersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:save']],
        ],
        'AdminMetaController' => [
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminMetaController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminMetaController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitAddmeta']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.delete', 'permissions' => ['delete'], 'resource' => 'AdminMetaController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:deletemeta']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminMetaController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitOptionsmeta', 'submit:submitGenerateRobots', 'submit:submitGenerateHtaccess']],
        ],
        'AdminModulesController' => [
            ['handler' => 'ajaxProcessGetTabModulesList', 'key' => 'ajax:gettabmoduleslist', 'permissions' => ['view'], 'resource' => 'AdminModulesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:gettabmoduleslist']],
            ['handler' => 'ajaxProcessLogOnAddonsWebservices', 'key' => 'ajax:logonaddonswebservices', 'permissions' => ['add'], 'resource' => 'AdminModulesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:logonaddonswebservices']],
            ['handler' => 'ajaxProcessLogOutAddonsWebservices', 'key' => 'ajax:logoutaddonswebservices', 'permissions' => ['add'], 'resource' => 'AdminModulesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:logoutaddonswebservices']],
            ['handler' => 'ajaxProcessRefreshModuleList', 'key' => 'ajax:refreshmodulelist', 'permissions' => ['view'], 'resource' => 'AdminModulesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:refreshmodulelist']],
            ['handler' => 'ajaxProcessReloadModulesList', 'key' => 'ajax:reloadmoduleslist', 'permissions' => ['view'], 'resource' => 'AdminModulesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:reloadmoduleslist']],
            ['handler' => 'ajaxProcessSaveFavoritePreferences', 'key' => 'ajax:savefavoritepreferences', 'permissions' => ['edit'], 'resource' => 'AdminModulesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:savefavoritepreferences']],
            ['handler' => 'ajaxProcessSetFilter', 'key' => 'ajax:setfilter', 'permissions' => ['view'], 'resource' => 'AdminModulesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:setfilter']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminModulesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:installed_modules']],
        ],
        'AdminModulesPositionsController' => [
            ['handler' => 'ajaxProcessGetHookableList', 'key' => 'ajax:gethookablelist', 'permissions' => ['view'], 'resource' => 'AdminModulesPositionsController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:gethookablelist']],
            ['handler' => 'ajaxProcessGetHookableModuleList', 'key' => 'ajax:gethookablemodulelist', 'permissions' => ['view'], 'resource' => 'AdminModulesPositionsController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:gethookablemodulelist']],
            ['handler' => 'ajaxProcessGetPossibleHookingListForModule', 'key' => 'ajax:getpossiblehookinglistformodule', 'permissions' => ['view'], 'resource' => 'AdminModulesPositionsController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:getpossiblehookinglistformodule']],
            ['handler' => 'ajaxProcessSaveHook', 'key' => 'ajax:savehook', 'permissions' => ['edit'], 'resource' => 'AdminModulesPositionsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['ajax:savehook']],
            ['handler' => 'ajaxProcessUpdatePositions', 'key' => 'ajax:updatepositions', 'permissions' => ['edit'], 'resource' => 'AdminModulesPositionsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:updatepositions']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminModulesPositionsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['submit:submitAddToHook']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.delete', 'permissions' => ['delete'], 'resource' => 'AdminModulesPositionsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['value:unhookform', 'value:unhooks']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminModulesPositionsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['submit:submitEditGraft']],
        ],
        'AdminOrdersController' => [
            ['handler' => 'ajaxProcessAddProductOnOrder', 'key' => 'ajax:addproductonorder', 'permissions' => ['add'], 'resource' => 'AdminOrdersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'order_shop', 'triggers' => ['ajax:addproductonorder']],
            ['handler' => 'ajaxProcessChangePaymentMethod', 'key' => 'ajax:changepaymentmethod', 'permissions' => ['view'], 'resource' => 'AdminOrdersController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'order_shop', 'triggers' => ['ajax:changepaymentmethod']],
            ['handler' => 'ajaxProcessDeleteProductLine', 'key' => 'ajax:deleteproductline', 'permissions' => ['delete'], 'resource' => 'AdminOrdersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'order_shop', 'triggers' => ['ajax:deleteproductline']],
            ['handler' => 'ajaxProcessEditProductOnOrder', 'key' => 'ajax:editproductonorder', 'permissions' => ['edit'], 'resource' => 'AdminOrdersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'order_shop', 'triggers' => ['ajax:editproductonorder']],
            ['handler' => 'ajaxProcessLoadProductInformation', 'key' => 'ajax:loadproductinformation', 'permissions' => ['view'], 'resource' => 'AdminOrdersController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'order_shop', 'triggers' => ['ajax:loadproductinformation']],
            ['handler' => 'ajaxProcessSearchProducts', 'key' => 'ajax:searchproducts', 'permissions' => ['view'], 'resource' => 'AdminOrdersController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'order_shop', 'triggers' => ['ajax:searchproducts']],
            ['handler' => 'ajaxProcessSendMailValidateOrder', 'key' => 'ajax:sendmailvalidateorder', 'permissions' => ['edit'], 'resource' => 'AdminOrdersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'order_shop', 'triggers' => ['ajax:sendmailvalidateorder']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminOrdersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'order_shop', 'triggers' => ['submit:submitAddPayment', 'submit:submitAddOrder', 'submit:submitAddressShipping', 'submit:submitAddressInvoice']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.delete', 'permissions' => ['delete'], 'resource' => 'AdminOrdersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'order_shop', 'triggers' => ['submit:submitDeleteVoucher']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminOrdersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'order_shop', 'triggers' => ['submit:submitShippingNumber', 'submit:submitState', 'submit:submitMessage', 'value:status_msg', 'value:partialRefund', 'value:partialRefundProduct', 'value:partialRefundProductQuantity', 'value:reinjectQuantities', 'value:refund_voucher_off', 'value:generateDiscountRefund', 'value:cancelProduct', 'value:cancelQuantity', 'value:cancelCustomizationQuantity', 'value:generateCreditSlip', 'value:generateDiscount', 'value:refund_total_voucher_off', 'submit:submitEditNote', 'submit:submitChangeCurrency', 'submit:submitGenerateInvoice', 'submit:submitNewVoucher', 'value:sendStateEmail']],
            ['handler' => 'processBulkUpdateOrderStatus', 'key' => 'process:bulkupdateorderstatus', 'permissions' => ['edit'], 'resource' => 'AdminOrdersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'order_shop', 'triggers' => ['action:bulkupdateorderstatus']],
        ],
        'AdminPaymentController' => [
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminPaymentController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitModulecountry', 'submit:submitModulecurrency', 'submit:submitModulegroup', 'submit:submitModulereference']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess', 'permissions' => ['view'], 'resource' => 'AdminPaymentController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
        ],
        'AdminPdfController' => [
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminOrdersController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'related_document_shop', 'triggers' => ['submit:submitAction']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess', 'permissions' => ['view'], 'resource' => 'AdminOrdersController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'related_document_shop', 'triggers' => []],
            ['handler' => 'processGenerateDeliverySlipPDF', 'key' => 'process:generatedeliveryslippdf', 'permissions' => ['view'], 'resource' => 'AdminOrdersController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'related_document_shop', 'triggers' => ['action:generatedeliveryslippdf']],
            ['handler' => 'processGenerateDeliverySlipsPDF', 'key' => 'process:generatedeliveryslipspdf', 'permissions' => ['view'], 'resource' => 'AdminOrdersController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'related_document_shop', 'triggers' => ['action:generatedeliveryslipspdf']],
            ['handler' => 'processGenerateInvoicePdf', 'key' => 'process:generateinvoicepdf', 'permissions' => ['view'], 'resource' => 'AdminOrdersController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'related_document_shop', 'triggers' => ['action:generateinvoicepdf']],
            ['handler' => 'processGenerateInvoicesPDF', 'key' => 'process:generateinvoicespdf', 'permissions' => ['view'], 'resource' => 'AdminOrdersController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'related_document_shop', 'triggers' => ['action:generateinvoicespdf']],
            ['handler' => 'processGenerateInvoicesPDF2', 'key' => 'process:generateinvoicespdf2', 'permissions' => ['view'], 'resource' => 'AdminOrdersController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'related_document_shop', 'triggers' => ['action:generateinvoicespdf2']],
            ['handler' => 'processGenerateOrderSlipPDF', 'key' => 'process:generateorderslippdf', 'permissions' => ['view'], 'resource' => 'AdminOrdersController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'related_document_shop', 'triggers' => ['action:generateorderslippdf']],
            ['handler' => 'processGenerateOrderSlipsPDF', 'key' => 'process:generateorderslipspdf', 'permissions' => ['view'], 'resource' => 'AdminOrdersController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'related_document_shop', 'triggers' => ['action:generateorderslipspdf']],
            ['handler' => 'processGenerateSupplyOrderFormPDF', 'key' => 'process:generatesupplyorderformpdf', 'permissions' => ['view'], 'resource' => 'AdminOrdersController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'related_document_shop', 'triggers' => ['action:generatesupplyorderformpdf']],
        ],
        'AdminPerformanceController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminPerformanceController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitAddMemcachedServer', 'submit:submitAddRedisServer', 'value:deleteMemcachedServer', 'value:deleteRedisServer', 'value:action']],
        ],
        'AdminProductsController' => [
            ['handler' => 'ajaxPreProcess', 'key' => 'handler:ajaxpreprocess', 'permissions' => ['view'], 'resource' => 'AdminProductsController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['value:update', 'value:action']],
            ['handler' => 'ajaxProcessAddAttachment', 'key' => 'ajax:addattachment', 'permissions' => ['add'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['ajax:addattachment']],
            ['handler' => 'ajaxProcessAddProductImage', 'key' => 'ajax:addproductimage', 'permissions' => ['add'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['ajax:addproductimage']],
            ['handler' => 'ajaxProcessCheckProductName', 'key' => 'ajax:checkproductname', 'permissions' => ['view'], 'resource' => 'AdminProductsController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['ajax:checkproductname']],
            ['handler' => 'ajaxProcessDefaultProductAttribute', 'key' => 'ajax:defaultproductattribute', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['ajax:defaultproductattribute']],
            ['handler' => 'ajaxProcessDeleteProductAttribute', 'key' => 'ajax:deleteproductattribute', 'permissions' => ['delete'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['ajax:deleteproductattribute']],
            ['handler' => 'ajaxProcessDeleteProductImage', 'key' => 'ajax:deleteproductimage', 'permissions' => ['delete'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['ajax:deleteproductimage']],
            ['handler' => 'ajaxProcessDeleteSpecificPrice', 'key' => 'ajax:deletespecificprice', 'permissions' => ['delete'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['ajax:deletespecificprice']],
            ['handler' => 'ajaxProcessEditProductAttribute', 'key' => 'ajax:editproductattribute', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['ajax:editproductattribute']],
            ['handler' => 'ajaxProcessEditSpecificPrice', 'key' => 'ajax:editspecificprice', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['ajax:editspecificprice']],
            ['handler' => 'ajaxProcessGetCategoryTree', 'key' => 'ajax:getcategorytree', 'permissions' => ['view'], 'resource' => 'AdminProductsController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['ajax:getcategorytree']],
            ['handler' => 'ajaxProcessGetCountriesOptions', 'key' => 'ajax:getcountriesoptions', 'permissions' => ['view'], 'resource' => 'AdminProductsController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['ajax:getcountriesoptions']],
            ['handler' => 'ajaxProcessGetCurrenciesOptions', 'key' => 'ajax:getcurrenciesoptions', 'permissions' => ['view'], 'resource' => 'AdminProductsController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['ajax:getcurrenciesoptions']],
            ['handler' => 'ajaxProcessGetGroupsOptions', 'key' => 'ajax:getgroupsoptions', 'permissions' => ['view'], 'resource' => 'AdminProductsController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['ajax:getgroupsoptions']],
            ['handler' => 'ajaxProcessProductManufacturers', 'key' => 'ajax:productmanufacturers', 'permissions' => ['view'], 'resource' => 'AdminProductsController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['ajax:productmanufacturers']],
            ['handler' => 'ajaxProcessProductQuantity', 'key' => 'ajax:productquantity', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['ajax:productquantity']],
            ['handler' => 'ajaxProcessPublishProduct', 'key' => 'ajax:publishproduct', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['ajax:publishproduct']],
            ['handler' => 'ajaxProcessUpdateCover', 'key' => 'ajax:updatecover', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['ajax:updatecover']],
            ['handler' => 'ajaxProcessUpdateImagePosition', 'key' => 'ajax:updateimageposition', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['ajax:updateimageposition']],
            ['handler' => 'ajaxProcessUpdatePositions', 'key' => 'ajax:updatepositions', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['ajax:updatepositions']],
            ['handler' => 'ajaxProcessUpdateProductImageShopAsso', 'key' => 'ajax:updateproductimageshopasso', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['POST'], 'tokenRequired' => true, 'scope' => 'product_image_shop', 'triggers' => ['ajax:updateproductimageshopasso']],
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['submit:submitAddproductAndStay', 'submit:submitAddproduct', 'submit:submitAddProductAndPreview', 'value:deleteVirtualProduct', 'submit:submitAttachments', 'value:duplicate', 'value:ajax', 'submit:submitProductAttribute', 'submit:submitFeatures', 'submit:submitFeaturesAndStay', 'submit:submitPricesModification', 'value:deleteSpecificPrice', 'submit:submitSpecificPricePriorities', 'submit:submitCustomizationConfiguration', 'submit:submitProductCustomization', 'value:action']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess', 'permissions' => ['view'], 'resource' => 'AdminProductsController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => []],
            ['handler' => 'processAdd', 'key' => 'process:add', 'permissions' => ['add'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['action:add']],
            ['handler' => 'processAttachments', 'key' => 'process:attachments', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['action:attachments']],
            ['handler' => 'processBulkDelete', 'key' => 'process:bulkdelete', 'permissions' => ['delete'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['action:bulkdelete']],
            ['handler' => 'processCustomizationConfiguration', 'key' => 'process:customizationconfiguration', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['action:customizationconfiguration']],
            ['handler' => 'processDelete', 'key' => 'process:delete', 'permissions' => ['delete'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['action:delete']],
            ['handler' => 'processDeleteVirtualProduct', 'key' => 'process:deletevirtualproduct', 'permissions' => ['delete'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['action:deletevirtualproduct']],
            ['handler' => 'processDuplicate', 'key' => 'process:duplicate', 'permissions' => ['add'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['action:duplicate']],
            ['handler' => 'processFeatures', 'key' => 'process:features', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['action:features']],
            ['handler' => 'processImage', 'key' => 'process:image', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['action:image']],
            ['handler' => 'processImageLegends', 'key' => 'process:imagelegends', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['action:imagelegends']],
            ['handler' => 'processPosition', 'key' => 'process:position', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['action:position']],
            ['handler' => 'processProductAttribute', 'key' => 'process:productattribute', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['action:productattribute']],
            ['handler' => 'processProductCustomization', 'key' => 'process:productcustomization', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['action:productcustomization']],
            ['handler' => 'processSpecificPrice', 'key' => 'process:specificprice', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['action:specificprice']],
            ['handler' => 'processSpecificPricePriorities', 'key' => 'process:specificpricepriorities', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['action:specificpricepriorities']],
            ['handler' => 'processStatus', 'key' => 'process:status', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['action:status']],
            ['handler' => 'processSuppliers', 'key' => 'process:suppliers', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['action:suppliers']],
            ['handler' => 'processUpdate', 'key' => 'process:update', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['action:update']],
            ['handler' => 'processWarehouses', 'key' => 'process:warehouses', 'permissions' => ['edit'], 'resource' => 'AdminProductsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'product_shop', 'triggers' => ['action:warehouses']],
        ],
        'AdminProfilesController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.delete', 'permissions' => ['delete'], 'resource' => 'AdminProfilesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:delete']],
        ],
        'AdminQuickAccessesController' => [
            ['handler' => 'ajaxProcessGetUrl', 'key' => 'ajax:geturl', 'permissions' => ['view'], 'resource' => 'AdminQuickAccessesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:geturl']],
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminQuickAccessesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'processDelete', 'key' => 'process:delete', 'permissions' => ['delete'], 'resource' => 'AdminQuickAccessesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:delete']],
            ['handler' => 'processNewWindow', 'key' => 'process:newwindow', 'permissions' => ['edit'], 'resource' => 'AdminQuickAccessesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:newwindow']],
        ],
        'AdminReferrersController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminReferrersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitSettings', 'submit:submitRefreshCache', 'submit:submitRefreshIndex']],
        ],
        'AdminRequestSqlController' => [
            ['handler' => 'ajaxProcess', 'key' => 'ajax:default', 'permissions' => ['view'], 'resource' => 'AdminRequestSqlController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:default']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess', 'permissions' => ['view'], 'resource' => 'AdminRequestSqlController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'processExport', 'key' => 'process:export', 'permissions' => ['view'], 'resource' => 'AdminRequestSqlController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:export']],
        ],
        'AdminReturnController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminReturnController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['submit:submitAddorder_return', 'submit:submitAddorder_returnAndStay']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.delete', 'permissions' => ['delete'], 'resource' => 'AdminReturnController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['value:deleteorder_return_detail']],
        ],
        'AdminScenesController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.delete', 'permissions' => ['delete'], 'resource' => 'AdminScenesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:delete']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminScenesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:save_image_map']],
        ],
        'AdminSearchConfController' => [
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminSearchConfController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'processSave', 'key' => 'process:save', 'permissions' => ['edit'], 'resource' => 'AdminSearchConfController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:save']],
        ],
        'AdminSearchController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess', 'permissions' => ['view'], 'resource' => 'AdminSearchController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
        ],
        'AdminShippingController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminShippingController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitFees']],
        ],
        'AdminShopController' => [
            ['handler' => 'ajaxProcessTree', 'key' => 'ajax:tree', 'permissions' => ['view'], 'resource' => 'AdminShopController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'requested_shop', 'triggers' => ['ajax:tree']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminShopController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'requested_shop', 'triggers' => ['submit:submitAddshopAndStay', 'submit:submitAddshop']],
            ['handler' => 'processAdd', 'key' => 'process:add', 'permissions' => ['add'], 'resource' => 'AdminShopController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'requested_shop', 'triggers' => ['action:add']],
            ['handler' => 'processDelete', 'key' => 'process:delete', 'permissions' => ['delete'], 'resource' => 'AdminShopController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'requested_shop', 'triggers' => ['action:delete']],
        ],
        'AdminShopGroupController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.delete', 'permissions' => ['delete'], 'resource' => 'AdminShopGroupController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:delete']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminShopGroupController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:status']],
        ],
        'AdminShopUrlController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminShopUrlController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'requested_shop', 'triggers' => ['value:status']],
            ['handler' => 'processAdd', 'key' => 'process:add', 'permissions' => ['add'], 'resource' => 'AdminShopUrlController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'requested_shop', 'triggers' => ['action:add']],
            ['handler' => 'processSave', 'key' => 'process:save', 'permissions' => ['edit'], 'resource' => 'AdminShopUrlController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'requested_shop', 'triggers' => ['action:save']],
            ['handler' => 'processUpdate', 'key' => 'process:update', 'permissions' => ['edit'], 'resource' => 'AdminShopUrlController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'requested_shop', 'triggers' => ['action:update']],
        ],
        'AdminSlipController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminSlipController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitAddorder_slip']],
        ],
        'AdminSpecificPriceRuleController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess', 'permissions' => ['view'], 'resource' => 'AdminSpecificPriceRuleController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'processSave', 'key' => 'process:save', 'permissions' => ['edit'], 'resource' => 'AdminSpecificPriceRuleController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:save']],
        ],
        'AdminStatesController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.delete', 'permissions' => ['delete'], 'resource' => 'AdminStatesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:delete']],
        ],
        'AdminStatsTabController' => [
            ['handler' => 'ajaxProcessSetDashboardDateRange', 'key' => 'ajax:setdashboarddaterange', 'permissions' => ['view'], 'resource' => 'AdminStatsTabController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:setdashboarddaterange']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminStatsTabController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitSettings']],
            ['handler' => 'processDateRange', 'key' => 'process:daterange', 'permissions' => ['edit'], 'resource' => 'AdminStatsTabController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:daterange']],
        ],
        'AdminStatusesController' => [
            ['handler' => 'ajaxProcessActiveOrderReturnState', 'key' => 'ajax:activeorderreturnstate', 'permissions' => ['edit'], 'resource' => 'AdminStatusesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:activeorderreturnstate']],
            ['handler' => 'ajaxProcessActiveOrderState', 'key' => 'ajax:activeorderstate', 'permissions' => ['edit'], 'resource' => 'AdminStatusesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:activeorderstate']],
            ['handler' => 'ajaxProcessDeliveryOrderState', 'key' => 'ajax:deliveryorderstate', 'permissions' => ['edit'], 'resource' => 'AdminStatusesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:deliveryorderstate']],
            ['handler' => 'ajaxProcessInvoiceOrderState', 'key' => 'ajax:invoiceorderstate', 'permissions' => ['edit'], 'resource' => 'AdminStatusesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:invoiceorderstate']],
            ['handler' => 'ajaxProcessSendEmailOrderState', 'key' => 'ajax:sendemailorderstate', 'permissions' => ['edit'], 'resource' => 'AdminStatusesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:sendemailorderstate']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminStatusesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitAddorder_return_state', 'submit:submitAdd']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.delete', 'permissions' => ['delete'], 'resource' => 'AdminStatusesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitBulkdeleteorder_return_state', 'value:deleteorder_return_state', 'value:delete', 'submit:submitBulkdelete']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminStatusesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:active_on', 'value:invoice_on', 'value:logable_on', 'value:send_email_on', 'value:hidden_on', 'value:shipped_on', 'value:paid_on', 'value:delivery_on', 'value:pdf_delivery_on', 'value:pdf_invoice_on', 'value:invoice', 'value:logable', 'value:send_email', 'value:hidden', 'value:shipped', 'value:paid', 'value:delivery', 'value:pdf_delivery', 'value:pdf_invoice', 'value:active']],
        ],
        'AdminStockConfigurationController' => [
            ['handler' => 'ajaxProcessDeliveryNoteSupplyOrderState', 'key' => 'ajax:deliverynotesupplyorderstate', 'permissions' => ['edit'], 'resource' => 'AdminStockConfigurationController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:deliverynotesupplyorderstate']],
            ['handler' => 'ajaxProcessEditableSupplyOrderState', 'key' => 'ajax:editablesupplyorderstate', 'permissions' => ['edit'], 'resource' => 'AdminStockConfigurationController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:editablesupplyorderstate']],
            ['handler' => 'ajaxProcessEnclosedSupplyOrderState', 'key' => 'ajax:enclosedsupplyorderstate', 'permissions' => ['edit'], 'resource' => 'AdminStockConfigurationController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:enclosedsupplyorderstate']],
            ['handler' => 'ajaxProcessPendingReceiptSupplyOrderState', 'key' => 'ajax:pendingreceiptsupplyorderstate', 'permissions' => ['edit'], 'resource' => 'AdminStockConfigurationController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:pendingreceiptsupplyorderstate']],
            ['handler' => 'ajaxProcessReceiptStateSupplyOrderState', 'key' => 'ajax:receiptstatesupplyorderstate', 'permissions' => ['edit'], 'resource' => 'AdminStockConfigurationController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:receiptstatesupplyorderstate']],
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminStockConfigurationController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminStockConfigurationController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitAddsupply_order_state']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.delete', 'permissions' => ['delete'], 'resource' => 'AdminStockConfigurationController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:deletesupply_order_state', 'value:delete']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminStockConfigurationController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitUpdatesupply_order_state']],
        ],
        'AdminStockCoverController' => [
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminStockCoverController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
        ],
        'AdminStockInstantStateController' => [
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminStockInstantStateController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
        ],
        'AdminStockManagementController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.remove', 'permissions' => ['delete'], 'resource' => 'AdminStockManagementController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'warehouse_shop', 'triggers' => ['submit:removeStock', 'submit:removestock']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.transfer', 'permissions' => ['edit'], 'resource' => 'AdminStockManagementController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'warehouse_shop', 'triggers' => ['submit:transferStock', 'submit:transferstock']],
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminStockManagementController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitReset']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminStockManagementController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'warehouse_shop', 'triggers' => ['submit:addStock', 'submit:addstock', 'submit:addstockAndStay']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminStockManagementController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitFilter']],
        ],
        'AdminStockMvtController' => [
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminStockMvtController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
        ],
        'AdminStoreCreditController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess', 'permissions' => ['view'], 'resource' => 'AdminStoreCreditController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
        ],
        'AdminStoresController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminStoresController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitAdd']],
        ],
        'AdminSuppliersController' => [
            ['handler' => 'processAdd', 'key' => 'process:add', 'permissions' => ['add'], 'resource' => 'AdminSuppliersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:add']],
            ['handler' => 'processUpdate', 'key' => 'process:update', 'permissions' => ['edit'], 'resource' => 'AdminSuppliersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:update']],
        ],
        'AdminSupplyOrdersController' => [
            ['handler' => 'ajaxProcessSearchProduct', 'key' => 'ajax:searchproduct', 'permissions' => ['view'], 'resource' => 'AdminSupplyOrdersController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'supply_order_shop', 'triggers' => ['ajax:searchproduct']],
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminSupplyOrdersController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'supply_order_shop', 'triggers' => []],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminSupplyOrdersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'supply_order_shop', 'triggers' => ['submit:submitAddsupply_order', 'submit:submitAddsupply_orderAndStay', 'value:create_supply_order']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminSupplyOrdersController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'supply_order_shop', 'triggers' => ['submit:submitBulkUpdatesupply_order_detail', 'submit:submitChangestate']],
        ],
        'AdminSystemNotificationController' => [
            ['handler' => 'processFetchNotifications', 'key' => 'process:fetchnotifications', 'permissions' => ['view'], 'resource' => 'AdminSystemNotificationController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:fetchnotifications']],
        ],
        'AdminTabsController' => [
            ['handler' => 'ajaxProcessUpdatePositions', 'key' => 'ajax:updatepositions', 'permissions' => ['edit'], 'resource' => 'AdminTabsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:updatepositions']],
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminTabsController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitReset']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminTabsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitAdd']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminTabsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:position', 'submit:submitBulk']],
        ],
        'AdminTagsController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminTagsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitAdd']],
        ],
        'AdminTaxRulesGroupController' => [
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminTaxRulesGroupController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'processBulkDeleteTaxRules', 'key' => 'process:bulkdeletetaxrules', 'permissions' => ['delete'], 'resource' => 'AdminTaxRulesGroupController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:bulkdeletetaxrules', 'submit:submitBulkdeletetax_rule']],
            ['handler' => 'processCreateRule', 'key' => 'process:createrule', 'permissions' => ['add'], 'resource' => 'AdminTaxRulesGroupController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:createrule']],
            ['handler' => 'processDeleteTaxRule', 'key' => 'process:deletetaxrule', 'permissions' => ['delete'], 'resource' => 'AdminTaxRulesGroupController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:deletetaxrule', 'submit:deletetax_rule']],
        ],
        'AdminTaxesController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess', 'permissions' => ['edit'], 'resource' => 'AdminTaxesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
        ],
        'AdminThemesController' => [
            ['handler' => 'ajaxProcessGetAddonsThemes', 'key' => 'ajax:getaddonsthemes', 'permissions' => ['add'], 'resource' => 'AdminThemesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:getaddonsthemes']],
            ['handler' => 'ajaxProcessLeftMeta', 'key' => 'ajax:leftmeta', 'permissions' => ['edit'], 'resource' => 'AdminThemesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:leftmeta']],
            ['handler' => 'ajaxProcessRefreshFaviconTemplate', 'key' => 'ajax:refreshfavicontemplate', 'permissions' => ['view'], 'resource' => 'AdminThemesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:refreshfavicontemplate']],
            ['handler' => 'ajaxProcessRightMeta', 'key' => 'ajax:rightmeta', 'permissions' => ['edit'], 'resource' => 'AdminThemesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['ajax:rightmeta']],
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminThemesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminThemesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['value:installThemeFromFolder']],
            ['handler' => 'processAdd', 'key' => 'process:add', 'permissions' => ['add'], 'resource' => 'AdminThemesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:add']],
            ['handler' => 'processDefaultLeftColumn', 'key' => 'process:defaultleftcolumn', 'permissions' => ['edit'], 'resource' => 'AdminThemesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:defaultleftcolumn']],
            ['handler' => 'processDefaultRightColumn', 'key' => 'process:defaultrightcolumn', 'permissions' => ['edit'], 'resource' => 'AdminThemesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:defaultrightcolumn']],
            ['handler' => 'processDelete', 'key' => 'process:delete', 'permissions' => ['delete'], 'resource' => 'AdminThemesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:delete']],
            ['handler' => 'processExportTheme', 'key' => 'process:exporttheme', 'permissions' => ['view'], 'resource' => 'AdminThemesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['action:exporttheme']],
            ['handler' => 'processImportTheme', 'key' => 'process:importtheme', 'permissions' => ['add'], 'resource' => 'AdminThemesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:importtheme']],
            ['handler' => 'processInstallTheme', 'key' => 'process:installtheme', 'permissions' => ['add'], 'resource' => 'AdminThemesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => ['action:installtheme']],
            ['handler' => 'processLeftMeta', 'key' => 'process:leftmeta', 'permissions' => ['edit'], 'resource' => 'AdminThemesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:leftmeta']],
            ['handler' => 'processResponsive', 'key' => 'process:responsive', 'permissions' => ['edit'], 'resource' => 'AdminThemesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:responsive']],
            ['handler' => 'processRightMeta', 'key' => 'process:rightmeta', 'permissions' => ['edit'], 'resource' => 'AdminThemesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:rightmeta']],
            ['handler' => 'processThemeInstall', 'key' => 'process:themeinstall', 'permissions' => ['add'], 'resource' => 'AdminThemesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:themeinstall']],
            ['handler' => 'processUninstallTheme', 'key' => 'process:uninstalltheme', 'permissions' => ['delete'], 'resource' => 'AdminThemesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:uninstalltheme']],
            ['handler' => 'processUpdate', 'key' => 'process:update', 'permissions' => ['edit'], 'resource' => 'AdminThemesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:update']],
            ['handler' => 'processUpdateOptions', 'key' => 'process:updateoptions', 'permissions' => ['edit'], 'resource' => 'AdminThemesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:updateoptions']],
        ],
        'AdminTranslationsController' => [
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.add', 'permissions' => ['add'], 'resource' => 'AdminTranslationsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitCopyLang', 'submit:submitImport', 'submit:submitAddLanguage']],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess.edit', 'permissions' => ['edit'], 'resource' => 'AdminTranslationsController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['submit:submitExport', 'submit:submitTranslationsPdf', 'submit:submitTranslationsBack', 'submit:submitTranslationsErrors', 'submit:submitTranslationsFields', 'submit:submitTranslationsFront', 'submit:submitTranslationsMails', 'submit:submitTranslationsMailsAndStay', 'submit:submitTranslationsModules', 'submit:submitTranslationsModulesAndStay']],
        ],
        'AdminWarehousesController' => [
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminWarehousesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'processAdd', 'key' => 'process:add', 'permissions' => ['add'], 'resource' => 'AdminWarehousesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:add']],
            ['handler' => 'processDelete', 'key' => 'process:delete', 'permissions' => ['delete'], 'resource' => 'AdminWarehousesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:delete']],
            ['handler' => 'processUpdate', 'key' => 'process:update', 'permissions' => ['edit'], 'resource' => 'AdminWarehousesController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:update']],
        ],
        'AdminWebserviceController' => [
            ['handler' => 'initProcess', 'key' => 'handler:initprocess', 'permissions' => ['view'], 'resource' => 'AdminWebserviceController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'postProcess', 'key' => 'handler:postprocess', 'permissions' => ['view'], 'resource' => 'AdminWebserviceController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'processUpdateOptions', 'key' => 'process:updateoptions', 'permissions' => ['edit'], 'resource' => 'AdminWebserviceController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => ['action:updateoptions']],
        ],
    ];

    const DISPLAY_DEFINITIONS = [
        'AdminCartRulesController' => [
            ['handler' => 'displayAjaxSearchCartRuleVouchers', 'key' => 'displayajax:searchcartrulevouchers', 'permissions' => ['view'], 'resource' => 'AdminCartRulesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => []],
        ],
        'AdminCartsController' => [
            ['handler' => 'displayAjaxSearchCarts', 'key' => 'displayajax:searchcarts', 'permissions' => ['view'], 'resource' => 'AdminCartsController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'cart_shop', 'triggers' => []],
            ['handler' => 'displayAjaxGetSummary', 'key' => 'displayajax:getsummary', 'permissions' => ['view'], 'resource' => 'AdminCartsController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'cart_shop', 'triggers' => []],
        ],
        'AdminInformationController' => [
            ['handler' => 'displayAjaxCheckFiles', 'key' => 'displayajax:checkfiles', 'permissions' => ['view'], 'resource' => 'AdminInformationController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'displayAjaxRunTests', 'key' => 'displayajax:runtests', 'permissions' => ['edit'], 'resource' => 'AdminInformationController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
        ],
        'AdminModulesController' => [
            ['handler' => 'displayAjaxRefreshModuleList', 'key' => 'displayajax:refreshmodulelist', 'permissions' => ['view'], 'resource' => 'AdminModulesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
        ],
        'AdminPerformanceController' => [
            ['handler' => 'displayAjaxTestMemcachedServer', 'key' => 'displayajax:testmemcachedserver', 'permissions' => ['edit'], 'resource' => 'AdminPerformanceController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'displayAjaxTestRedisServer', 'key' => 'displayajax:testredisserver', 'permissions' => ['edit'], 'resource' => 'AdminPerformanceController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
            ['handler' => 'displayAjaxUpdateDynamicHooks', 'key' => 'displayajax:updatedynamichooks', 'permissions' => ['edit'], 'resource' => 'AdminPerformanceController', 'mutates' => true, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
        ],
        'AdminShopController' => [
            ['handler' => 'displayAjaxGetCategoriesFromRootCategory', 'key' => 'displayajax:getcategoriesfromrootcategory', 'permissions' => ['view'], 'resource' => 'AdminShopController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'requested_shop', 'triggers' => []],
        ],
        'AdminStatesController' => [
            ['handler' => 'displayAjaxStates', 'key' => 'displayajax:states', 'permissions' => ['view'], 'resource' => 'AdminStatesController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
        ],
        'AdminStatsController' => [
            ['handler' => 'displayAjaxGetKpi', 'key' => 'displayajax:getkpi', 'permissions' => ['view'], 'resource' => 'AdminStatsController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => 'current_shop', 'triggers' => []],
        ],
        'AdminTaxRulesGroupController' => [
            ['handler' => 'displayAjaxUpdateTaxRule', 'key' => 'displayajax:updatetaxrule', 'permissions' => ['view'], 'resource' => 'AdminTaxRulesGroupController', 'mutates' => false, 'methods' => ['GET', 'POST'], 'tokenRequired' => true, 'scope' => null, 'triggers' => []],
        ],
    ];

    const BUNDLED_CONTROLLERS = [
        'AdminBeesBlogCategoryController',
        'AdminBeesBlogImagesController',
        'AdminBeesBlogPostController',
        'AdminBlockCategoriesController',
        'AdminCollectLogsBackendController',
        'AdminCoreUpdaterController',
        'AdminDashgoalsController',
        'AdminHTMLBlockController',
    ];

    const BUNDLED_MODULES = [
        'beesblog',
        'blockcategories',
        'collectlogs',
        'coreupdater',
        'dashgoals',
        'htmlblock',
    ];

    const BUNDLED_CONTROLLER_MODULES = [
        'AdminBeesBlogCategoryController' => 'beesblog',
        'AdminBeesBlogImagesController' => 'beesblog',
        'AdminBeesBlogPostController' => 'beesblog',
        'AdminBlockCategoriesController' => 'blockcategories',
        'AdminCollectLogsBackendController' => 'collectlogs',
        'AdminCoreUpdaterController' => 'coreupdater',
        'AdminDashgoalsController' => 'dashgoals',
        'AdminHTMLBlockController' => 'htmlblock',
    ];

    public static function getBundledControllerModule(string $controllerClass): ?string
    {
        return static::BUNDLED_CONTROLLER_MODULES[static::normalizeControllerClass($controllerClass)] ?? null;
    }

    const DEFERRED_DIRECT_ENDPOINTS = [];

    const SUPERADMIN_CONTROLLERS = ['AdminAccessController', 'AdminAuthorizationController', 'AdminCoreUpdaterController'];

    public static function requiresSuperAdmin(string $controllerClass): bool
    {
        return in_array(static::normalizeControllerClass($controllerClass), static::SUPERADMIN_CONTROLLERS, true);
    }

    // Framework CRUD scope is a contract, not an inference from unrelated
    // custom handlers. Adding an image policy must not un-scope product CRUD.
    const DEFAULT_SCOPES = [
        'AdminAttributeGeneratorController' => 'current_shop',
        'AdminBeesBlogCategoryController' => 'current_shop',
        'AdminBeesBlogImagesController' => 'current_shop',
        'AdminBeesBlogPostController' => 'current_shop',
        'AdminBlockCategoriesController' => 'current_shop',
        'AdminCarrierWizardController' => 'current_shop',
        'AdminCategoriesController' => 'current_shop',
        'AdminCustomerThreadsController' => 'current_shop',
        'AdminHTMLBlockController' => 'current_shop',
        'AdminModulesPositionsController' => 'current_shop',
        'AdminReturnController' => 'current_shop',
        'AdminStatsController' => 'current_shop',
        'AdminThemesController' => 'current_shop',
        'AdminAttachmentsController' => 'attachment_shop',
        'AdminCartsController' => 'cart_shop',
        'AdminWarehousesController' => 'warehouse_shop',
        'AdminEmployeesController' => 'current_shop',
        'AdminOrdersController' => 'order_shop',
        'AdminPdfController' => 'related_document_shop',
        'AdminProductsController' => 'product_shop',
        'AdminShopController' => 'requested_shop',
        'AdminShopGroupController' => 'shop_group',
        'AdminShopUrlController' => 'requested_shop',
        'AdminSupplyOrdersController' => 'supply_order_shop',
    ];

    /**
     * @param string $controllerClass
     * @return AdminOperationPolicy[]
     */
    public static function getPolicies(string $controllerClass): array
    {
        $definitions = static::getDefinitions($controllerClass);
        $policies = [];
        foreach ($definitions as $definition) {
            if (static::usesFrameworkDefault($definition['handler'])) {
                continue;
            }
            $policies[] = new AdminOperationPolicy(
                $definition['key'],
                $definition['permissions'],
                $definition['resource'],
                $definition['mutates'],
                $definition['methods'],
                $definition['tokenRequired'],
                $definition['scope'] ?? (in_array($definition['handler'], [
                    'processAdd', 'processUpdate', 'processDelete', 'processDeleteImage',
                    'processStatus', 'processPosition', 'processBulkDelete',
                ], true) ? static::getDefaultScope($controllerClass) : null),
                [],
                $definition['triggers'],
                $definition['handler']
            );
        }
        return $policies;
    }

    /**
     * Standard process actions keep the framework's dynamic CRUD policy. In
     * particular, processSave must continue choosing add versus edit from the
     * presence of the object identifier.
     *
     * @param string $handler
     * @return bool
     */
    public static function usesFrameworkDefault(string $handler): bool
    {
        // Save is the only declaration whose permission depends on whether
        // this request creates or updates an object. Preserve every reviewed
        // custom policy, including those with a CRUD-looking name.
        return $handler === 'processSave';
    }

    /**
     * @param string|null $controllerClass
     * @return array
     */
    public static function getDefinitions(?string $controllerClass = null): array
    {
        $definitions = static::DEFINITIONS;
        foreach (static::DISPLAY_DEFINITIONS as $controller => $entries) {
            $definitions[$controller] = array_merge($definitions[$controller] ?? [], $entries);
        }
        if ($controllerClass === null) {
            return $definitions;
        }
        $controllerClass = static::normalizeControllerClass($controllerClass);
        return $definitions[$controllerClass] ?? [];
    }

    /**
     * @param string $controllerClass
     * @param string $handler
     * @return bool
     */
    public static function hasHandler(string $controllerClass, string $handler): bool
    {
        foreach (static::getDefinitions($controllerClass) as $definition) {
            if ($definition['handler'] === $handler) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param string $controllerClass
     * @return bool
     */
    public static function isBundledController(string $controllerClass): bool
    {
        return in_array(static::normalizeControllerClass($controllerClass), static::BUNDLED_CONTROLLERS, true);
    }

    /**
     * Bundled modules are independently versioned, so module identity is the
     * stable compatibility boundary even when a release adds a controller.
     *
     * @param string $moduleName
     * @return bool
     */
    public static function isBundledModule(string $moduleName): bool
    {
        return in_array(mb_strtolower($moduleName), static::BUNDLED_MODULES, true);
    }

    /** @return string[] */
    public static function getDeferredDirectEndpoints(): array
    {
        return static::DEFERRED_DIRECT_ENDPOINTS;
    }

    /**
     * Returns the controller-wide scope used to decorate framework CRUD
     * policies. Explicit operation policies still override this value.
     *
     * @param string $controllerClass
     * @return string|null
     */
    public static function getDefaultScope(string $controllerClass): ?string
    {
        return static::DEFAULT_SCOPES[static::normalizeControllerClass($controllerClass)] ?? null;
    }

    /**
     * Stable digest of everything that changes authorization readiness.
     * Database-selected protection modes above audit are suspended when this
     * value changes and require explicit superadmin revalidation.
     *
     * @return string
     */
    public static function getFingerprint(): string
    {
        return hash('sha256', json_encode([
            'policies' => static::getDefinitions(),
            'defaultScopes' => static::DEFAULT_SCOPES,
            'bundledControllers' => static::BUNDLED_CONTROLLERS,
            'bundledControllerModules' => static::BUNDLED_CONTROLLER_MODULES,
            'superadminControllers' => static::SUPERADMIN_CONTROLLERS,
            'bundledModules' => static::BUNDLED_MODULES,
            'deferredDirectEndpoints' => static::DEFERRED_DIRECT_ENDPOINTS,
            'scopes' => AdminScopeResolverRegistry::getDefinitions(),
            'capabilities' => AdminAuthorizationCapabilities::getState(),
        ], JSON_UNESCAPED_SLASHES));
    }

    /**
     * @param string $controllerClass
     * @return string
     */
    private static function normalizeControllerClass(string $controllerClass): string
    {
        $controllerClass = ltrim($controllerClass, '\\');
        return preg_replace('/Core$/', '', $controllerClass);
    }
}
