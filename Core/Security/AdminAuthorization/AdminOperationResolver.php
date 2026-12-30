<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 * @license Open Software License (OSL 3.0)
 */
namespace Thirtybees\Core\Security\AdminAuthorization;

/** Resolves all dispatch signals before choosing one canonical operation. */
class AdminOperationResolver
{
    public function resolve(AdminRequestContext $context, array $explicitPolicies = []): AdminOperationResolution
    {
        $indexed = [];
        foreach ($explicitPolicies as $policy) {
            if (!$policy instanceof AdminOperationPolicy) {
                throw new \InvalidArgumentException('Admin authorization policies must be AdminOperationPolicy objects');
            }
            foreach (array_merge([$policy->getKey()], $policy->getLegacyAliases()) as $key) {
                if (isset($indexed[$key])) {
                    throw new \InvalidArgumentException("Duplicate admin operation policy '$key'");
                }
                $indexed[$key] = $policy;
            }
        }

        $operations = [];
        $table = (string)$context->getControllerMetadata('table', '');
        $list = (string)$context->getControllerMetadata('listId', $table);
        $objectId = (int)$context->getControllerMetadata('objectId', 0);
        $action = static::normalizeAction($context->getRequestValue('action', ''));
        $add = function (string $key, ?AdminOperationPolicy $fallback = null) use (&$operations, $indexed) {
            $policy = $indexed[$key] ?? $fallback;
            $canonical = $policy ? $policy->getKey() : $key;
            $operations[$canonical] = new AdminOperationResolution(
                $canonical, substr($key, strpos($key, ':') + 1),
                isset($indexed[$key])
                    ? ($canonical === $key ? AdminOperationResolution::SOURCE_EXPLICIT : AdminOperationResolution::SOURCE_LEGACY_ALIAS)
                    : ($policy ? AdminOperationResolution::SOURCE_STANDARD : AdminOperationResolution::SOURCE_UNKNOWN),
                $policy
            );
        };
        if (!is_scalar($context->getRequestValue('action', ''))) {
            $add('request:invalid-action');
        }

        $standardTriggers = [];
        $save = false;
        if (!$context->isAjax()) {
            foreach (['deleteImage' => 'deleteimage', 'delete'.$table => 'delete',
                'status'.$table => 'status', 'status' => 'status', 'position' => 'position',
                'export'.$table => 'export'] as $trigger => $operation) {
                if ($context->hasQueryValue($trigger) && ($table !== '' || in_array($trigger, ['deleteImage', 'status', 'position'], true))) {
                    $add('process:'.$operation, $this->frameworkPolicy($context, $operation));
                    $standardTriggers[$trigger] = true;
                }
            }
            if ($table !== '') {
                $saveTriggers = array_map(static function ($suffix) use ($table) { return 'submitAdd'.$table.$suffix; }, ['', 'AndStay', 'AndPreview', 'AndBackToParent']);
                if ($context->getControllerName() === 'AdminProducts') {
                    $saveTriggers[] = 'submitAddProductAndPreview';
                }
                foreach ($saveTriggers as $trigger) {
                    if ($context->isSubmitted($trigger)) {
                        $save = true;
                        $standardTriggers[$trigger] = true;
                        $add('process:save', $this->frameworkPolicy($context, 'save'));
                    }
                }
                if ($context->hasQueryValue('duplicate'.$table)) {
                    $standardTriggers['duplicate'.$table] = true;
                    $add('process:duplicate');
                }
            }
            foreach (['submitOptions'.$table, 'submitOptions'] as $trigger) {
                if ($context->isSubmitted($trigger)) {
                    $standardTriggers[$trigger] = true;
                    $add('process:updateoptions', $this->frameworkPolicy($context, 'updateoptions'));
                }
            }
            if ($list !== '' && $context->hasBodyValue('submitReset'.$list)) {
                $standardTriggers['submitReset'.$list] = true;
                $add('process:resetfilters', $this->frameworkPolicy($context, 'resetfilters'));
            }
            if ($context->isSubmitted('submitFields') && $context->getControllerMetadata('requiredDatabase', false)) {
                $standardTriggers['submitFields'] = true;
                $add('process:updatefields', $this->frameworkPolicy($context, 'updatefields'));
            }
            foreach ((array)$context->getControllerMetadata('bulkActions', []) as $bulk) {
                if (!is_string($bulk)) {
                    continue;
                }
                foreach (['submitBulk'.$bulk.$table, 'submitBulk'.$bulk] as $trigger) {
                    if ($context->isSubmitted($trigger)) {
                        $standardTriggers[$trigger] = true;
                        $key = 'bulk:'.static::normalizeAction($bulk);
                        $fallback = $indexed['process:bulk'.static::normalizeAction($bulk)] ?? $this->frameworkPolicy($context, 'bulk'.static::normalizeAction($bulk), $key);
                        $add($key, $fallback);
                    }
                }
            }
            if ($context->isSubmitted('submitBulk')) {
                $standardTriggers['submitBulk'] = true;
                $bulk = static::normalizeAction($context->getRequestValue('select_submitBulk', ''));
                $key = 'bulk:'.($bulk ?: 'unknown');
                $add($key, $indexed['process:bulk'.$bulk] ?? $this->frameworkPolicy($context, 'bulk'.$bulk, $key));
            }
        }

        if ($action !== '') {
            if ($context->isAjax()) {
                if ($context->getControllerMetadata('hasAjaxAction', false)) {
                    $add('ajax:'.$action);
                } elseif ($context->getControllerMetadata('hasModuleAjaxAction', false)) {
                    $add('moduleajax:'.$action);
                } elseif ($context->getControllerMetadata('hasDefaultAjaxAction', false)) {
                    $add('ajax:default');
                } elseif (!$context->getControllerMetadata('hasDisplayAjaxAction', false)
                    && !$context->getControllerMetadata('hasDefaultDisplayAjaxAction', false)) {
                    $add('ajax:'.$action);
                }
                if ($context->getControllerMetadata('hasDisplayAjaxAction', false)) {
                    $add('displayajax:'.$action);
                } elseif ($context->getControllerMetadata('hasDefaultDisplayAjaxAction', false)) {
                    $add('displayajax:default');
                }
            } else {
                $add('process:'.$action, $this->frameworkPolicy($context, $action));
            }
        } elseif ($context->isAjax() && $context->getControllerMetadata('hasDefaultAjaxAction', false)) {
            $add('ajax:default');
        }
        if ($context->isAjax() && $action === '' && $context->getControllerMetadata('hasDefaultDisplayAjaxAction', false)) {
            $add('displayajax:default');
        }

        $contextFlags = $table === '' ? [] : ['add'.$table, 'update'.$table, 'view'.$table, 'details'.$table];
        $recognizedTriggers = $standardTriggers;
        foreach ($explicitPolicies as $policy) {
            foreach ($policy->getRequestTriggers() as $trigger) {
                [$type, $name] = explode(':', $trigger, 2);
                if (!$this->matchesTrigger($context, $type, $name)) {
                    continue;
                }
                $recognizedTriggers[$name] = true;
                if ($type === 'action' || $type === 'ajax') {
                    if (($type === 'ajax') !== $context->isAjax()) {
                        continue;
                    }
                    $channel = !$context->isAjax() ? 'process'
                        : ($context->getControllerMetadata('hasModuleAjaxAction', false)
                            && !$context->getControllerMetadata('hasAjaxAction', false) ? 'moduleajax' : 'ajax');
                    $route = $channel.':'.$action;
                    // A declared trigger can name a different canonical key.
                    // Replace only an unresolved route, never another policy.
                    if (isset($operations[$route]) && !$operations[$route]->isKnown()) {
                        unset($operations[$route]);
                    }
                    $add($policy->getKey());
                    continue;
                }
                // Lifecycle inventory entries may repeat a framework trigger.
                // They describe that operation, not a second invocation.
                if (isset($standardTriggers[$name]) || in_array($name, $contextFlags, true)
                    || ($name === 'action' && $action !== '')
                    || ($name === 'ajax' && $context->isAjax())
                ) {
                    continue;
                }
                $add($policy->getKey());
            }
        }

        $routingKeys = ['controller', 'controllerUri', 'tab', 'token', 'ajax', 'action'];
        $filterKeys = ['submitFilter'.$list, 'submitFilterForced', 'pagination', 'page', 'selected_pagination',
            'select_submitBulk', $table.'Box', $list.'Box', 'id_'.$list.'_category',
            (string)$context->getControllerMetadata('identifier', ''), 'id_category', 'sql', 'name'];
        $isFilterKey = static function (string $key) use ($list, $filterKeys): bool {
            return in_array($key, $filterKeys, true)
                || ($list !== '' && preg_match('/^(local_)?'.preg_quote($list, '/').'(Filter_|Orderby$|Orderway$|_pagination$)/D', $key));
        };
        foreach (array_unique(array_merge($context->getQueryKeys(), $context->getBodyKeys())) as $key) {
            $submit = preg_replace('/_[xy]$/', '', $key);
            if (strpos($key, 'submit') === 0 && !isset($recognizedTriggers[$submit]) && !$isFilterKey($key)) {
                $add('request:unknown-submit');
                break;
            }
        }
        if (!$operations) {
            foreach ($context->getBodyKeys() as $key) {
                if (!in_array($key, $routingKeys, true) && !$isFilterKey($key)) {
                    $add('request:unknown-post');
                    break;
                }
            }
        }

        $flags = array_values(array_filter($contextFlags, [$context, 'hasQueryValue']));
        $ambiguous = count($flags) > 1 || ($save && (
            ($context->hasQueryValue('add'.$table) && $objectId > 0)
            || ($context->hasQueryValue('update'.$table) && $objectId === 0)
        ));
        if (!$operations) {
            $views = ['add' => ['add', 'add'], 'update' => ['edit', 'edit'],
                'view' => ['object', 'view'], 'details' => ['details', 'view']];
            foreach ($views as $flag => [$view, $permission]) {
                if ($table !== '' && $context->hasQueryValue($flag.$table)) {
                    $add('view:'.$view, $this->createPolicy($context, 'view:'.$view, [$permission], false, ['GET'], true));
                }
            }
        }
        if (!$operations) {
            $add('view:list', $this->createPolicy($context, 'view:list', ['view'], false, ['GET', 'POST'], false));
        }

        // A legacy AJAX request can execute both processing and display stages.
        // Combine their requirements only when they use the same authority.
        $processKey = isset($operations['ajax:'.$action]) ? 'ajax:'.$action : 'ajax:default';
        $displayKey = isset($operations['displayajax:'.$action]) ? 'displayajax:'.$action : 'displayajax:default';
        if ($context->isAjax() && count($operations) === 2
            && isset($operations[$processKey], $operations[$displayKey])
        ) {
            $first = $operations[$processKey]->getPolicy();
            $second = $operations[$displayKey]->getPolicy();
            if ($first && $second && $first->getResourceClass() === $second->getResourceClass()
                && $first->getScopeResolver() === $second->getScopeResolver()
                && ($methods = array_values(array_intersect($first->getMethods(), $second->getMethods())))
            ) {
                $policy = new AdminOperationPolicy($first->getKey(), array_merge($first->getPermissions(), $second->getPermissions()),
                    $first->getResourceClass(), $first->mutates() || $second->mutates(), $methods,
                    $first->isTokenRequired() || $second->isTokenRequired(), $first->getScopeResolver());
                return new AdminOperationResolution($policy->getKey(), $action, AdminOperationResolution::SOURCE_EXPLICIT, $policy, $ambiguous);
            }
        }
        $selected = reset($operations);
        return new AdminOperationResolution($selected->getOperationKey(), $selected->getAction(),
            $selected->getSource(), $selected->getPolicy(), $ambiguous || count($operations) > 1);
    }

    /** Keep normalization identical to the legacy dynamic dispatcher. */
    public static function normalizeAction($action): string
    {
        return is_scalar($action) ? mb_strtolower((string)\Tools::toCamelCase((string)$action)) : '';
    }

    private function matchesTrigger(AdminRequestContext $context, string $type, string $name): bool
    {
        switch ($type) {
            case 'submit': return $context->isSubmitted($name);
            case 'query': return $context->hasQueryValue($name);
            case 'body': return $context->hasBodyValue($name);
            case 'value': return (bool)$context->getRequestValue($name, false);
            case 'action': return static::normalizeAction($context->getRequestValue('action', '')) === static::normalizeAction($name);
            case 'ajax': return $context->isAjax() && static::normalizeAction($context->getRequestValue('action', '')) === static::normalizeAction($name);
        }
        return false;
    }

    /** Only actual framework operations receive automatic policies. */
    private function frameworkPolicy(AdminRequestContext $context, string $action, ?string $key = null): ?AdminOperationPolicy
    {
        $permissions = [
            'add' => ['add'], 'update' => ['edit'], 'delete' => ['delete'], 'deleteimage' => ['delete'],
            'save' => [(int)$context->getControllerMetadata('objectId', 0) ? 'edit' : 'add'],
            'status' => ['edit'], 'position' => ['edit'], 'updateoptions' => ['edit'],
            'updatefields' => ['add', 'delete'], 'export' => ['view'], 'resetfilters' => ['self'],
            'bulkdelete' => ['delete'], 'bulkenableselection' => ['edit'], 'bulkdisableselection' => ['edit'],
        ];
        if (!isset($permissions[$action])) {
            return null;
        }
        return $this->createPolicy($context, $key ?? 'process:'.$action, $permissions[$action], $action !== 'export');
    }

    private function createPolicy(AdminRequestContext $context, string $key, array $permissions,
        bool $mutates, array $methods = ['GET', 'POST'], bool $token = true): AdminOperationPolicy
    {
        $scope = $context->getControllerMetadata('defaultScope');
        return new AdminOperationPolicy($key, $permissions, $context->getControllerClass(), $mutates,
            $methods, $token, is_string($scope) && AdminScopeResolverRegistry::supports($scope) ? $scope : null);
    }
}
