<?php
/**
 * Copyright (C) 2017-2026 thirty bees
 *
 * @license Open Software License (OSL 3.0)
 */

namespace Thirtybees\Core\Security\AdminAuthorization;

/**
 * Translates legacy back-office request parameters into one canonical
 * operation without consulting permissions or changing controller state.
 */
class AdminOperationResolver
{
    /**
     * @param AdminRequestContext $context
     * @param AdminOperationPolicy[] $explicitPolicies
     * @return AdminOperationResolution
     */
    public function resolve(AdminRequestContext $context, array $explicitPolicies = []): AdminOperationResolution
    {
        $policies = $this->indexPolicies($explicitPolicies);
        $action = static::normalizeAction($context->getRequestValue('action', ''));

        if ($context->isAjax()) {
            if ($action !== '' && (bool)$context->getControllerMetadata('hasAjaxAction', false)) {
                return $this->resolveOperation('ajax:'.$action, $action, null, $policies, false);
            }
            if ((bool)$context->getControllerMetadata('hasDefaultAjaxAction', false)) {
                return $this->resolveOperation('ajax:default', 'default', null, $policies, false);
            }

            return $this->resolveOperation(
                'view:list',
                'list',
                $this->createPolicy($context, 'view:list', [AdminOperationPolicy::PERMISSION_VIEW], false, ['GET', 'POST'], false),
                $policies,
                false
            );
        }

        $table = (string)$context->getControllerMetadata('table', '');
        $listId = (string)$context->getControllerMetadata('listId', $table);
        $identifier = (string)$context->getControllerMetadata('identifier', '');
        $objectId = (int)$context->getControllerMetadata('objectId', 0);
        $ambiguous = $this->hasConflictingSignals($context, $table, $listId, $identifier, $objectId);

        if ($context->hasQueryValue('deleteImage')) {
            return $this->resolveOperation(
                'process:deleteimage',
                'deleteImage',
                $this->createPolicy($context, 'process:deleteimage', [AdminOperationPolicy::PERMISSION_DELETE], true),
                $policies,
                $ambiguous
            );
        }

        if ($table !== '' && $context->hasQueryValue('delete'.$table)) {
            return $this->resolveOperation(
                'process:delete',
                'delete',
                $this->createPolicy($context, 'process:delete', [AdminOperationPolicy::PERMISSION_DELETE], true),
                $policies,
                $ambiguous
            );
        }

        if (($context->hasQueryValue('status'.$table) || $context->hasQueryValue('status'))
            && $identifier !== ''
            && $context->getRequestValue($identifier)
        ) {
            return $this->resolveOperation(
                'process:status',
                'status',
                $this->createPolicy($context, 'process:status', [AdminOperationPolicy::PERMISSION_EDIT], true),
                $policies,
                $ambiguous
            );
        }

        if ($context->hasQueryValue('position')) {
            return $this->resolveOperation(
                'process:position',
                'position',
                $this->createPolicy($context, 'process:position', [AdminOperationPolicy::PERMISSION_EDIT], true),
                $policies,
                $ambiguous
            );
        }

        if ($table !== '' && $this->isSaveSubmitted($context, $table)) {
            $permission = $objectId
                ? AdminOperationPolicy::PERMISSION_EDIT
                : AdminOperationPolicy::PERMISSION_ADD;
            return $this->resolveOperation(
                'process:save',
                'save',
                $this->createPolicy($context, 'process:save', [$permission], true),
                $policies,
                $ambiguous
            );
        }

        if ($table !== '' && $context->hasQueryValue('add'.$table)) {
            return $this->resolveOperation(
                'view:add',
                'new',
                $this->createPolicy($context, 'view:add', [AdminOperationPolicy::PERMISSION_ADD], false, ['GET'], true),
                $policies,
                $ambiguous
            );
        }

        if ($table !== ''
            && $identifier !== ''
            && $context->hasQueryValue('update'.$table)
            && $context->hasQueryValue($identifier)
        ) {
            return $this->resolveOperation(
                'view:edit',
                'edit',
                $this->createPolicy($context, 'view:edit', [AdminOperationPolicy::PERMISSION_EDIT], false, ['GET'], true),
                $policies,
                $ambiguous
            );
        }

        if ($table !== '' && $context->hasQueryValue('view'.$table)) {
            return $this->resolveOperation(
                'view:object',
                'view',
                $this->createPolicy($context, 'view:object', [AdminOperationPolicy::PERMISSION_VIEW], false, ['GET'], true),
                $policies,
                $ambiguous
            );
        }

        if ($table !== '' && $context->hasQueryValue('details'.$table)) {
            return $this->resolveOperation(
                'view:details',
                'details',
                $this->createPolicy($context, 'view:details', [AdminOperationPolicy::PERMISSION_VIEW], false, ['GET'], true),
                $policies,
                $ambiguous
            );
        }

        if ($table !== '' && $context->hasQueryValue('export'.$table)) {
            return $this->resolveOperation(
                'process:export',
                'export',
                $this->createPolicy($context, 'process:export', [AdminOperationPolicy::PERMISSION_VIEW], false, ['GET'], true),
                $policies,
                $ambiguous
            );
        }

        if ($listId !== '' && $context->hasBodyValue('submitReset'.$listId)) {
            return $this->resolveOperation(
                'process:resetfilters',
                'resetFilters',
                $this->createPolicy($context, 'process:resetfilters', [AdminOperationPolicy::PERMISSION_VIEW], true, ['POST'], true),
                $policies,
                $ambiguous
            );
        }

        if (($table !== '' && $context->isSubmitted('submitOptions'.$table)) || $context->isSubmitted('submitOptions')) {
            return $this->resolveOperation(
                'process:updateoptions',
                'updateOptions',
                $this->createPolicy($context, 'process:updateoptions', [AdminOperationPolicy::PERMISSION_EDIT], true),
                $policies,
                $ambiguous
            );
        }

        if ($action !== '' && (bool)$context->getControllerMetadata('hasProcessAction', false)) {
            $policy = $this->createGenericActionPolicy($context, $action, $objectId);
            return $this->resolveOperation('process:'.$action, $action, $policy, $policies, $ambiguous);
        }

        if ($context->isSubmitted('submitFields') && (bool)$context->getControllerMetadata('requiredDatabase', false)) {
            return $this->resolveOperation(
                'process:updatefields',
                'updateFields',
                $this->createPolicy(
                    $context,
                    'process:updatefields',
                    [AdminOperationPolicy::PERMISSION_ADD, AdminOperationPolicy::PERMISSION_DELETE],
                    true
                ),
                $policies,
                $ambiguous
            );
        }

        $bulkAction = $this->findBulkAction($context, $table);
        if ($bulkAction !== '') {
            $permission = strcasecmp($bulkAction, 'delete') === 0
                ? AdminOperationPolicy::PERMISSION_DELETE
                : AdminOperationPolicy::PERMISSION_EDIT;
            $normalizedBulkAction = static::normalizeAction($bulkAction);
            return $this->resolveOperation(
                'bulk:'.$normalizedBulkAction,
                $normalizedBulkAction,
                $this->createPolicy($context, 'bulk:'.$normalizedBulkAction, [$permission], true, ['POST'], true),
                $policies,
                $ambiguous
            );
        }

        $triggered = $this->resolveTriggeredPolicy($context, $policies, $ambiguous);
        if ($triggered) {
            return $triggered;
        }

        return $this->resolveOperation(
            'view:list',
            'list',
            $this->createPolicy($context, 'view:list', [AdminOperationPolicy::PERMISSION_VIEW], false, ['GET', 'POST'], false),
            $policies,
            $ambiguous
        );
    }

    /**
     * Keep normalization identical to the legacy dynamic dispatcher.
     *
     * @param mixed $action
     * @return string
     */
    public static function normalizeAction($action): string
    {
        if (!is_scalar($action)) {
            return '';
        }
        return mb_strtolower((string)\Tools::toCamelCase((string)$action));
    }

    /**
     * @param AdminOperationPolicy[] $policies
     * @return array
     */
    private function indexPolicies(array $policies): array
    {
        $indexed = [];
        $ordered = [];
        foreach ($policies as $policy) {
            if (!$policy instanceof AdminOperationPolicy) {
                throw new \InvalidArgumentException('Admin authorization policies must be AdminOperationPolicy objects');
            }
            if (isset($indexed[$policy->getKey()])) {
                throw new \InvalidArgumentException("Duplicate admin operation policy '{$policy->getKey()}'");
            }
            $indexed[$policy->getKey()] = [$policy, AdminOperationResolution::SOURCE_EXPLICIT];
            $ordered[] = $policy;
            foreach ($policy->getLegacyAliases() as $alias) {
                if (isset($indexed[$alias])) {
                    throw new \InvalidArgumentException("Duplicate admin operation alias '$alias'");
                }
                $indexed[$alias] = [$policy, AdminOperationResolution::SOURCE_LEGACY_ALIAS];
            }
        }
        return ['byKey' => $indexed, 'ordered' => $ordered];
    }

    /**
     * @param string $key
     * @param string $action
     * @param AdminOperationPolicy|null $standardPolicy
     * @param array $policies
     * @param bool $ambiguous
     * @return AdminOperationResolution
     */
    private function resolveOperation(
        string $key,
        string $action,
        ?AdminOperationPolicy $standardPolicy,
        array $policies,
        bool $ambiguous
    ): AdminOperationResolution {
        if (isset($policies['byKey'][$key])) {
            /** @var AdminOperationPolicy $policy */
            [$policy, $source] = $policies['byKey'][$key];
            return new AdminOperationResolution($policy->getKey(), $action, $source, $policy, $ambiguous);
        }
        if ($standardPolicy) {
            return new AdminOperationResolution($key, $action, AdminOperationResolution::SOURCE_STANDARD, $standardPolicy, $ambiguous);
        }
        return new AdminOperationResolution($key, $action, AdminOperationResolution::SOURCE_UNKNOWN, null, $ambiguous);
    }

    /**
     * @param AdminRequestContext $context
     * @param array $policies
     * @param bool $ambiguous
     * @return AdminOperationResolution|null
     */
    private function resolveTriggeredPolicy(
        AdminRequestContext $context,
        array $policies,
        bool $ambiguous
    ): ?AdminOperationResolution {
        $matched = [];
        foreach ($policies['ordered'] as $policy) {
            foreach ($policy->getRequestTriggers() as $trigger) {
                if ($this->matchesTrigger($context, $trigger)) {
                    $matched[] = $policy;
                    break;
                }
            }
        }
        if (!$matched) {
            return null;
        }

        /** @var AdminOperationPolicy $policy */
        $policy = reset($matched);
        return new AdminOperationResolution(
            $policy->getKey(),
            $policy->getHandler() ?: $policy->getKey(),
            AdminOperationResolution::SOURCE_EXPLICIT,
            $policy,
            $ambiguous || count($matched) > 1
        );
    }

    /**
     * @param AdminRequestContext $context
     * @param string $trigger
     * @return bool
     */
    private function matchesTrigger(AdminRequestContext $context, string $trigger): bool
    {
        [$type, $name] = explode(':', $trigger, 2);
        switch ($type) {
            case 'submit':
                return $context->isSubmitted($name);
            case 'query':
                return $context->hasQueryValue($name);
            case 'body':
                return $context->hasBodyValue($name);
            case 'value':
                return (bool)$context->getRequestValue($name, false);
            case 'action':
                return static::normalizeAction($context->getRequestValue('action', '')) === static::normalizeAction($name);
            case 'ajax':
                return $context->isAjax()
                    && static::normalizeAction($context->getRequestValue('action', '')) === static::normalizeAction($name);
        }
        return false;
    }

    /**
     * @param AdminRequestContext $context
     * @param string $key
     * @param string[] $permissions
     * @param bool $mutates
     * @param string[] $methods
     * @param bool $tokenRequired
     * @return AdminOperationPolicy
     */
    private function createPolicy(
        AdminRequestContext $context,
        string $key,
        array $permissions,
        bool $mutates,
        array $methods = ['GET', 'POST'],
        bool $tokenRequired = true
    ): AdminOperationPolicy {
        $scope = $context->getControllerMetadata('defaultScope');
        if (!is_string($scope) || !AdminScopeResolverRegistry::supports($scope)) {
            $scope = null;
        }
        return new AdminOperationPolicy(
            $key,
            $permissions,
            $context->getControllerClass(),
            $mutates,
            $methods,
            $tokenRequired,
            $scope
        );
    }

    /**
     * Mirrors the current generic action prefix mapping. Unknown names remain
     * unresolved and are surfaced by audit mode.
     *
     * @param AdminRequestContext $context
     * @param string $action
     * @param int $objectId
     * @return AdminOperationPolicy|null
     */
    private function createGenericActionPolicy(
        AdminRequestContext $context,
        string $action,
        int $objectId
    ): ?AdminOperationPolicy {
        if (preg_match('/^(bulk)?(delete|remove)/i', $action)) {
            $permission = AdminOperationPolicy::PERMISSION_DELETE;
        } elseif (preg_match('/^(add|new|duplicate)/i', $action)) {
            $permission = AdminOperationPolicy::PERMISSION_ADD;
        } elseif (preg_match('/^save/i', $action)) {
            $permission = $objectId
                ? AdminOperationPolicy::PERMISSION_EDIT
                : AdminOperationPolicy::PERMISSION_ADD;
        } elseif (preg_match('/^(update|bulk|enable|disable|status|toggle|position|submit)/i', $action)) {
            $permission = AdminOperationPolicy::PERMISSION_EDIT;
        } else {
            return null;
        }

        return $this->createPolicy($context, 'process:'.$action, [$permission], true);
    }

    /**
     * @param AdminRequestContext $context
     * @param string $table
     * @return bool
     */
    private function isSaveSubmitted(AdminRequestContext $context, string $table): bool
    {
        foreach (['', 'AndStay', 'AndPreview', 'AndBackToParent'] as $suffix) {
            if ($context->isSubmitted('submitAdd'.$table.$suffix)) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param AdminRequestContext $context
     * @param string $table
     * @return string
     */
    private function findBulkAction(AdminRequestContext $context, string $table): string
    {
        $bulkActions = $context->getControllerMetadata('bulkActions', []);
        if (!is_array($bulkActions)) {
            return '';
        }
        foreach ($bulkActions as $bulkAction) {
            if (!is_string($bulkAction) || $bulkAction === '') {
                continue;
            }
            if ($context->isSubmitted('submitBulk'.$bulkAction.$table)
                || $context->isSubmitted('submitBulk'.$bulkAction)
            ) {
                return $bulkAction;
            }
        }
        if ($context->isSubmitted('submitBulk')) {
            $selected = $context->getRequestValue('select_submitBulk', '');
            return is_scalar($selected) ? (string)$selected : '';
        }
        return '';
    }

    /**
     * Detect multiple legacy action signals while preserving current precedence.
     *
     * @param AdminRequestContext $context
     * @param string $table
     * @param string $listId
     * @param string $identifier
     * @param int $objectId
     * @return bool
     */
    private function hasConflictingSignals(
        AdminRequestContext $context,
        string $table,
        string $listId,
        string $identifier,
        int $objectId
    ): bool {
        $signals = [];
        $addSignal = $table !== '' && $context->hasQueryValue('add'.$table);
        $updateSignal = $table !== ''
            && $identifier !== ''
            && $context->hasQueryValue('update'.$table);
        $saveSignal = $table !== '' && $this->isSaveSubmitted($context, $table);

        if ($context->hasQueryValue('deleteImage')) {
            $signals[] = 'process:deleteimage';
        }
        if ($table !== '' && $context->hasQueryValue('delete'.$table)) {
            $signals[] = 'process:delete';
        }
        if ($context->hasQueryValue('position')) {
            $signals[] = 'process:position';
        }
        if ($saveSignal) {
            $signals[] = 'process:save';
        }
        if ($addSignal) {
            // Legacy add forms post back to an add<table> URL. The query flag
            // describes the form context, not a second operation.
            $signals[] = $saveSignal && $objectId === 0 ? 'process:save' : 'view:add';
        }
        if ($updateSignal) {
            // Existing-object forms likewise retain update<table> in their
            // POST URL. It is compatible only with a save of that object.
            $signals[] = $saveSignal && $objectId > 0 ? 'process:save' : 'view:edit';
        }
        if ($table !== '' && $context->hasQueryValue('view'.$table)) {
            $signals[] = 'view:object';
        }
        if ($table !== '' && $context->hasQueryValue('details'.$table)) {
            $signals[] = 'view:details';
        }
        if ($table !== '' && $context->hasQueryValue('export'.$table)) {
            $signals[] = 'process:export';
        }
        if ($listId !== '' && $context->hasBodyValue('submitReset'.$listId)) {
            $signals[] = 'process:resetfilters';
        }

        $action = static::normalizeAction($context->getRequestValue('action', ''));
        if ($action !== '') {
            $signals[] = 'process:'.$action;
        }
        if ($context->isSubmitted('submitFields')) {
            $signals[] = 'process:updatefields';
        }
        if ($context->isSubmitted('submitBulk')) {
            $signals[] = 'bulk:submitted';
        }
        if ($table !== '' && $context->hasQueryValue('status'.$table) && $identifier !== '') {
            $signals[] = 'process:status';
        }
        if ($table !== '' && $context->isSubmitted('submitOptions'.$table)) {
            $signals[] = 'process:updateoptions';
        }

        // Redundant legacy representations of the same canonical operation
        // are compatible. Distinct operations still fail closed.
        return count(array_unique($signals)) > 1;
    }
}
