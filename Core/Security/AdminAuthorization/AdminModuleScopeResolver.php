<?php
/** Copyright (C) 2017-2026 thirty bees. @license Open Software License (OSL 3.0) */
namespace Thirtybees\Core\Security\AdminAuthorization;

/** Load every persisted target and return its authoritative shops/groups. */
interface AdminModuleScopeResolver
{
    public function resolve(AdminRequestContext $context): AdminScopeResolution;
}
