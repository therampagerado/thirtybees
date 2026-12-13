# Back-office action authorization

The centralized authorization layer translates each back-office request into a
canonical operation, applies one policy, resolves its shop boundary, and records
sanitized compatibility findings. It is designed for staged adoption: an
updated shop starts in Observe, a superadmin reviews the report, and protection
is increased only after the installed modules are ready.

The policy registry covers every public or protected `process*`,
`ajaxProcess*`, `ajaxPreProcess()`, `initProcess()`, and `postProcess()` handler
declared by core controllers and registered bundled modules. CI regenerates the
source inventory and fails if a handler is added or removed without updating
its policy. Standard CRUD operations use framework defaults; custom handlers
must have explicit policies.

Bundled modules are matched by stable module name. Installed third-party
modules are never silently treated as core.

## Merchant rollout page

Superadmins can open **Advanced Parameters > Back-office authorization**. The
page uses the native thirty bees list, filter, pagination, badge, panel, and
form helpers. It shows:

- the requested and effective protection modes;
- whether a configuration-file override locks the control;
- core, bundled, and third-party compatibility findings for the current policy
  fingerprint;
- the capabilities delivered by the installed core;
- direct endpoints that still need the later routing package.

The page itself does not use `tabAccess` as an authorization fallback. Its GET
and POST operations pass through the new policy, token, and superadmin checks.
Legacy access rows only hide its menu entry from other profiles.

Events are deduplicated in `admin_authorization_event`. They contain controller,
canonical operation, module, method, profile, reason, first/last seen, and hit
count. They never contain tokens, request bodies, passwords, uploaded filenames,
or customer data.

## Modes and precedence

The effective mode is selected in this order:

1. `TB_ADMIN_ACTION_AUTHORIZATION_MODE` defined in configuration;
2. the global database setting changed by a superadmin on the rollout page;
3. the safe `audit` default.

Supported values are:

- `audit` (**Observe**): evaluate the new policies and record what would be
  rejected, but preserve existing controller behavior;
- `core_strict` (**Protect core**): enforce the new gate for core and bundled
  controllers while third-party controllers retain compatibility behavior;
- `strict` (**Protect everything**): enforce the gate for every admin
  controller. This remains unavailable until third-party policies and deferred
  direct endpoints are covered.

Increases are one stage at a time and require an explicit confirmation. A
superadmin can always lower protection. If core capabilities, policy
declarations, scope definitions, or deferred-endpoint inventory change, the
policy fingerprint changes. A database-selected protective mode is then
automatically suspended to Observe until a superadmin reviews and confirms it
again. A configuration-file override is authoritative and intentionally does
not auto-suspend.

## Enforcement order

`AdminController::init()` invokes the staged gate after employee-session setup
but before `ajaxPreProcess()` and `initProcess()`; `checkAccess()` reuses that
same decision before `postProcess()`. This closes the legacy interval in which
request preparation or processing could perform work before authorization.
`AdminLogin` and `AdminNotFound` are the only framework exemptions because they
must be reachable without a pre-existing employee authorization decision.

For an enforced controller request the central gate checks, in order:

1. authenticated employee identity;
2. ambiguous legacy action signals;
3. a known canonical operation policy;
4. allowed HTTP method;
5. exact back-office token when the policy requires it;
6. every declared permission against the policy resource;
7. the resolved shop or shop-group boundary.

Any missing or contradictory evidence fails closed. During migration this gate
is additive for existing controllers: their legacy checks still run, but cannot
override a central denial. The rollout page opts into the central gate directly
and deliberately does not call the legacy access methods.

## Object and shop scope

Scope resolvers never trust an object ID merely because it was submitted. They
load objects and map them to shops for products and images, orders and related
documents, carts, attachments, downloads, supply orders and warehouses,
requested shops, shop groups, and the active multistore context.

Related identifiers must agree. For example, an order-detail ID and order ID
must resolve to the same order, and a product-image ID must resolve to the same
product as a supplied product ID. Bulk targets are all checked. The active
multistore context narrows the target set, and the employee must be authorized
for every resulting shop or group. Missing objects, inconsistent IDs, objects
outside the active context, and warehouses without shops are reported as
`deny_scope_unresolved`; a resolved shop outside employee authority is
`deny_scope`.

## Declaring a custom operation

Admin controllers can override `getAdminRequestAuthorizationPolicies()` and
return `AdminOperationPolicy` objects:

```php
use Thirtybees\Core\Security\AdminAuthorization\AdminOperationPolicy;

protected function getAdminRequestAuthorizationPolicies(): array
{
    return [
        new AdminOperationPolicy(
            'ajax:updateproductimage',
            [AdminOperationPolicy::PERMISSION_EDIT],
            AdminProductsController::class,
            true,
            ['POST'],
            true,
            'product_shop'
        ),
    ];
}
```

Canonical keys use a channel and normalized action, such as
`ajax:updateproductimage`, `process:save`, or `bulk:delete`. A mutating policy
must require a token and must not use view-only permission. Use one of the scope
names in `AdminScopeResolverRegistry`; add new object mapping in that central
registry/resolver rather than duplicating shop checks inside controllers.

## Remaining compatibility phase

The direct endpoints returned by
`AdminOperationPolicyRegistry::getDeferredDirectEndpoints()` do not traverse an
admin controller. They remain explicitly scheduled for routing or removal in
package 4. Because that capability is false, Protect everything remains
unavailable even when current controller findings are clear.

The read-only CLI view is still available from the shop root:

```console
php tools/admin-authorization-report.php --limit=1000
```

For a renamed back-office directory, set `TB_ADMIN_DIR` to its absolute path
before running the command.

## Installing a manually copied build

Back up the shop files and database, then copy the changed core files while
preserving their repository-relative paths. Do not copy another shop's
`config/settings.inc.php`, cache, or generated test output.

After copying, use **Core Updater > Developer > Execute Post Update processes**
and run both **Migrate database** and **Initialize codebase**. The first creates
the structured event table; the second runs the idempotent callback that adds
the superadmin-only menu tab, repairs its legacy menu visibility rows, and sets
the global default to Observe. A normal Core Updater version update performs
the same post-update work automatically.

Then sign in again as a superadmin and open **Advanced Parameters > Back-office
authorization**. Leave the shop in Observe while normal back-office workflows
exercise installed modules, review the findings list (or the CLI JSON report),
and move to Protect core only when the page marks it ready. Protect everything
stays unavailable until later packages cover third-party policies and the
listed direct endpoints.
