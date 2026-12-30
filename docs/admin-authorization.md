# Back-office action authorization

The centralized authorization layer translates each back-office request into a
canonical operation, applies one policy, resolves its shop boundary, and records
sanitized compatibility findings. It is designed for staged adoption: an
updated shop starts in Observe, a superadmin reviews the report, and protection
is increased only after the installed modules are ready.

The policy registry covers every public or protected `process*`,
`ajaxProcess*`, `displayAjax*`, `ajaxPreProcess()`, `initProcess()`, and `postProcess()` handler
declared by core controllers and registered bundled modules. CI regenerates the
source inventory and fails if a handler is added or removed without updating
its policy. CI checks the pinned bundled-module sources as well as core and
rejects stale declarations for installed controllers. Only exact framework
CRUD operations receive defaults; custom names starting with `update`, `delete`
or another CRUD prefix still require a declaration. Default object scopes are
explicit controller contracts and do not change when a custom policy is added.

Bundled modules are matched by stable module name. Installed third-party
modules are never silently treated as core.

## Merchant rollout page

Superadmins can open **Advanced Parameters > Back-office authorization**. The
page uses the native thirty bees list, filter, pagination, badge, panel, and
form helpers. It shows:

- the requested and effective protection modes;
- whether a configuration-file override locks the control;
- core, bundled, and third-party compatibility findings for the observation
  period, including findings from earlier policy revisions;
- the capabilities delivered by the installed core;
- historical direct-endpoint callers, including their first/last use and hit
  count; and
- a superadmin-only action that clears the observation period's findings
  and starts a fresh observation period.

The page itself does not use `tabAccess` as an authorization fallback. Its GET
and POST operations pass through the new policy, token, and superadmin checks.
Legacy access rows only hide its menu entry from other profiles.

Events are deduplicated in `admin_authorization_event`. They contain controller,
canonical operation, module, method, profile, reason, first/last seen, and hit
count. They never contain tokens, request bodies, passwords, uploaded filenames,
or customer data.
Unknown request actions are recorded as `request:unknown` or `ajax:unknown`,
never as raw request values. Policy fingerprint changes suspend database-selected
protection but do not hide earlier findings. Findings remain visible and count
against readiness until the superadmin explicitly resets the observation period.
A failed observation-summary query makes readiness unavailable and prevents
promotion; the dashboard reports the database-read failure.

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
  controller. It becomes selectable only when the current observation period
  has no unresolved third-party findings and all enforcement capabilities are
  present.

Increases are one stage at a time and require an explicit confirmation. A
superadmin can always lower protection. If core capabilities, policy
declarations, scope definitions, or deferred-endpoint inventory change, the
policy fingerprint changes. A database-selected protective mode is then
automatically suspended to Observe until a superadmin reviews and confirms it
again. A configuration-file override is authoritative and intentionally does
not auto-suspend.

## Enforcement order

`Dispatcher` invokes the final `authorizeAdminDispatch()` boundary after shared
employee-session setup and before dispatcher hooks or controller `init()`.
The base `Controller::run()` invokes the same cached boundary for direct callers.
Neither an `init()` override nor a legacy `checkAccess()` override can make a
central denial reach an action handler. Mutable message-cache consumption is
deferred until after authorization. `checkAccess()` retains its additive legacy
checks for allowed requests.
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

`Dispatcher` also detects complete `run()` overrides before entering them.
Observe records their use; applicable protection modes stop them before their
code runs. Core/bundled overrides prevent promotion to Protect core, and
third-party overrides prevent promotion to Protect everything. Migrate such
controllers to the normal lifecycle. Login and not-found routing remain exempt.

AJAX processing and display handlers are inventoried separately. If a request
can execute both, both policies must be known and their requirements must be
compatible. Legacy module-forwarded AJAX is identified as `moduleajax:<action>`;
unknown forwarded actions are observed in compatibility mode and blocked under
applicable protection. Moving them to a dedicated module admin controller gives
module authors the controller-local policy API.

## Object and shop scope

Scope resolvers never trust an object ID merely because it was submitted. They
load objects and map them to shops for products and images, orders and related
documents, carts, attachments, downloads, supply orders and warehouses,
requested shops, shop groups, and the active multistore context.
Warehouse writes check all persisted warehouse/shop associations, every bulk
target, stock-record relationships, transfer destinations, and proposed shop
associations. A global warehouse cannot be changed through one permitted shop
while it also affects a shop outside the employee's authority.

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
registry/resolver for core objects. Modules can declare their own mapping without
editing core:

```php
protected function getAdminRequestAuthorizationScopeResolvers(): array
{
    return ['example.record' => new ExampleRecordScopeResolver()];
}
```

`ExampleRecordScopeResolver` implements
`Thirtybees\Core\Security\AdminAuthorization\AdminModuleScopeResolver`:

```php
public function resolve(AdminRequestContext $context): AdminScopeResolution
{
    $record = new ExampleRecord((int)$context->getRequestValue('id_record'));
    if (!Validate::isLoadedObject($record)) {
        return AdminScopeResolution::unresolved('missing_record');
    }
    return AdminScopeResolution::shops($record->getAssociatedShopIds());
}
```

Set the operation policy's scope to `example.record`. The prefix must match the
controller's actual module name. Resolve every persisted direct/bulk target and
validate related identifiers in the module resolver; never return a submitted
shop ID as proof of ownership. Core then checks the active multistore context and
every employee shop/group permission. Resolver exceptions, missing targets,
unknown names, and mismatched module prefixes deny the operation. Registrations
belong to that controller request and cannot replace core scope definitions.

## Historical direct endpoints

New core callers use `AdminEndpointController`, whose allowlisted actions pass
through the same policy, method, token, permission, and shop-scope checks as
other back-office controllers. `ajax.php`, `displayImage.php`, `drawer.php`,
`get-file-admin.php`, `grider.php`, and `pdf.php` remain only as migration
sentinels for old bookmarks, overrides, and third-party code.

In Observe, a call to one of those six scripts is recorded as a
`legacy_direct_endpoint` observation and the historical code is allowed to run.
This gives a merchant a safe way to find callers before raising protection. In
Protect core or Protect everything, the sentinel returns HTTP 410 with
`legacy_admin_endpoint_disabled` before the old script can reach its sink.
Migrate every reported caller to the appropriate routed action and then use
**Start a fresh observation period** on the rollout page. The current build has
no deferred direct endpoints, and direct-endpoint enforcement is included in
the policy fingerprint.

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
replace any reported historical endpoint callers, and start a fresh observation
period. Move to Protect core only when the page marks it ready. After core and
third-party workflows have completed a clean observation period, Protect
everything becomes selectable.

## Developer integration contract

New controllers and modules should declare their authorization behavior at the
central boundary; they should not add compatibility fallbacks to `tabAccess` or
repeat token and shop checks inside individual handlers. A custom policy must
state all of the following:

- one stable canonical operation and the exact request trigger that selects it;
- the controller resource whose profile permission is being checked;
- the required permission (`view`, `add`, `edit`, `delete`, or
  `super_admin`);
- whether it mutates state, its permitted HTTP methods, and whether an exact
  back-office token is required; and
- a registered scope resolver whenever the request targets a shop-bound object.

Prefer an existing resolver in `AdminScopeResolverRegistry`. If a new object
type is necessary, add and test one resolver there so every controller uses the
same ownership rules, or use the controller-local module scope API above.
Related submitted IDs must resolve to one consistent
object graph, and bulk operations must authorize every target. Unknown or
contradictory input must remain a denial, not a view-only fallback.

When a policy, scope, capability, bundled-module classification, or direct
endpoint changes, its fingerprint changes automatically. Add coverage for the
new operation to the policy inventory and authorizer tests, exercise both an
allowed request and each relevant denial (token, method, permission, scope),
and prove that denied requests leave database rows and files unchanged.

## Release qualification

Package 5 adds runtime coverage for restricted profiles, invalid and valid
tokens, permission separation, cross-shop products/images/orders/downloads/
customizations, zero-side-effect denials, clean and upgraded installs, renamed
admin directories, and mode/fingerprint transitions. It intentionally does not
install a demonstration module.

Run the focused checks from an installed disposable shop root:

```console
php vendor/bin/codecept run Unit AdminAuthorizationModeTest.php --no-colors
php vendor/bin/codecept run Integration AdminAuthorizationInstallationTest.php --no-colors
php vendor/bin/codecept run Integration DatabaseSchemaTest.php --no-colors
php vendor/bin/codecept run Functional Back/AdminAuthorizationCest.php --no-colors
php vendor/bin/codecept run Functional Back/AdminAuthorizationRuntimeCest.php --no-colors
```

The runtime suite creates and removes restricted employee/profile, shop,
customer, download, cart, and customization fixtures. Run it only against a
disposable test installation, never a production database.

## Back Office security regressions

Structural safety fixes apply in every mode: initialization does not delete
product files or packs; mutation request integrity, parent/child consistency,
safe file sources and filemanager CSRF protection are mandatory.

Added permission and shop checks follow the effective rollout mode. Observe
records policy denials and continues through existing controller behavior.
Protect core enforces them for core/bundled controllers; Protect everything
enforces them for all controllers. Existing legacy authorization remains
additive. Configuration overrides and fingerprint suspension use the same
mode resolver as the common dispatch gate.

In protection modes, CSV execution requires Import add permission plus
add/edit permission for the selected entity. Truncation requires a superadmin.
Customer/product imports preflight the entire file, including existing owners
and requested shops, before processing a row. A successful preflight issues an
opaque, signed receipt bound to the file content digest, mapping/options,
employee/profile, selected shops, effective mode and policy generation. Resumed batches verify
the receipt and recheck entity permission and every current batch target.
Missing, expired, changed or invalid receipts require a new full preflight.
File bytes are hashed again to detect changes; object loading, source decoding
and URL validation no longer scan the entire file for every batch. Receipts
expire after one hour and are never authority to skip live permission checks.
Imports with global effects
require authority/context covering all shops; custom entity imports require a
superadmin. In Observe these additional policy denials are logged without
blocking. Source and data safety validation still runs after an observed
policy denial and can reject the import in every mode.

In protection modes, saving a product with global pack/download data requires
authority over every sharing shop. Observe records that shop denial without
adding a new restriction. Submitted download identifiers must belong to the
product in every mode.

Virtual-product file sources must use public HTTP(S) addresses on standard
ports. Local files, PHP streams, credentials in URLs and private/reserved
network destinations are rejected. Redirects are checked again and DNS is
pinned for each transfer. Existing downloads are retained until replacement
bytes and metadata have been saved successfully.

Filemanager mutations require POST and an employee-bound token. The dialog
supplies that token to uploads and AJAX mutations. ZIP entries are checked
before extraction so a rejected archive creates no partial files.

After deploying the new classes, clear the application cache to regenerate
the class index. Run these checks using the existing configured shop database:

```console
php vendor/bin/codecept run Unit --filter '(AdminAuthorization|AdminOperation|AdminRequest|AdminScope|AdminImportFileDownloader)' -c codeception.local.yml --no-colors
php vendor/bin/codecept run Integration AdminBackOfficeSecurityTest.php -c codeception.local.yml --no-colors
php vendor/bin/codecept run Functional Back/AdminSecurityRegressionCest.php -c codeception.local.yml --no-colors
```

The contract and inventory tests also run without an installed shop:

```console
php vendor/bin/phpunit -c tests/Authorization/phpunit.xml
```

The `Back Office authorization` GitHub Actions workflow runs that suite on PHP
8.3 and 8.4 with pinned bundled modules. A separate job creates a fresh MySQL
installation and runs installation, database and HTTP regression tests.
HTTP tests use a disposable Nginx/FastCGI TLS server and explicitly trust its
test certificate; the Back Office HTTPS requirement stays enabled.

Integration/HTTP tests use Codeception, a disposable MySQL database and actual
shop models. HTTP transport unit tests use Guzzle's mock handler. Integration
fixtures roll back; HTTP fixtures are removed after each test. Never point the
CI configuration or fixture suites at a production shop.
