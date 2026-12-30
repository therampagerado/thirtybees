{extends file="helpers/view/view.tpl"}

{block name="override_tpl"}
{if !$authorization_readiness.summaryAvailable}
  <div class="alert alert-warning">
    {l s='Authorization findings could not be read. Protection cannot be increased until diagnostics are available.'}
  </div>
{/if}
{if $authorization_mode.suspended}
  <div class="alert alert-warning">
    <strong>{l s='Protection was returned to Observe.'}</strong>
    {l s='The authorization policy changed after the selected mode was approved. Review the report and confirm the mode again.'}
  </div>
{/if}

{if $authorization_mode.locked}
  <div class="alert alert-info">
    <strong>{l s='Mode is locked by configuration.'}</strong>
    {l s='The database control below is read-only while TB_ADMIN_ACTION_AUTHORIZATION_MODE is defined.'}
  </div>
{/if}

<div class="row">
  <div class="col-lg-7">
    <div class="panel">
      <div class="panel-heading"><i class="icon-shield"></i> {l s='Authorization rollout'}</div>
      <p>{l s='Start in Observe, review unresolved operations, migrate modules, and increase protection one stage at a time.'}</p>
      <form method="post" action="{$authorization_form_action|escape:'html':'UTF-8'}" class="form-horizontal">
        <input type="hidden" name="token" value="{$authorization_token|escape:'html':'UTF-8'}">
        <div class="form-group">
          <label class="control-label col-lg-3">{l s='Protection mode'}</label>
          <div class="col-lg-9">
            {foreach $authorization_modes as $mode_value => $mode}
              <div class="radio">
                <label>
                  <input type="radio" name="authorizationMode" value="{$mode_value|escape:'html':'UTF-8'}"
                    {if $authorization_mode.requestedMode == $mode_value}checked="checked"{/if}
                    {if !$mode.selectable || $authorization_mode.locked}disabled="disabled"{/if}>
                  <strong>{$mode.label|escape:'html':'UTF-8'}</strong>
                  <span class="help-block">{$mode.description|escape:'html':'UTF-8'}</span>
                </label>
              </div>
            {/foreach}
          </div>
        </div>
        <div class="form-group">
          <div class="col-lg-9 col-lg-offset-3">
            <div class="checkbox">
              <label>
                <input type="checkbox" name="confirmAuthorizationMode" value="1" {if $authorization_mode.locked}disabled="disabled"{/if}>
                {l s='I reviewed the current report and understand that stronger modes can block incomplete modules.'}
              </label>
            </div>
          </div>
        </div>
        <div class="panel-footer">
          <button type="submit" name="submitAdminAuthorizationMode" class="btn btn-default pull-right" {if $authorization_mode.locked}disabled="disabled"{/if}>
            <i class="process-icon-save"></i> {l s='Apply mode'}
          </button>
        </div>
      </form>
    </div>
  </div>
  <div class="col-lg-5">
    <div class="panel">
      <div class="panel-heading"><i class="icon-check"></i> {l s='Readiness'}</div>
      <table class="table">
        <tbody>
          <tr><th>{l s='Effective mode'}</th><td><span class="badge">{$authorization_mode.effectiveMode|escape:'html':'UTF-8'}</span></td></tr>
          <tr><th>{l s='Core issues'}</th><td><span class="badge {if $authorization_readiness.coreIssueCount}badge-warning{else}badge-success{/if}">{$authorization_readiness.coreIssueCount|intval}</span></td></tr>
          <tr><th>{l s='Third-party issues'}</th><td><span class="badge {if $authorization_readiness.thirdPartyIssueCount}badge-warning{else}badge-success{/if}">{$authorization_readiness.thirdPartyIssueCount|intval}</span></td></tr>
          <tr><th>{l s='Legacy endpoint callers'}</th><td><span class="badge {if $authorization_readiness.legacyEndpointRows}badge-warning{else}badge-success{/if}">{$authorization_readiness.legacyEndpointRows|intval}</span> <span class="text-muted">({$authorization_readiness.legacyEndpointHits|intval} {l s='hits'})</span></td></tr>
          <tr><th>{l s='Core enforcement'}</th><td>{if $authorization_readiness.coreEnforcementReady}<span class="label label-success">{l s='Ready'}</span>{else}<span class="label label-warning">{l s='Not ready'}</span>{/if}</td></tr>
          <tr><th>{l s='Full enforcement'}</th><td>{if $authorization_readiness.fullEnforcementReady}<span class="label label-success">{l s='Ready'}</span>{else}<span class="label label-warning">{l s='Not ready'}</span>{/if}</td></tr>
          <tr><th>{l s='Deferred direct endpoints'}</th><td>{$authorization_readiness.deferredDirectEndpoints|count|intval}</td></tr>
        </tbody>
      </table>
      <p class="help-block">{l s='Policy fingerprint:'} <code>{$authorization_readiness.policyFingerprint|escape:'html':'UTF-8'}</code></p>
    </div>
  </div>
</div>

<div class="panel">
  <div class="panel-heading"><i class="icon-list"></i> {l s='New authorization findings'}</div>
  {if !$authorization_readiness.tableAvailable}
    <div class="alert alert-warning">{l s='The structured authorization event table is not installed yet. Run the core database upgrade, then reload this page.'}</div>
  {elseif !$authorization_readiness.summaryAvailable}
    <div class="alert alert-warning">{l s='The observation summary is unavailable. Reload after resolving the database error.'}</div>
  {elseif $authorization_event_list}
    {$authorization_event_list}
    <form method="post" action="{$authorization_form_action|escape:'html':'UTF-8'}" class="form-inline">
      <input type="hidden" name="token" value="{$authorization_token|escape:'html':'UTF-8'}">
      <label class="checkbox-inline">
        <input type="checkbox" name="confirmResetAdminAuthorizationObservations" value="1">
        {l s='I reviewed this report. Clear it and start a fresh observation period.'}
      </label>
      <button type="submit" name="submitResetAdminAuthorizationObservations" class="btn btn-default pull-right">
        <i class="icon-refresh"></i> {l s='Start fresh observation period'}
      </button>
      <div class="clearfix"></div>
    </form>
  {else}
    <div class="alert alert-success">{l s='No findings were recorded in the current observation period.'}</div>
  {/if}
</div>
{/block}
