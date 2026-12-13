<!doctype html>
<html>
  <head>
    <meta charset="UTF-8">
    <title>{l s='Access denied'}</title>
    <style>
      body { background: #f5f5f5; color: #333; font: 400 14px/1.5 Arial, sans-serif; }
      .authorization-denied { width: 620px; max-width: 90%; margin: 80px auto; padding: 24px; background: #fff; border: 1px solid #ddd; border-radius: 4px; }
      h1 { margin-top: 0; color: #d9534f; font-size: 24px; }
      code { background: #f2f2f2; padding: 2px 5px; }
      a { color: #337ab7; }
    </style>
  </head>
  <body>
    <div class="authorization-denied">
      <h1>{l s='Access denied'}</h1>
      <p>{l s='This page is restricted by the centralized back-office authorization policy.'}</p>
      <p>{l s='Reason:'} <code>{$authorization_reason|escape:'html':'UTF-8'}</code></p>
      <p><a href="index.php">{l s='Return to the back office'}</a></p>
    </div>
  </body>
</html>
