<?php
/** Render the disposable TLS server configuration without changing shop security settings. */
$root = str_replace('\\', '/', realpath(__DIR__.'/../..'));
$values = ['__ROOT__' => $root];
foreach (['CERT', 'KEY', 'PREFIX'] as $name) {
    $value = getenv('TB_AUTH_'.$name);
    if (!$value || !is_dir($name === 'PREFIX' ? $value : dirname($value))) {
        throw new RuntimeException('Missing test TLS path: '.$name);
    }
    $values['__'.$name.'__'] = str_replace('\\', '/', $value);
}
foreach (['TLS_PORT' => 8888, 'FASTCGI_PORT' => 9000] as $name => $default) {
    $value = getenv('TB_AUTH_'.$name) ?: $default;
    if (!ctype_digit((string)$value) || (int)$value < 1024 || (int)$value > 65535) {
        throw new RuntimeException('Invalid test server port');
    }
    $values['__'.$name.'__'] = (string)$value;
}
foreach (['logs', 'client-body', 'fastcgi', 'proxy', 'scgi', 'uwsgi'] as $directory) {
    $path = $values['__PREFIX__'].'/'.$directory;
    if (!is_dir($path) && !mkdir($path, 0700, true)) {
        throw new RuntimeException('Unable to prepare disposable server directory');
    }
}
file_put_contents($values['__PREFIX__'].'/nginx.conf', strtr(file_get_contents(__DIR__.'/nginx.conf'), $values));
