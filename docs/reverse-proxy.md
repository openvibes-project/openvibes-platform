# The console behind a reverse proxy

A web proxy on another machine (nginx, Caddy, HAProxy, Traefik) can put the
console under your own name and certificate, for example
`https://openvibes.example.com`. Agents never go through it: they connect to
the platform's address directly.

## On the platform

Maintenance › Ports and addresses › **Reverse proxy** has two values:

| Value | What it does |
|---|---|
| Proxy address | The proxy's address, or a network such as `10.0.0.0/24`; several with commas. Sign-ins through it are logged, locked out and rate-limited by the user's own address, which the proxy passes on in `X-Forwarded-For`. From anyone else that header is ignored. A network wider than `/8` is refused. |
| Public name | The name people open, with `:PORT` when it is not 443. Links, the "wrong address" page and single sign-on use it, and the console accepts it without adding it under Names. Empty: the host name. |

Apply restarts the console. In the container, set `OPENVIBES_TRUSTED_PROXIES`
and `OPENVIBES_PUBLIC_NAME` in `.env` instead (each start applies them).

When the public name changes:

- **Single sign-on**: add `https://PUBLIC_NAME/auth/oidc/callback` (OpenID
  Connect) or the new addresses on Settings › Single sign-on (SAML) at your
  identity provider.
- **Security keys** belong to the name they were made under: people add them
  again under the new one.

## On the proxy

The proxy must:

- connect to `https://HOST:CONSOLE_PORT` over TLS 1.3 (the console speaks
  nothing older);
- trust the console's certificate: copy `/etc/openvibes/tls/console-chain.pem`
  to the proxy (it is made again 30 days before it ends and when the names
  change: copy it again then), and check it against the host name. With your
  own certificate for the console (Maintenance › Certificates), trust its CA;
- pass `Host` exactly as the browser sent it, port included;
- add the address it saw to `X-Forwarded-For`;
- not buffer `/api/v1/agents/events` (live agent presence, server-sent
  events);
- accept uploads up to 11 MB (profile pictures).

The console sends HSTS itself.

### nginx

The platform is `openvibes-va.lab` (192.168.1.50), the console on port 443;
the proxy serves `openvibes.example.com`.

```nginx
server {
    listen 443 ssl;
    server_name openvibes.example.com;
    ssl_certificate     /etc/nginx/tls/openvibes.example.com.crt;
    ssl_certificate_key /etc/nginx/tls/openvibes.example.com.key;
    client_max_body_size 11m;

    location / {
        proxy_pass https://192.168.1.50:443;
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_ssl_protocols TLSv1.3;
        proxy_ssl_verify on;
        proxy_ssl_trusted_certificate /etc/nginx/openvibes-console-chain.pem;
        proxy_ssl_name openvibes-va.lab;
        proxy_buffering off;
    }
}
```

On the platform: Proxy address is the nginx host's address, Public name
`openvibes.example.com`.
