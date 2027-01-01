# Block rules (optional)

`vorwatch block` makes a rule for one route and one kind of attack, to gain time until the code is fixed.

- Off by default. Without `VORWATCH_BLOCK=true` it only prints rules. Nothing in Vorwatch runs it for you.
- **A block is a stopgap.** The finding stays open until the code is fixed.
- nginx, Apache httpd 2.4 and Caddy 2: Vorwatch can put the rule in and take it out. fail2ban, Cloudflare and ModSecurity: the text
  is printed, and you use it yourself. The ModSecurity rule has not been tried on a server.
- Putting rules into nginx, Apache 2.4 and Caddy 2 (log-only, block, undo) passed on real servers in a temporary container on 2027-01-01, not on a production server. The printed Apache 2.4
  and Caddy 2 rules were tried in temporary Docker containers with made-up requests (2026-12-31); the end date in the Caddy blocking
  rule was not part of that. `sudo bash tests/live-block.sh` checks your own test server.
- Tested in a private nginx 1.24 with made-up requests, never on a live server. fail2ban 1.0.2 read and matched the printed
  filter and jail with made-up requests (its ban action was a stand-in); Cloudflare has not read its rules.

## Print a rule

```
vorwatch block --finding /srv/app/views.py:12              route and shape of a code finding
vorwatch block --route '/shop/item/{any}' --shape sql --method GET
vorwatch block --route '/shop/item/{any}' --shape sql --for cloudflare
```

**The printed nginx rule blocks at once**: matching requests get 403 as soon as nginx reloads with it. The fail2ban, ModSecurity,
Apache httpd and Caddy rules are log-only as written. The Cloudflare text is only a matching expression: the action you choose decides.
For log-only in nginx use `vorwatch block apply` (below).

In a route, `{any}` is one part, `{number}` is digits and `{rest}` is everything below. Shapes: `traversal`, `sql`, `command`,
`script`, `template`, `code`, `ssrf`, `redirect`, `nosql`, `ldap`, `xpath`, `object`, `xml`.

## Headers and Apache

`--in` says where the rule looks: the address (default), `user-agent`, `referer`, `x-forwarded-for`, `cookie`, `header:NAME` or `body`.
A header rule in nginx has the same log-only step, end date and undo. Its log-only count needs the header in the web log (combined logs
hold Referer and User-Agent, Caddy JSON logs all headers); otherwise `enforce` refuses. A body rule is printed for ModSecurity only.

`--for apache` prints mod_rewrite lines for the `<VirtualHost>`: log-only as written, with an end date; to undo, delete them and reload.
To block, use the `[F,E=...]` line given in its last comments, so that refused requests are still logged.
Give the virtual host a `CustomLog` of its own for normal requests before you add them, or those stop going to the server-wide log.

## Use it in nginx

Once, add two lines to your nginx configuration. Vorwatch never edits your own files:

```
http   { include /etc/nginx/vorwatch/http-*.conf; ... }
server { include /etc/nginx/vorwatch/server-*.conf; ... }      # the site, before its locations
```

Then, with `VORWATCH_BLOCK=true` in `vorwatch.conf`:

1. `sudo vorwatch block apply --route ... --shape ... --yes` starts log-only mode. nginx is not changed: the rule is tried on your access
   logs (`VORWATCH_HIT_LOGS`, else the usual places).
2. `sudo vorwatch block list` says how many requests it would have blocked, and how many of those got a normal answer.
3. After 24 hours, `sudo vorwatch block enforce ID --yes` answers such requests with 403. It stops when the logs cannot be read, when a log named is no web log (a folder, a pipe, another kind of file),
   and when the usual places hold only logs nobody writes to any more (name the live one with `--log FILE`). It runs `nginx -t` before and after
   it writes the two files, and takes them out again when nginx refuses them or cannot reload.
4. `sudo vorwatch block undo ID` (or `all`) takes a rule out and reloads nginx.

Leave out `--yes` in steps 1 and 3 to see the exact rule first. A rule stops by itself after `--days` (default 7, at most 30, counted again from
`enforce`), also when Vorwatch is gone. Its files stay until you run `undo`.

## Use it in Apache or Caddy

Add `--for apache` or `--for caddy` to `apply`; `list`, `enforce` and `undo` are the same. Once, add one line:

```
<VirtualHost>  IncludeOptional /etc/apache2/vorwatch/apache-*.conf     # needs mod_rewrite; /etc/httpd/... where that is used
shop.example { import /etc/caddy/vorwatch/caddy-*.conf }
```

`enforce` writes one file, runs `apachectl -t` or `caddy validate`, checks that the server reads the file (`DUMP_INCLUDES` or
`caddy adapt`), and reloads (`graceful` or `caddy reload`). If a step fails, the file is removed again.

- Apache: put the line before your own rewrite rules, and inside each `<VirtualHost>` of the site, also the HTTPS one. Outside a
  virtual host the file is read but does not reach the sites. Apache is not reloaded when it is not seen running.
- Caddy: if the site uses `handle`, `reverse_proxy`, `file_server` or the like outside `route { }`, Caddy runs some of these first.
  `enforce` then refuses: put the site's directives in `route { }`, with the `import` line first. Caddy needs its admin address on to
  reload. Set `VORWATCH_CADDYFILE` if your file is elsewhere.
- Log-only counts need the access log in the combined, common or Caddy JSON format.

## Who is never blocked

This machine, the addresses now signed in over SSH, `--allow`, `VORWATCH_BLOCK_ALLOW` and your trusted ranges (`VORWATCH_TRUSTED_CIDRS`).
If your own address cannot be told, `enforce` stops until you give `--allow ADDRESS` or `--allow none`. A value in `VORWATCH_BLOCK_ALLOW` that is not an address, or is too wide, stops `enforce` too. Ranges wider than /8 (IPv6: /16) are not used.
Requests are refused one by one; no address is banned. The printed fail2ban jail does ban addresses, and starts with banning off.

## Limits

- A rule checks one place: the request line, or one header with `--in`. nginx cannot check a request body.
- The patterns are narrower than those of `vorwatch hits`, to spare real users. Some attacks get through, and an ordinary request can still fit: look at `list` first.
- Behind a proxy on the same machine every request comes from a trusted address, so nothing is blocked. Set nginx's `real_ip_header` first.
- Log-only mode needs the combined, common or Caddy log format. It cannot see requests your log leaves out.
- `include` the server file before any `rewrite` or `return` in the same server block, or those answer first.
- A reload also puts in force other changes you saved in the nginx configuration.
- A more specific route next to the one you name, such as `/item/new` next to `/item/{any}`, is covered by the same rule.
- Cloudflare looks for fixed words, not patterns, so it catches less. It has no end date and no undo here.
- Uninstalling Vorwatch leaves the rules in the web server until their end date. Run `undo all` first.
