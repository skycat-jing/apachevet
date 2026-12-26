# apachevet

Static review of Apache httpd configuration files. It reads the text without
starting a server and points at what leaves the web server open: an open
forward proxy (`ProxyRequests On`), `Require all granted` on the document root
or on `.ht*` files, `server-status` reachable from anywhere, directory
listing, `AllowOverride All`, old TLS protocols and weak ciphers, TRACE and a
few more.

Standard library only.

## What it looks for

| Rule id | Severity | Meaning |
| --- | --- | --- |
| `proxy-requests-on` | high | `ProxyRequests On` makes httpd an open forward proxy. |
| `root-open` | high | `Require all granted` in a block for `/`, `.*` or a root regex. |
| `status-handler-public` | high | A `server-status` / `server-info` handler with no `Require` or with `Require all granted`. |
| `htaccess-public` | high | The `.ht*` block grants access to `.htaccess` / `.htpasswd`. |
| `allowoverride-all` | medium | `AllowOverride All`. |
| `autoindex` | medium | `Options Indexes` (added, not removed with `-Indexes`). |
| `options-includes` | medium | `Options Includes` or `IncludesNOEXEC`. |
| `exec-cgi` | medium | `Options ExecCGI` or `AddHandler cgi-script`. |
| `script-alias` | medium | `ScriptAlias` / `ScriptAliasMatch`. |
| `userdir-enabled` | medium | `UserDir` is not `disabled`. |
| `ssl-protocol-old` | medium | `SSLProtocol` adds `all`, SSLv2/3, TLSv1 or TLSv1.1 (an argument starting with `-` is an exclusion and is not reported). |
| `ssl-cipher-weak` | medium | `SSLCipherSuite` allows `ALL`, `LOW`, `EXPORT`, `NULL`, `RC4`, `3DES`, `DES`, `MD5`, `aNULL`, `eNULL` and similar. `!MD5` exclusions are fine. |
| `ssl-insecure-renegotiation` | medium | `SSLInsecureRenegotiation on`. |
| `trace-enabled` | medium | `TraceEnable On`. |
| `satisfy-any` | medium | `Satisfy any`. |
| `legacy-allow-all` | medium | `Allow from all` (mod_access_compat). |
| `cors-wildcard` | medium | `Header ... Access-Control-Allow-Origin "*"`. |
| `server-tokens-full` | low | `ServerTokens` other than `Prod`. |
| `server-signature-on` | low | `ServerSignature On`. |
| `errorlog-devnull` | low | `ErrorLog /dev/null`. |
| `hostname-lookups-on` | low | `HostnameLookups On`. |

## Install

```console
$ pip install .
```

or run it straight from the source tree:

```console
$ PYTHONPATH=src python3 -m apachevet --help
```

## Usage

```console
$ apachevet /etc/apache2/apache2.conf
$ apachevet /etc/apache2/sites-enabled/example.conf
$ apachevet examples/
$ apachevet httpd.conf --format json
$ apachevet httpd.conf --fail-on medium
```

Files are classified by name: `*.conf`, `httpd*` and `.htaccess` are read. A
directory is scanned for those names.

Options:

- `--format text|json` - default `text`.
- `--fail-on low|medium|high|never` - lowest severity that makes the exit code 1.
  Default `high`.
- `--list-rules` - print every rule id with its severity and exit.

Exit codes: `0` clean or below threshold, `1` a finding at or above the
threshold, `2` no readable file or a configuration line that could not be
parsed.

## Example

`examples/httpd.conf`:

```apache
# httpd.conf example with the usual problems
ServerTokens Full
ServerSignature On
TraceEnable On
HostnameLookups On
ErrorLog /dev/null
ProxyRequests On

<Directory "/var/www/html">
    Options Indexes FollowSymLinks Includes ExecCGI
    AllowOverride All
    Require all granted
</Directory>

<Files ".ht*">
    Require all granted
</Files>

<Location "/server-status">
    SetHandler server-status
    Require all granted
</Location>

<VirtualHost *:443>
    SSLEngine on
    SSLProtocol all -SSLv3
    SSLCipherSuite ALL:!aNULL:RC4:3DES
    SSLInsecureRenegotiation on
    Header always set Access-Control-Allow-Origin "*"
</VirtualHost>
```

```console
$ PYTHONPATH=src python3 -m apachevet examples/httpd.conf examples/clean_httpd.conf --fail-on never
```

```
HIGH httpd.conf:7                 proxy-requests-on
       ProxyRequests On turns httpd into an open forward proxy anyone can relay traffic through
HIGH httpd.conf:16                htaccess-public
       the .ht* block grants access to .htaccess and .htpasswd files
       subject: Files .ht*
HIGH httpd.conf:20                status-handler-public
       the server-status handler is reachable without Require local or an IP allowlist
       subject: Location /server-status
MED  httpd.conf:4                 trace-enabled
       TraceEnable on answers the TRACE method (cross-site tracing); set it Off
MED  httpd.conf:10                autoindex
       Options Indexes lists directory contents when there is no index file
       subject: Directory /var/www/html
MED  httpd.conf:10                exec-cgi
       Options ExecCGI lets this directory run CGI programs
       subject: Directory /var/www/html
MED  httpd.conf:10                options-includes
       Options Includes enables server-side includes; IncludesNOEXEC still runs SSI directives
       subject: Directory /var/www/html
MED  httpd.conf:11                allowoverride-all
       AllowOverride All lets every .htaccess file override the server configuration
       subject: Directory /var/www/html
MED  httpd.conf:26                ssl-protocol-old
       SSLProtocol all allows an obsolete TLS version; use SSLProtocol -all +TLSv1.2 +TLSv1.3
       subject: VirtualHost *:443
MED  httpd.conf:27                ssl-cipher-weak
       SSLCipherSuite allows weak ciphers: 3DES, ALL, RC4
       subject: VirtualHost *:443
MED  httpd.conf:28                ssl-insecure-renegotiation
       SSLInsecureRenegotiation on allows an attacker to inject data into a TLS session
       subject: VirtualHost *:443
MED  httpd.conf:29                cors-wildcard
       Access-Control-Allow-Origin * lets any site read the response
       subject: VirtualHost *:443
LOW  httpd.conf:2                 server-tokens-full
       ServerTokens Full puts the version (and OS) in the Server header; use ServerTokens Prod
LOW  httpd.conf:3                 server-signature-on
       ServerSignature On adds the server version to error pages; set it Off
LOW  httpd.conf:5                 hostname-lookups-on
       HostnameLookups On does a reverse DNS lookup for every request; keep it Off
LOW  httpd.conf:6                 errorlog-devnull
       ErrorLog /dev/null discards every error message

summary: 3 high, 9 medium, 4 low in 2 file(s)
```

`examples/clean_httpd.conf` produces:

```console
$ PYTHONPATH=src python3 -m apachevet examples/clean_httpd.conf
apachevet: no findings in 1 file(s)
```

## Notes

- `<Directory>`, `<Location>`, `<Files>` and `<VirtualHost>` blocks are tracked
  as a path; block-scoped rules (`root-open`, `htaccess-public`,
  `status-handler-public`) look at the `Require` lines inside the block.
- A directive line ending in `\` continues on the next line.
- `#` starts a comment outside quotes. Quoted arguments keep their spaces.
- No connection is opened; only the text of the files is inspected.

## Tests

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```
