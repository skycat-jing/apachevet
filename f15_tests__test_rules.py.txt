import unittest

from apachevet.conf import ConfError, parse_conf, split_args
from apachevet.rules import analyse


class ConfParserTests(unittest.TestCase):
    def test_simple_directive(self):
        directives = parse_conf("ServerTokens Prod\n")
        self.assertEqual(directives[0].name, "servertokens")
        self.assertEqual(directives[0].args, ["Prod"])

    def test_comment_and_blank(self):
        directives = parse_conf("# comment\n\nServerTokens Prod\n")
        self.assertEqual(len(directives), 1)
        self.assertEqual(directives[0].line, 3)

    def test_trailing_comment_outside_quotes(self):
        directives = parse_conf("ServerTokens Full # for debugging\n")
        self.assertEqual(directives[0].args, ["Full"])

    def test_quoted_argument(self):
        directives = parse_conf('ErrorLog "/var/log/apache2/error log"\n')
        self.assertEqual(directives[0].args, ["/var/log/apache2/error log"])

    def test_unterminated_quote(self):
        with self.assertRaises(ConfError):
            parse_conf('ErrorLog "/var/log\n')

    def test_block_path(self):
        directives = parse_conf('<Directory "/var/www">\n    Options Indexes\n</Directory>\n')
        self.assertEqual(directives[0].blocks, ('Directory /var/www',))
        self.assertEqual(directives[0].args, ["Indexes"])

    def test_nested_blocks(self):
        text = '<VirtualHost *:443>\n  <Directory "/srv">\n    Require all granted\n  </Directory>\n</VirtualHost>\n'
        directives = parse_conf(text)
        self.assertEqual(len(directives[0].blocks), 2)
        self.assertTrue(directives[0].blocks[0].startswith("VirtualHost"))
        self.assertTrue(directives[0].blocks[1].startswith("Directory"))

    def test_unmatched_block_end(self):
        with self.assertRaises(ConfError):
            parse_conf("</Directory>\n")

    def test_line_continuation(self):
        directives = parse_conf("SSLProtocol -all \\\n  +TLSv1.2\n")
        self.assertEqual(directives[0].args, ["-all", "+TLSv1.2"])

    def test_split_args(self):
        self.assertEqual(split_args('a "b c" d'), ["a", "b c", "d"])


class RuleTests(unittest.TestCase):
    def rules(self, text):
        return {f.rule for f in analyse(text)}

    def test_proxy_requests(self):
        self.assertIn("proxy-requests-on", self.rules("ProxyRequests On\n"))
        self.assertNotIn("proxy-requests-on", self.rules("ProxyRequests Off\n"))

    def test_allowoverride(self):
        self.assertIn("allowoverride-all", self.rules("<Directory /var/www>\nAllowOverride All\n</Directory>\n"))
        self.assertNotIn("allowoverride-all", self.rules("<Directory /var/www>\nAllowOverride None\n</Directory>\n"))

    def test_options(self):
        found = self.rules("<Directory /var/www>\nOptions Indexes Includes ExecCGI\n</Directory>\n")
        self.assertTrue({"autoindex", "options-includes", "exec-cgi"} <= found)
        self.assertEqual(self.rules("<Directory /var/www>\nOptions -Indexes -Includes -ExecCGI +FollowSymLinks\n</Directory>\n"), set())

    def test_addhandler_cgi(self):
        self.assertIn("exec-cgi", self.rules("AddHandler cgi-script .cgi\n"))

    def test_script_alias(self):
        self.assertIn("script-alias", self.rules('ScriptAlias /cgi-bin/ "/usr/lib/cgi-bin/"\n'))

    def test_userdir(self):
        self.assertIn("userdir-enabled", self.rules("UserDir public_html\n"))
        self.assertNotIn("userdir-enabled", self.rules("UserDir disabled\n"))

    def test_ssl_protocol(self):
        self.assertIn("ssl-protocol-old", self.rules("SSLProtocol all -SSLv3\n"))
        self.assertIn("ssl-protocol-old", self.rules("SSLProtocol TLSv1\n"))
        self.assertNotIn("ssl-protocol-old", self.rules("SSLProtocol -all +TLSv1.2 +TLSv1.3\n"))

    def test_ssl_cipher(self):
        self.assertIn("ssl-cipher-weak", self.rules("SSLCipherSuite ALL:!aNULL:RC4\n"))
        self.assertIn("ssl-cipher-weak", self.rules("SSLCipherSuite ALL:!aNULL\n"))
        self.assertNotIn("ssl-cipher-weak", self.rules("SSLCipherSuite HIGH:!aNULL:!MD5:!3DES\n"))

    def test_ssl_renegotiation(self):
        self.assertIn("ssl-insecure-renegotiation", self.rules("SSLInsecureRenegotiation on\n"))

    def test_trace(self):
        self.assertIn("trace-enabled", self.rules("TraceEnable On\n"))
        self.assertNotIn("trace-enabled", self.rules("TraceEnable Off\n"))

    def test_satisfy_any(self):
        self.assertIn("satisfy-any", self.rules("<Directory /srv>\nSatisfy any\n</Directory>\n"))

    def test_legacy_allow_from_all(self):
        self.assertIn("legacy-allow-all", self.rules("<Directory /srv>\nOrder allow,deny\nAllow from all\n</Directory>\n"))

    def test_cors_wildcard(self):
        self.assertIn("cors-wildcard", self.rules('Header always set Access-Control-Allow-Origin "*"\n'))
        self.assertNotIn("cors-wildcard", self.rules('Header always set Access-Control-Allow-Origin "https://app.example.com"\n'))

    def test_server_tokens_and_signature(self):
        self.assertIn("server-tokens-full", self.rules("ServerTokens Full\n"))
        self.assertNotIn("server-tokens-full", self.rules("ServerTokens Prod\n"))
        self.assertIn("server-signature-on", self.rules("ServerSignature On\n"))

    def test_errorlog_devnull(self):
        self.assertIn("errorlog-devnull", self.rules("ErrorLog /dev/null\n"))
        self.assertNotIn("errorlog-devnull", self.rules("ErrorLog /var/log/apache2/error.log\n"))

    def test_hostname_lookups(self):
        self.assertIn("hostname-lookups-on", self.rules("HostnameLookups On\n"))

    def test_root_open(self):
        text = '<Directory "/">\nRequire all granted\n</Directory>\n'
        self.assertIn("root-open", self.rules(text))

    def test_root_denied(self):
        text = '<Directory "/">\nRequire all denied\n</Directory>\n'
        self.assertNotIn("root-open", self.rules(text))

    def test_subdirectory_open_is_not_root_open(self):
        text = '<Directory "/var/www/html">\nRequire all granted\n</Directory>\n'
        self.assertNotIn("root-open", self.rules(text))

    def test_htaccess_block(self):
        text = '<Files ".ht*">\nRequire all granted\n</Files>\n'
        self.assertIn("htaccess-public", self.rules(text))
        text = '<Files ".ht*">\nRequire all denied\n</Files>\n'
        self.assertNotIn("htaccess-public", self.rules(text))

    def test_server_status(self):
        open_text = '<Location "/server-status">\nSetHandler server-status\nRequire all granted\n</Location>\n'
        self.assertIn("status-handler-public", self.rules(open_text))
        local_text = '<Location "/server-status">\nSetHandler server-status\nRequire local\n</Location>\n'
        self.assertNotIn("status-handler-public", self.rules(local_text))


if __name__ == "__main__":
    unittest.main()
