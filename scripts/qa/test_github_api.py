import sys
from pathlib import Path
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'release'))
import github_api


class GithubApiTests(unittest.TestCase):
    def test_untrusted_addresses_are_rejected_before_network(self):
        urls = [
            'http://api.github.com/repos/example/project',
            'file://api.github.com/path',
            'https://api.github.com.example.org/path',
            'https://example.org/path',
            'https://user:pass@api.github.com/path',
            'https://api.github.com:8443/path',
        ]
        with patch.object(github_api.urllib.request, 'build_opener') as build:
            for url in urls:
                with self.subTest(url=url), self.assertRaises(RuntimeError):
                    github_api.api('fixture', 'GET', url)
            build.assert_not_called()

    def test_allowed_hosts_send_request_through_restricted_opener(self):
        for host in ['api.github.com', 'uploads.github.com']:
            with self.subTest(host=host):
                opener = MagicMock()
                opener.open.return_value.__enter__.return_value.read.return_value = b'{"ok":true}'
                with patch.object(github_api.urllib.request, 'build_opener', return_value=opener) as build:
                    self.assertEqual(github_api.api('fixture', 'GET', 'https://' + host + '/path'), {'ok': True})
                self.assertIsInstance(build.call_args.args[0], github_api.RejectRedirects)
                self.assertEqual(opener.open.call_args.kwargs['timeout'], 60)

    def test_redirects_are_rejected_including_https_downgrade(self):
        handler = github_api.RejectRedirects()
        for url in ['https://example.org/', 'http://api.github.com/', 'https://api.github.com/other']:
            with self.subTest(url=url), self.assertRaises(RuntimeError):
                handler.redirect_request(None, None, 302, 'Found', {}, url)


if __name__ == '__main__':
    unittest.main()
