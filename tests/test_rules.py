import unittest

from scripts import build_rules as rules


class ValidationTests(unittest.TestCase):
    def test_domain_exact_and_suffix_are_kept_distinct(self):
        self.assertEqual(rules.parse_rules(b'# note\nFoo.Example\n+.Foo.Example # suffix\nfoo.example\n', 'domain'),
                         ['+.foo.example', 'foo.example'])

    def test_reject_foreign_formats_wildcards_public_suffix_and_html(self):
        for bad in (b'*.example.org', b'DOMAIN-SUFFIX,example.org', b'+.com', b'<html>', b'a..ru', b'-a.ir'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                rules.parse_rules(bad, 'domain')

    def test_reject_bad_or_overbroad_cidrs(self):
        for bad in (b'10.0.1.1', b'10.0.1.1/24', b'0.0.0.0/0', b'::/0', b'2000::/3'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                rules.parse_rules(bad, 'ipcidr', country=True)

    def test_address_coverage_accounts_for_cidr_merging(self):
        self.assertEqual(rules.address_coverage(['10.0.0.0/25', '10.0.0.128/25', 'fc00::/7']),
                         rules.address_coverage(['10.0.0.0/24', 'fc00::/7']))

    def test_baseline_drop_and_first_build_floor(self):
        rules.check_size('control', range(65), 50, 100)
        with self.assertRaises(ValueError):
            rules.check_size('truncated', range(64), 50, 100)
        with self.assertRaises(ValueError):
            rules.check_size('first build', range(50), 51)

    def test_profiles_only_reference_selected_country_and_default_to_vpn(self):
        for country in rules.COUNTRIES:
            paths = rules.profile(country)
            providers = {path: {'behavior': 'ipcidr' if path.endswith('-ip.mrs') else 'domain'}
                         for _, path, _, _ in paths}
            sample = rules.render_profile(country, providers).decode()
            block = sample.split('rules:\n')[1].splitlines()
            self.assertEqual(block, [
                '  - RULE-SET,trashvpn-vpn-domain,VPN',
                '  - RULE-SET,trashvpn-lan-domain,DIRECT',
                '  - RULE-SET,trashvpn-lan-ip,DIRECT,no-resolve',
                f'  - RULE-SET,trashvpn-{country}-domain,DIRECT',
                f'  - RULE-SET,trashvpn-{country}-ip,DIRECT,no-resolve',
                '  - MATCH,VPN',
            ])
            for other in set(rules.COUNTRIES) - {country}:
                self.assertNotIn(f'/{other}/local-domain.mrs', sample)


if __name__ == '__main__':
    unittest.main()
