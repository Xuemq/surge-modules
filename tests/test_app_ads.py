import re
import unittest

from surge_merge.app_ads import CAIYUN, NETEASE, apply_app_ads
from surge_merge.core import Invalid

BASE = ('#!name=fixture\n[Map Local]\n^https://other[.]test/a data-type=text data=" " status-code=200\n'
        '[General]\nforce-http-engine-hosts = example.test\n'
        '[MITM]\nhostname = %APPEND% interface*.music.163.com, rr*.googlevideo.com\n')


class AppAdsTests(unittest.TestCase):
    def test_disabled_and_existing_scope(self):
        self.assertEqual(apply_app_ads(BASE), (BASE, None))
        out, report = apply_app_ads(BASE, ['netease-promotion'])
        self.assertEqual(report['added_hosts'], [])
        self.assertIn(BASE.split('[MITM]')[1], out)

    def test_exact_two_rules_and_one_host(self):
        out, report = apply_app_ads(BASE, ['netease-promotion', 'caiyun-ad-api'])
        self.assertEqual(report['added_hosts'], ['ad.cyapi.cn'])
        self.assertIn('rr*.googlevideo.com, ad.cyapi.cn\n', out)
        self.assertIn('force-http-engine-hosts = example.test\n', out)
        self.assertNotIn('[Script]', out)

    def test_patterns_reject_near_matches(self):
        self.assertFalse(re.search(NETEASE[0], NETEASE[1][0]+'-extra'))
        self.assertFalse(re.search(CAIYUN[0], 'https://ad.cyapi.cn/v1profile/user'))
        self.assertFalse(re.search(CAIYUN[0], 'https://biz.cyapi.cn/v1/user'))
        self.assertFalse(re.search(CAIYUN[0], 'http://ad.cyapi.cn/v1/placement'))

    def test_unknown_selection_scope_drift_and_overlap_fail_closed(self):
        for policy in (['unknown'], ['netease-promotion']*2, ['caiyun-ad-api','netease-promotion']):
            with self.assertRaises(Invalid):
                apply_app_ads(BASE, policy)
        with self.assertRaises(Invalid):
            apply_app_ads(BASE.replace('interface*.music.163.com','other.test'), ['netease-promotion'])
        with self.assertRaises(Invalid):
            apply_app_ads(BASE.replace('rr*.googlevideo.com','*.cyapi.cn'), ['caiyun-ad-api'])
        with self.assertRaises(Invalid):
            apply_app_ads(BASE.replace('other[.]test/a','ad[.]cyapi[.]cn/v'), ['caiyun-ad-api'])
