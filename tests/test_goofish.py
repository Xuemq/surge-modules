"""Exact, bounded Goofish adapter tests; synthetic tests, not device validation."""
import json
from pathlib import Path
import subprocess
import unittest

from surge_merge.core import Invalid, parse_module, params
from surge_merge.goofish import apply_goofish

ROOT = Path(__file__).resolve().parents[1]
PATTERN = r'^https:\/\/acs\.m\.goofish\.com\/gw\/mtop\.taobao\.idle\.item\.recommend\.list\/'
JQ = "http-response-jq " + PATTERN + " '.data.cardList = []'"
SCRIPT_URL = 'https://raw.githubusercontent.com/Xuemq/surge-modules/main/scripts/goofish-recommend.js'


class GoofishAdapter(unittest.TestCase):
    def setUp(self):
        self.text = ('#!name=Fixture\n[General]\nforce-http-engine-hosts = %APPEND% example.net\n'
                     '[Script]\nExisting = type=http-response, pattern=^https://example.net/, script-path=https://example.net/s.js\n'
                     '[Body Rewrite]\n' + JQ + '\n'
                     "http-response-jq ^https://other.net/ '.data = []'\n"
                     '[MITM]\nhostname = %APPEND% acs.m.goofish.com\n')

    def test_exact_conversion_preserves_scope_and_other_entries(self):
        result, audit = apply_goofish(self.text)
        before = parse_module(self.text.encode(), 'before')
        after = parse_module(result.encode(), 'after')
        generated = [e for e in after.entries if SCRIPT_URL in e.raw]
        self.assertEqual(len(generated), 1)
        entry = generated[0]
        self.assertEqual(entry.section, 'Script')
        arguments = params(entry.raw.partition('=')[2])
        self.assertEqual(arguments['pattern'], PATTERN)
        self.assertEqual(arguments['type'], 'http-response')
        self.assertEqual(arguments['requires-body'], 'true')
        self.assertEqual(arguments['max-size'], '2097152')
        self.assertEqual(arguments['script-path'], SCRIPT_URL)
        self.assertNotIn(JQ, result)
        self.assertEqual([(e.section, e.raw) for e in before.entries if e.raw != JQ],
                         [(e.section, e.raw) for e in after.entries if e != entry])
        self.assertEqual(before.metadata, after.metadata)
        self.assertIsInstance(audit, dict)

    def test_missing_anchor_fails_closed(self):
        with self.assertRaises(Invalid):
            apply_goofish(self.text.replace(JQ, ''))

    def test_duplicate_anchor_fails_closed(self):
        with self.assertRaises(Invalid):
            apply_goofish(self.text.replace(JQ, JQ + '\n' + JQ))

    def test_changed_anchor_fails_closed(self):
        with self.assertRaises(Invalid):
            apply_goofish(self.text.replace('.data.cardList = []', '.data.cardList = null'))

    def test_same_rule_in_wrong_section_fails_closed(self):
        with self.assertRaises(Invalid):
            apply_goofish(self.text.replace('[Body Rewrite]', '[Header Rewrite]'))

    def test_existing_generated_label_fails_closed(self):
        result, _ = apply_goofish(self.text)
        entry = next(e for e in parse_module(result.encode(), 'after').entries if SCRIPT_URL in e.raw)
        with self.assertRaises(Invalid):
            apply_goofish(self.text.replace('[Script]', '[Script]\n' + entry.raw))


class GoofishScript(unittest.TestCase):
    """Execute the actual shipped JavaScript in a clean mocked Surge context."""
    def run_script(self, body):
        harness = r'''
const fs = require('fs');
const vm = require('vm');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
let results = [];
const context = { $response: { body: input.body }, $done: result => results.push(result) };
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), context, {timeout: 1000});
if (results.length !== 1) throw new Error('Expected exactly one $done call: '+results.length);
process.stdout.write(JSON.stringify(results[0]));
'''
        completed = subprocess.run(['node', '-e', harness, str(ROOT / 'scripts/goofish-recommend.js')],
                                   input=json.dumps({'body': body}), text=True, capture_output=True, check=True)
        return json.loads(completed.stdout)

    def test_response_larger_than_original_one_mib_limit(self):
        payload = {'data': {'cardList': [{'id': 'remove'}], 'keep': 'x' * 1056796}, 'ret': ['SUCCESS']}
        body = json.dumps(payload)
        self.assertGreater(len(body.encode()), 1048576)
        self.assertLess(len(body.encode()), 2097152)
        output = json.loads(self.run_script(body)['body'])
        payload['data']['cardList'] = []
        self.assertEqual(output, payload)

    def test_preserves_unrelated_fields_and_unicode(self):
        payload = {'data': {'cardList': [1, 2], 'other': {'title': '闲鱼'}}, 'trace': 123, 'ok': True}
        output = json.loads(self.run_script(json.dumps(payload))['body'])
        payload['data']['cardList'] = []
        self.assertEqual(output, payload)

    def test_object_without_card_list_matches_previous_assignment(self):
        self.assertEqual(json.loads(self.run_script('{"data":{"keep":1}}')['body']),
                         {'data': {'keep': 1, 'cardList': []}})

    def test_malformed_json_passes_through(self):
        for body in ['', '{', '<html>unavailable</html>', '{"data": NaN}']:
            with self.subTest(body=body):
                self.assertEqual(self.run_script(body), {})

    def test_missing_or_nonobject_data_passes_through(self):
        for value in [None, [], 'plain', 42, {}, {'data': None}, {'data': []}, {'data': 'text'}, {'data': 3}]:
            with self.subTest(value=value):
                self.assertEqual(self.run_script(json.dumps(value)), {})

    def test_undefined_body_passes_through(self):
        self.assertEqual(self.run_script(None), {})


if __name__ == '__main__':
    unittest.main()

class PublishedGoofish(unittest.TestCase):
    def test_both_public_subscriptions_use_the_bounded_script(self):
        from pathlib import Path
        from surge_merge.goofish import SCRIPT, ORIGINAL
        root = Path(__file__).resolve().parents[1]
        for name in ('fmz200', 'merged'):
            text = (root / ('modules/' + name + '.optimized.sgmodule')).read_text()
            self.assertEqual(text.count(SCRIPT), 1)
            self.assertNotIn(ORIGINAL, text)

    def test_loopback_stays_separate_and_exact(self):
        from pathlib import Path
        root = Path(__file__).resolve().parents[1]
        expected = '''#!name=Local Device Loopback
#!desc=Reflect 10.7.0.1 back to this device for on-device developer tools.
[General]
ipv6-vif = auto // 本地网络支持有效 IPv6 时配置 IPv6 地址；不保证关闭蜂窝后隧道持续运行
tun-included-routes = %INSERT% 10.7.0.1/32

[IP Rewrite]
10.7.0.1 = reflect
'''
        self.assertEqual((root / 'modules/local-device-loopback.sgmodule').read_text(), expected)
        for name in ('fmz200', 'merged'):
            self.assertNotIn('10.7.0.1 = reflect', (root / ('modules/' + name + '.optimized.sgmodule')).read_text())
