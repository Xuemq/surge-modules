"""Fail-closed, exact host exclusions without changing unrelated settings."""
from copy import deepcopy
import unittest

from surge_merge.core import Invalid, digest
from surge_merge.host_scope import exclude_reviewed_hosts


class ReviewedHostExclusion(unittest.TestCase):
    def setUp(self):
        self.before = 'hostname = %APPEND% a.test, b.test, c.test'
        self.after = 'hostname = %APPEND% a.test, c.test'
        self.lines = ['#!name=Test', '[General]', 'force-http-engine-hosts = %APPEND% b.test',
                      '[Rule]', 'DOMAIN,b.test,REJECT', '[MITM]', '# hostname = %APPEND% ignored.test',
                      self.before, 'skip-server-cert-verify = false', '']
        self.policy = {'input_sha256': digest(self.before), 'excluded_hosts': ['b.test'],
                       'output_sha256': digest(self.after), 'reason': 'Reviewed exact exclusion.'}

    def apply(self, lines=None, policy=None):
        report = {'changes': []}
        result = exclude_reviewed_hosts(self.lines[:] if lines is None else lines,
                                        self.policy if policy is None else policy, report)
        return result, report

    def test_exact_exclusion_preserves_order_and_other_sections(self):
        result, report = self.apply()
        self.assertEqual(result, [self.after if line == self.before else line for line in self.lines])
        self.assertEqual(len(report['changes']), 1)
        self.assertEqual(report['changes'][0]['kind'], 'reviewed-host-exclusion')
        self.assertEqual(self.policy['excluded_hosts'], ['b.test'])

    def test_none_policy_is_noop(self):
        report = {'changes': []}
        self.assertEqual(exclude_reviewed_hosts(self.lines[:], None, report), self.lines)
        self.assertEqual(report, {'changes': []})

    def test_upstream_host_addition_fails_closed(self):
        with self.assertRaises(Invalid):
            self.apply([line.replace(self.before, self.before + ', new.test') for line in self.lines])

    def test_upstream_host_reordering_fails_closed(self):
        with self.assertRaises(Invalid):
            self.apply([line.replace(self.before, 'hostname = %APPEND% c.test, b.test, a.test') for line in self.lines])

    def test_input_hash_mismatch_rejected(self):
        policy = deepcopy(self.policy); policy['input_sha256'] = '0' * 64
        with self.assertRaises(Invalid): self.apply(policy=policy)

    def test_output_hash_mismatch_rejected(self):
        policy = deepcopy(self.policy); policy['output_sha256'] = '0' * 64
        with self.assertRaises(Invalid): self.apply(policy=policy)

    def test_duplicate_active_hostname_lines_rejected(self):
        with self.assertRaises(Invalid): self.apply(self.lines + [self.before])

    def test_different_second_active_hostname_line_rejected(self):
        with self.assertRaises(Invalid): self.apply(self.lines + ['hostname = %APPEND% other.test'])

    def test_missing_hostname_line_rejected(self):
        with self.assertRaises(Invalid): self.apply([line for line in self.lines if line != self.before])

    def test_hostname_in_wrong_section_rejected(self):
        with self.assertRaises(Invalid): self.apply([line.replace('[MITM]', '[General]') for line in self.lines])

    def test_missing_excluded_host_rejected(self):
        policy = deepcopy(self.policy); policy['excluded_hosts'] = ['missing.test']
        with self.assertRaises(Invalid): self.apply(policy=policy)

    def test_duplicate_excluded_host_rejected(self):
        policy = deepcopy(self.policy); policy['excluded_hosts'] = ['b.test', 'b.test']
        with self.assertRaises(Invalid): self.apply(policy=policy)

    def test_empty_exclusions_rejected(self):
        policy = deepcopy(self.policy); policy['excluded_hosts'] = []
        with self.assertRaises(Invalid): self.apply(policy=policy)

    def test_nonstring_exclusions_rejected(self):
        for excluded in [[None], [1], [''], 'b.test']:
            policy = deepcopy(self.policy); policy['excluded_hosts'] = excluded
            with self.subTest(excluded=excluded), self.assertRaises(Invalid): self.apply(policy=policy)

    def test_removing_all_hosts_rejected(self):
        policy = deepcopy(self.policy); policy['excluded_hosts'] = ['a.test', 'b.test', 'c.test']
        policy['output_sha256'] = digest('hostname = %APPEND% ')
        with self.assertRaises(Invalid): self.apply(policy=policy)

    def test_schema_extra_key_rejected(self):
        policy = deepcopy(self.policy); policy['allow_new_hosts'] = True
        with self.assertRaises(Invalid): self.apply(policy=policy)

    def test_schema_missing_key_rejected(self):
        for key in self.policy:
            policy = deepcopy(self.policy); del policy[key]
            with self.subTest(key=key), self.assertRaises(Invalid): self.apply(policy=policy)

    def test_reason_required(self):
        for reason in ['', None, 5]:
            policy = deepcopy(self.policy); policy['reason'] = reason
            with self.subTest(reason=reason), self.assertRaises(Invalid): self.apply(policy=policy)

    def test_multiple_exclusions_preserve_survivor_sequence(self):
        before = 'hostname = %APPEND% a.test, b.test, c.test, d.test'
        after = 'hostname = %APPEND% a.test, c.test'
        policy = dict(self.policy, input_sha256=digest(before), excluded_hosts=['d.test', 'b.test'], output_sha256=digest(after))
        result, _ = self.apply([line.replace(self.before, before) for line in self.lines], policy)
        self.assertIn(after, result)

    def test_negative_exclusion_cannot_be_removed_to_expand_scope(self):
        for host in ('-private.test', '!private.test'):
            before = 'hostname = %APPEND% a.test, ' + host
            policy = dict(self.policy, input_sha256=digest(before), excluded_hosts=[host], output_sha256=digest('hostname = %APPEND% a.test'))
            with self.subTest(host=host), self.assertRaises(Invalid):
                self.apply(['[MITM]', before], policy)


if __name__ == '__main__':
    unittest.main()
