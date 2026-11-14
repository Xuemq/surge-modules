"""Exact, source-bound exclusion of unapproved MITM additions.

This operation can only delete listed host tokens; it cannot add or widen them.
Any upstream hostname drift remains a hard error.
"""
from .core import Invalid, digest, host_list


def exclude_reviewed_hosts(lines, policy, report):
    if policy is None:
        return lines
    if not isinstance(policy, dict) or set(policy) != {'input_sha256', 'excluded_hosts', 'output_sha256', 'reason'}:
        raise Invalid('invalid reviewed host exclusion')
    excluded = policy['excluded_hosts']
    if (not isinstance(excluded, list) or not excluded or
        any(not isinstance(h, str) or not h or h.strip() != h or h.startswith(('-', '!')) for h in excluded) or
        len(set(excluded)) != len(excluded) or not isinstance(policy['reason'], str) or not policy['reason'].strip()):
        raise Invalid('invalid excluded hostname list')
    rows = []; section = None
    for n, line in enumerate(lines):
        raw = line.strip()
        if raw.startswith('[') and raw.endswith(']'):
            section = raw[1:-1]
        elif section == 'MITM' and raw.partition('=')[0].strip() == 'hostname':
            rows.append((n, raw))
    if len(rows) != 1 or digest(rows[0][1]) != policy['input_sha256']:
        raise Invalid('reviewed host exclusion anchor changed or ambiguous')
    n, raw = rows[0]
    mode, hosts = host_list(raw.partition('=')[2].strip())
    if len(hosts) != len(set(hosts)) or not set(excluded) <= set(hosts):
        raise Invalid('excluded hostname missing or ambiguous')
    retained = [h for h in hosts if h not in excluded]
    if not retained:
        raise Invalid('host exclusion cannot empty hostname scope')
    replacement = 'hostname = ' + (f'%{mode}% ' if mode != 'replace' else '') + ', '.join(retained)
    if digest(replacement) != policy['output_sha256']:
        raise Invalid('reviewed host exclusion output drift')
    out = list(lines); out[n] = replacement
    report['changes'].append({'kind': 'reviewed-host-exclusion', **policy})
    return out
