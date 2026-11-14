"""Owner-approved exact Goofish jq-to-bounded-script migration (2026-11-14).

No generic cross-section replacement or security-setting bypass is exposed.
"""
from .core import Invalid, parse_module, digest

PATTERN = r'^https:\/\/acs\.m\.goofish\.com\/gw\/mtop\.taobao\.idle\.item\.recommend\.list\/'
ORIGINAL = "http-response-jq " + PATTERN + " '.data.cardList = []'"
LABEL = 'GoofishRecommendation2MiB'
SCRIPT = (LABEL + ' = type=http-response, pattern=' + PATTERN
          + ', script-path=https://raw.githubusercontent.com/Xuemq/surge-modules/main/scripts/goofish-recommend.js'
          + ', requires-body=true, max-size=2097152, timeout=10')


def apply_goofish(text):
    original = parse_module(text.encode(), 'goofish-before')
    matches = [e for e in original.entries if e.section == 'Body Rewrite' and e.raw == ORIGINAL]
    if len(matches) != 1:
        raise Invalid('Goofish exact Body Rewrite anchor missing changed or ambiguous')
    if any(e.section == 'Script' and (e.key == LABEL or PATTERN in e.raw) for e in original.entries):
        raise Invalid('Goofish script label or pattern already present')
    lines = text.splitlines()
    lines[matches[0].line - 1] = '# Exact Goofish recommendation handling moved to bounded response script.'
    # Append to the existing script section, preserving all existing relative order.
    headers = [i for i, line in enumerate(lines) if line.strip() == '[Script]']
    if len(headers) > 1:
        raise Invalid('ambiguous Script section')
    if headers:
        start = headers[0] + 1
        end = next((i for i in range(start, len(lines)) if lines[i].startswith('[') and lines[i].endswith(']')), len(lines))
        lines.insert(end, SCRIPT)
    else:
        lines += ['', '[Script]', SCRIPT]
    result = '\n'.join(lines) + '\n'
    final = parse_module(result.encode(), 'goofish-after')
    before = [(e.section, e.raw) for e in original.entries if e is not matches[0]]
    after = [(e.section, e.raw) for e in final.entries if not (e.section == 'Script' and e.raw == SCRIPT)]
    if before != after or original.metadata != final.metadata:
        raise Invalid('Goofish migration changed unrelated entries/order/metadata')
    return result, {'original_entry_id': matches[0].id, 'result_entry_id': digest('Script\0' + SCRIPT),
                    'max_size': 2097152, 'new_mitm_hosts': [], 'static_only': True}
