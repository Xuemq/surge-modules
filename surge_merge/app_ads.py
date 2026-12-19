"""Narrow native app-ad rules; no upstream script or module imported."""
import re

from .core import Invalid, host_list, parse_module

NETEASE = (
    r'^https://interface[0-9]?\.music\.163\.com/(?:e?api)/content/activity/music/jar/template/list(?:\?|$)',
    ('https://interface.music.163.com/api/content/activity/music/jar/template/list',
     'https://interface3.music.163.com/eapi/content/activity/music/jar/template/list?sample=1'),
)
CAIYUN = (
    r'^https://ad\.cyapi\.cn/v[0-9]+(?:/|\?|$)',
    ('https://ad.cyapi.cn/v1', 'https://ad.cyapi.cn/v12/placement?sample=1'),
)
REVIEWED = {'netease-promotion': NETEASE, 'caiyun-ad-api': CAIYUN}


def apply_app_ads(text, selection=None):
    if selection is None:
        return text, None
    if (not isinstance(selection, list) or not selection
            or not all(isinstance(k, str) and k in REVIEWED for k in selection)
            or selection != [k for k in REVIEWED if k in selection]):
        raise Invalid('app ad supplements must use exact reviewed selections in order')
    before = parse_module(text.encode(), 'app-ads-input')
    host_entries = [e for e in before.entries if e.section == 'MITM']
    if len(host_entries) != 1:
        raise Invalid('app ad supplement requires a single MITM entry')
    host_entry = host_entries[0]
    _, hosts = host_list(host_entry.raw.partition('=')[2].strip())
    if 'netease-promotion' in selection and ('interface*.music.163.com' not in hosts
            or any(h.startswith(('-', '!')) and 'music.163.com' in h for h in hosts)):
        raise Invalid('reviewed NetEase host scope is not retained')
    extra = []
    if 'caiyun-ad-api' in selection:
        if any(re.fullmatch(''.join('.*' if c == '*' else '.' if c == '?' else re.escape(c)
                                  for c in h.lstrip('-!')), 'ad.cyapi.cn') for h in hosts):
            raise Invalid('reviewed Caiyun host scope is not an exact new host')
        extra = ['ad.cyapi.cn']
    lines = text.splitlines()
    replacements = lines[:]
    if extra:
        replacements[host_entry.line - 1] = host_entry.raw + ', ' + extra[0]
    map_heading = [i for i, line in enumerate(lines) if line.strip() == '[Map Local]']
    if len(map_heading) != 1:
        raise Invalid('app ad supplement requires a single Map Local section')
    new_rows = []
    for key in selection:
        pattern, witnesses = REVIEWED[key]
        for url in witnesses:
            if re.search(pattern, url) is None:
                raise Invalid('app ad supplement witness misses its own pattern')
            for entry in before.entries:
                if not entry.pattern:
                    continue
                try:
                    overlap = re.search(entry.pattern, url)
                except re.error:
                    # Existing non-Python regexes are outside the finite witness check.
                    continue
                if overlap:
                    raise Invalid('app ad supplement overlaps a reviewed rule')
        new_rows.append(pattern + ' data-type=text data=" " status-code=200')
    at = map_heading[0]+1
    replacements[at:at] = ['', '# Native app promotion blocks', *new_rows, '']
    output = '\n'.join(replacements)+'\n'
    after = parse_module(output.encode(), 'app-ads-output')
    introduced = {('Map Local', row) for row in new_rows}
    removed_new = [(e.section, e.raw) for e in after.entries
                   if (e.section, e.raw) not in introduced]
    expected = [(e.section, e.raw + ', ' + extra[0] if extra and e.id == host_entry.id else e.raw)
                for e in before.entries]
    if removed_new != expected or len(after.entries) != len(before.entries) + len(new_rows):
        raise Invalid('app ad supplement changed unrelated behavior')
    return output, {'selected': selection, 'added_hosts': extra, 'static_only': True}
