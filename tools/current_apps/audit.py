"""Reference-only upstream monitoring. No module content is written or published."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

MAX_BYTES = 8 * 1024 * 1024
ROOT = Path(__file__).resolve().parent
# Explicit verified public file paths; do not widen the existing project's download allowlist.
ALLOWED = {
    "taobao": "/xingjiu29/Taobao/main/Taobao.sgmodule",
    "youku": "/xingjiu29/Youku/main/Youku.sgmodule",
    "zhihu": "/xingjiu29/Zhihu/main/Zhihu.sgmodule",
    "huazhu": "/xingjiu29/H-Would-Group/main/H%20Would%20Group.sgmodule",
    "fanqie": "/zhiaon/Modules/main/fanqie.sgmodule",
    "hongguo": "/zhiaon/Modules/main/hongguo.sgmodule",
    "jd": "/Hey-sayiwanna/Surge-Modules/main/JDPure.sgmodule",
    "pinduoduo": "/Hey-sayiwanna/Surge-Modules/main/PDDPure.sgmodule",
}

def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def validate(manifest: dict) -> list[dict]:
    if set(manifest) != {"schema_version", "mode", "sources"} or manifest["schema_version"] != 1 or manifest["mode"] != "reference-only":
        raise ValueError("reference-only manifest required")
    if not isinstance(manifest["sources"], list):
        raise ValueError("sources must be a list")
    ids = set()
    for item in manifest["sources"]:
        if set(item) != {"id","url","source_page","sha256","blob_sha","redistribution_status","license_review"}:
            raise ValueError("unexpected source schema")
        sid = item["id"]
        if sid not in ALLOWED or sid in ids:
            raise ValueError("unknown or duplicated source")
        ids.add(sid)
        p = urlsplit(item["url"])
        if p.scheme != "https" or p.netloc != "raw.githubusercontent.com" or p.path != ALLOWED[sid] or p.query or p.fragment:
            raise ValueError("unapproved source path or credential-bearing URL")
        # Source page must refer to the same exact repository and file.
        path = ALLOWED[sid].split("/", 3)
        owner, repo, remainder = path[1:]
        branch, filename = remainder.split("/", 1)
        if item["source_page"] != f"https://github.com/{owner}/{repo}/blob/{branch}/{filename}":
            raise ValueError("source page mismatch")
        if not isinstance(item["sha256"], str) or not re.fullmatch("[0-9a-f]{64}", item["sha256"]):
            raise ValueError("invalid baseline digest")
        if not isinstance(item["blob_sha"], str) or not re.fullmatch("[0-9a-f]{40}", item["blob_sha"]):
            raise ValueError("invalid blob digest")
        if item["redistribution_status"] not in {"unverified", "explicitly_restricted"} or not isinstance(item["license_review"], str) or not item["license_review"].strip():
            raise ValueError("reference-only licensing gate")
    if ids != set(ALLOWED):
        raise ValueError("incomplete source review")
    return manifest["sources"]

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("redirect blocked")

def download(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent":"surge-current-apps-audit/1.0", "Accept":"text/plain"})
    with urllib.request.build_opener(NoRedirect).open(request, timeout=25) as response:
        if response.status != 200 or response.geturl() != url:
            raise ValueError("unexpected response")
        data = response.read(MAX_BYTES + 1)
    return data

def inspect(data: bytes) -> dict:
    if not 0 < len(data) <= MAX_BYTES:
        raise ValueError("size outside bounds")
    text = data.decode("utf-8-sig")
    if not text.lstrip().startswith("#!") or not re.search(r"(?m)^\[(?:Rule|Script|MITM|Map Local|URL Rewrite|Header Rewrite|Body Rewrite|Host)\]\s*$", text):
        raise ValueError("not a native module")
    sha = digest(data)
    blob = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
    return {"sha256":sha, "blob_sha":blob, "bytes":len(data)}

def audit(manifest: dict, fetch=download) -> dict:
    sources = validate(manifest)
    rows = []
    for item in sources:
        row = {"id":item["id"], "redistribution_status":item["redistribution_status"], "publication":"blocked"}
        try:
            result = inspect(fetch(item["url"]))
            row.update(result, status="unchanged" if (result["sha256"],result["blob_sha"]) == (item["sha256"],item["blob_sha"]) else "changed_review_required")
        except Exception as exc:
            # Exception messages can include attacker-controlled data; emit class only.
            row.update(status="fetch_or_validation_failed", error=type(exc).__name__)
        rows.append(row)
    return {"mode":"reference-only", "publication":"blocked", "sources":rows, "all_baselines_unchanged":all(r["status"]=="unchanged" for r in rows)}

def markdown(report: dict) -> str:
    lines=["# Current app module source check", "", "Reference-only. No module contents downloaded into the repository, uploaded, or published; no installed module has been changed.", "", "| Source | Baseline | Redistribution |", "|---|---|---|"]
    for row in report["sources"]:
        lines.append(f"| {row['id']} | {row['status']} | {row['redistribution_status']} |")
    lines += ["", "A changed source requires coverage, order, parameter, security-scope and licensing review. An unchanged hash is not proof of live app behavior."]
    return "\n".join(lines)+"\n"

def main() -> int:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest",type=Path,default=ROOT/"sources.json")
    parser.add_argument("--summary",type=Path)
    args=parser.parse_args()
    report=audit(json.loads(args.manifest.read_text(encoding="utf-8")))
    print(json.dumps(report,ensure_ascii=False,indent=2))
    if args.summary:
        with args.summary.open("a",encoding="utf-8") as f:
            f.write(markdown(report))
    # A drift or failure is not successful updating. No content is published.
    return 0 if report["all_baselines_unchanged"] else 1

if __name__=="__main__":
    sys.exit(main())
