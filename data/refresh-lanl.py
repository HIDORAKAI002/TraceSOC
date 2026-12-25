"""Optional. Fetch only 4 tiny published example tables from LANL's public description.
No compressed archives, no red-team corpus, and no form submission. Runtime app is offline.
Run: python data/refresh-lanl.py   (stdlib only; HTTPS and internet required to refresh)
"""
import csv
import hashlib
import io
import json
import re
import sys
import urllib.request
from datetime import datetime, timezone, timedelta
from html import unescape
from pathlib import Path

URL = "https://csr.lanl.gov/data/cyber1/"
OUT = Path(__file__).resolve().parent
with urllib.request.urlopen(urllib.request.Request(URL, headers={"User-Agent": "TraceSOC public-example-reader/1"}), timeout=18) as response:
    if response.geturl() != URL: raise RuntimeError("Unexpected redirect; review source")
    raw_html = response.read(100001)
if len(raw_html) > 100000: raise RuntimeError("Description changed size; review source")
page = raw_html.decode("utf-8")
tables = re.findall(r"<pre[^>]*>\s*<code[^>]*>(.*?)</code>\s*</pre>", page, re.S|re.I)
if len(tables) < 4: raise RuntimeError("Public example structure changed; do not guess")
examples=[]; parsed=[]
for kind, table, width in zip(("auth","process","flow","dns"),tables[:4],(9,5,9,3)):
    trimmed=unescape(table).strip()
    rows=list(csv.reader(io.StringIO(trimmed)))
    if len(rows)!=3 or any(len(row)!=width or not row[0].isdigit() for row in rows): raise RuntimeError("Public example shape changed")
    for i, row in enumerate(rows,1):
        t=int(row[0])
        common=dict(record_id="lanl-%s-%d"%(kind,i),tenant="LANL-replay",timestamp=(datetime(2000,1,1,tzinfo=timezone.utc)+timedelta(seconds=t-1)).isoformat().replace("+00:00","Z"),source_second=t)
        if kind=="auth":
            parsed.append(dict(common,source="auth",user=row[2],src_host=row[3],dst_host=row[4],protocol=row[5],outcome=row[8].lower(),message="Recorded "+row[7]+" event; "+row[6]+" logon type."))
        if kind=="process":
            parsed.append(dict(common,source="endpoint",user=row[1],host=row[2],process_name=row[3],operation=row[4].lower(),message="Recorded process lifecycle metadata."))
        if kind=="flow":
            parsed.append(dict(common,source="network",host=row[2],dst_host=row[4],protocol={"6":"TCP","17":"UDP"}.get(row[6],row[6]),kind="flow",message="Recorded router flow: "+row[7]+" packets, "+row[8]+" bytes total, "+row[1]+" s duration."))
        if kind=="dns":
            parsed.append(dict(common,source="network",host=row[1],query=row[2],kind="dns",message="Recorded internal DNS resolution."))
    examples.append(trimmed)
sample_bytes="\n".join(examples).encode()
result=json.dumps(parsed,indent=2)+"\n"
target=OUT/"recorded-lanl.json"; target.write_text(result,encoding="utf-8",newline="\n")
print("12 records projected; sha256 of four example blocks: "+hashlib.sha256(sample_bytes).hexdigest())

