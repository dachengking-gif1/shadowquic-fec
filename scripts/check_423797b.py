import urllib.request
import json

url = "https://api.github.com/repos/spongebob888/shadowquic/commits/423797b"
req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
with urllib.request.urlopen(req) as resp:
    data = json.loads(resp.read().decode())
for f in data.get("files", []):
    if "outbound.rs" in f["filename"]:
        print("=== File:", f["filename"])
        print(f["patch"])
