import json, os, re, sys
from datetime import datetime, date
from zoneinfo import ZoneInfo
import httpx

BASE = "https://open.feishu.cn/open-apis"
APP_ID = os.environ["FEISHU_APP_ID"]
APP_SECRET = os.environ["FEISHU_APP_SECRET"]
APP_TOKEN = os.environ["FEISHU_APP_TOKEN"]
PAGE_SIZE = 100
TZ = ZoneInfo("Asia/Shanghai")
PLATFORMS = ("红果", "剧查查", "抖音")
ALIASES = {
    "title": ["剧名"], "tags": ["标签"], "intro": ["简介"],
    "url": ["链接"], "heat": ["热度(万)", "热度（万）"],
    "date": ["统计日期"], "remark": ["备注", "文本6"],
}
DATE_RE = re.compile(r"^(红果|剧查查|抖音)(\d{1,2})[.月](\d{1,2})(?:日)?$")

def date_set(name):
    return {x.strip() for x in os.getenv(name, "").split(",") if x.strip()}

def is_workday(today):
    s = today.isoformat()
    holidays = date_set("HOLIDAYS")
    makeup = date_set("MAKEUP_WORKDAYS")
    if s in holidays:
        return False
    if s in makeup:
        return True
    return today.weekday() < 5

def token(client):
    r = client.post(f"{BASE}/auth/v3/tenant_access_token/internal",
                    json={"app_id": APP_ID, "app_secret": APP_SECRET})
    r.raise_for_status()
    j = r.json()
    if j.get("code") != 0:
        raise RuntimeError(f"Feishu token error: {j}")
    return j["tenant_access_token"]

def request(client, method, path, tok, params=None, body=None):
    r = client.request(method, BASE + path, headers={"Authorization": f"Bearer {tok}"},
                       params=params, json=body)
    # Preserve Feishu's structured error details instead of hiding them behind
    # httpx.HTTPStatusError. Never print Authorization headers or app credentials.
    try:
        j = r.json()
    except ValueError:
        j = {"raw_response": r.text[:1500]}
    if r.is_error:
        if isinstance(j, dict):
            safe = {k: j.get(k) for k in ("code", "msg", "log_id", "troubleshooter", "error") if k in j}
        else:
            safe = {"raw_response": str(j)[:1500]}
        raise RuntimeError(
            f"Feishu HTTP {r.status_code}; endpoint={path}; "
            f"params={params}; response={safe}"
        )
    if not isinstance(j, dict) or j.get("code") != 0:
        safe = {k: j.get(k) for k in ("code", "msg", "log_id", "troubleshooter") if k in j} if isinstance(j, dict) else str(j)[:1500]
        raise RuntimeError(f"Feishu API error; endpoint={path}; response={safe}")
    return j.get("data", {})

def paged(client, method, path, tok, body=None):
    all_items, page_token = [], None
    while True:
        params = {"page_size": PAGE_SIZE}
        if page_token:
            params["page_token"] = page_token
        data = request(client, method, path, tok, params=params, body=body)
        all_items.extend(data.get("items", []))
        if not data.get("has_more"):
            break
        page_token = data.get("page_token")
        if not page_token:
            raise RuntimeError(f"Missing page_token for {path}")
    return all_items

def parse_table(name, year):
    m = DATE_RE.match(name.strip())
    if not m:
        return None
    try:
        return m.group(1), date(year, int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None

def value(fields, names):
    for name in names:
        if name in fields:
            v = fields[name]
            if isinstance(v, list):
                return "、".join(str(x.get("text", x)) if isinstance(x, dict) else str(x) for x in v)
            if isinstance(v, dict):
                return json.dumps(v, ensure_ascii=False)
            return v
    return None

def main():
    today = datetime.now(TZ).date()
    if not is_workday(today):
        print(f"Skip non-workday: {today}")
        return
    year = today.year
    output = {
        "generated_at": datetime.now(TZ).isoformat(),
        "timezone": "Asia/Shanghai",
        "platforms": list(PLATFORMS),
        "tables": [],
        "records": [],
        "warnings": [
            "This public JSON contains the fetched ranking data.",
            "rank is based on record order unless a rank field is provided."
        ]
    }
    with httpx.Client(timeout=60) as client:
        tok = token(client)
        tables = paged(client, "GET", f"/bitable/v1/apps/{APP_TOKEN}/tables", tok)
        for t in tables:
            parsed = parse_table(t.get("name", ""), year)
            if not parsed:
                continue
            platform, table_date = parsed
            tid = t["table_id"]
            field_meta = paged(client, "GET",
                f"/bitable/v1/apps/{APP_TOKEN}/tables/{tid}/fields", tok)
            records = paged(client, "POST",
                f"/bitable/v1/apps/{APP_TOKEN}/tables/{tid}/records/search",
                tok, body={})
            output["tables"].append({
                "name": t["name"], "table_id": tid, "platform": platform,
                "date": table_date.isoformat(), "revision": t.get("revision"),
                "field_names": [f.get("field_name") for f in field_meta]
            })
            for idx, rec in enumerate(records, 1):
                fields = rec.get("fields", {})
                title = value(fields, ALIASES["title"])
                if not title:
                    continue
                output["records"].append({
                    "platform": platform, "date": table_date.isoformat(),
                    "title": title, "rank": idx,
                    "heat": value(fields, ALIASES["heat"]),
                    "tags": value(fields, ALIASES["tags"]),
                    "intro": value(fields, ALIASES["intro"]),
                    "url": value(fields, ALIASES["url"]),
                    "remark": value(fields, ALIASES["remark"]),
                    "record_id": rec.get("record_id"),
                    "table_id": tid
                })
    os.makedirs("data", exist_ok=True)
    with open("data/domestic_rankings.json", "w", encoding="utf-8") as f:
        json.dump(output, f, ensure_ascii=False, indent=2)
    print(f"Synced {len(output['tables'])} tables and {len(output['records'])} records.")

if __name__ == "__main__":
    main()
