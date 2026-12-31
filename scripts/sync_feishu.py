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

SNAPSHOT_PATH = "data/domestic_rankings.json"

def load_known_dates():
    # The committed snapshot is the historical source of truth for table IDs.
    # Never reassign its dates based on the runner's current calendar year.
    with open(SNAPSHOT_PATH, encoding="utf-8") as f:
        previous = json.load(f)
    known = {}
    for table in previous["tables"]:
        tid = table["table_id"]
        saved = (table["platform"], date.fromisoformat(table["date"]))
        if tid in known and known[tid] != saved:
            raise RuntimeError(f"Conflicting saved dates for table {tid}")
        known[tid] = saved
    for row in previous["records"]:
        if known.get(row["table_id"]) != (row["platform"], date.fromisoformat(row["date"])):
            raise RuntimeError(f"Saved ranking date disagrees with table {row['table_id']}")
    return known

def full_source_date(raw):
    # Feishu Date fields are epoch milliseconds. Also accept explicit full
    # dates from text/rich-text fields; never infer a year from month/day.
    if isinstance(raw, list):
        if len(raw) != 1:
            raise ValueError("Expected one date value")
        return full_source_date(raw[0])
    if isinstance(raw, dict):
        for key in ("text", "value", "timestamp"):
            if key in raw:
                return full_source_date(raw[key])
        raise ValueError("Unsupported date object")
    if isinstance(raw, bool):
        raise ValueError("Boolean is not a date")
    if isinstance(raw, (int, float)) or (isinstance(raw, str) and re.fullmatch(r"\d{13}", raw.strip())):
        if not 10**12 <= float(raw) < 10**13:
            raise ValueError("Expected epoch milliseconds")
        return datetime.fromtimestamp(float(raw) / 1000, TZ).date()
    if isinstance(raw, str):
        raw = raw.strip()
        match = re.fullmatch(r"(\d{4})[-/年](\d{1,2})[-/月](\d{1,2})日?", raw)
        if match:
            return date(*(int(x) for x in match.groups()))
        # Accept complete ISO timestamps, preserving Asia/Shanghai calendar date.
        if re.match(r"^\d{4}-\d{2}-\d{2}T", raw):
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            return dt.astimezone(TZ).date() if dt.tzinfo else dt.date()
    raise ValueError("No verified full source date")

class UnverifiedNewTableDate(RuntimeError):
    pass

def resolve_table_date(tid, match, records, known, today):
    platform, month, day = match.group(1), int(match.group(2)), int(match.group(3))
    if tid in known:
        saved_platform, saved_date = known[tid]
        if (saved_platform, saved_date.month, saved_date.day) != (platform, month, day):
            raise RuntimeError(f"Table {tid} title disagrees with its saved date; refusing to change history")
        return saved_date
    candidates = set()
    for rec in records:
        fields = rec.get("fields", {})
        for key in ALIASES["date"]:
            raw = fields.get(key)
            if raw is None or raw == "" or raw == []:
                continue
            try:
                candidates.add(full_source_date(raw))
            except (ValueError, TypeError, OverflowError, OSError) as e:
                raise UnverifiedNewTableDate(f"New table {tid} ({match.group(0)}) contains an invalid full date") from e
    if len(candidates) != 1:
        raise UnverifiedNewTableDate(f"New table {tid} ({match.group(0)}) has missing/conflicting full dates: {sorted(str(x) for x in candidates)}")
    resolved = next(iter(candidates))
    if (resolved.month, resolved.day) != (month, day) or resolved > today:
        raise UnverifiedNewTableDate(f"New table {tid} ({match.group(0)}) source date {resolved.isoformat()} disagrees with title or is in the future (run date {today.isoformat()})")
    return resolved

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
    known = load_known_dates()
    deferred = []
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
            match = DATE_RE.match(t.get("name", "").strip())
            if not match:
                continue
            platform = match.group(1)
            tid = t["table_id"]
            field_meta = paged(client, "GET",
                f"/bitable/v1/apps/{APP_TOKEN}/tables/{tid}/fields", tok)
            records = paged(client, "POST",
                f"/bitable/v1/apps/{APP_TOKEN}/tables/{tid}/records/search",
                tok, body={})
            # Empty new worktables may be created before they are populated.
            # Defer them until dates can be validated; never infer their year.
            if tid not in known and not any(value(rec.get("fields", {}), ALIASES["title"]) for rec in records):
                print(f"Skip unpopulated new table: {tid}")
                continue
            try:
                table_date = resolve_table_date(tid, match, records, known, today)
            except UnverifiedNewTableDate as e:
                # Only an unfamiliar table can be deferred. Known IDs still fail
                # the whole validation if changed or missing, protecting history.
                message = str(e)
                print(f"DEFERRED: {message}")
                deferred.append(message)
                continue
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
    # Guard all previously published table IDs and all linked record dates.
    new_dates = {t["table_id"]: (t["platform"], date.fromisoformat(t["date"])) for t in output["tables"]}
    if any(new_dates.get(tid) != saved for tid, saved in known.items()):
        raise RuntimeError("A previous table is absent or changed; preserving previous snapshot")
    if any(new_dates.get(row["table_id"]) != (row["platform"], date.fromisoformat(row["date"])) for row in output["records"]):
        raise RuntimeError("Output ranking date disagrees with its table date")
    if deferred:
        if not any(tid not in known for tid in new_dates):
            raise RuntimeError("No newly validated tables; previous snapshot preserved. " + " | ".join(deferred))
        output["warnings"].extend(["Some new tables were deferred because their full source dates could not be validated."] + deferred)
    temp_path = SNAPSHOT_PATH + ".tmp"
    with open(temp_path, "w", encoding="utf-8") as f:
        json.dump(output, f, ensure_ascii=False, indent=2)
    os.replace(temp_path, SNAPSHOT_PATH)
    print(f"Synced {len(output['tables'])} tables and {len(output['records'])} records.")

if __name__ == "__main__":
    main()
