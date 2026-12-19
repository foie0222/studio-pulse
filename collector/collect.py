#!/usr/bin/env python3
"""
Multi-channel YouTube real-time metrics collector with AES-256-GCM encryption.
- Zero channel names, IDs, titles, or secrets are stored in source code or plaintext files.
- Decrypts existing `public/data.enc` (if present) to preserve rolling time-series history,
  polls YouTube Data API v3 & YouTube Analytics API v2 for each configured refresh token,
  and writes a gzip-compressed AES-256-GCM encrypted blob back to `public/data.enc`.
"""
from __future__ import annotations

import base64
import csv
import gzip
import json
import os
import re
import secrets
import sys
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build

_SYSTEM_CA = "/etc/ssl/certs/ca-certificates.crt"
if os.path.isfile(_SYSTEM_CA):
    for _ca_var in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "HTTPLIB2_CA_CERTS", "CURL_CA_BUNDLE"):
        os.environ.setdefault(_ca_var, _SYSTEM_CA)

ROOT = Path(__file__).resolve().parent.parent
ENC_PATH = ROOT / "public" / "data.enc"
LIVE_DATA_URL = os.environ.get("LIVE_DATA_URL", "https://foie0222.github.io/studio-pulse/data.enc").strip()
TOKEN_URI = "https://oauth2.googleapis.com/token"
JST = timezone(timedelta(hours=9))
ISO_DUR_RE = re.compile(r"^PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?$")

# Keep 14 days of 15-min snapshots per active video (max ~450 points/video, pruned cleanly)
MAX_HISTORY_DAYS = 14
MAX_POINTS_PER_VIDEO = 360


def _b64url_decode(s: str) -> bytes:
    s = s.strip()
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


def decrypt_payload(enc_bytes: bytes, key_b64: str) -> dict:
    key = _b64url_decode(key_b64)
    if len(key) != 32:
        raise ValueError("DASHBOARD_KEY must decode to 32 bytes (256-bit)")
    nonce, ct = enc_bytes[:12], enc_bytes[12:]
    raw_gz = AESGCM(key).decrypt(nonce, ct, None)
    return json.loads(gzip.decompress(raw_gz).decode("utf-8"))


def encrypt_payload(data: dict, key_b64: str) -> bytes:
    key = _b64url_decode(key_b64)
    if len(key) != 32:
        raise ValueError("DASHBOARD_KEY must decode to 32 bytes (256-bit)")
    raw_json = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    raw_gz = gzip.compress(raw_json, compresslevel=9)
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, raw_gz, None)
    return nonce + ct


def parse_iso_duration(dur_s: str) -> int:
    m = ISO_DUR_RE.match(dur_s or "")
    if not m:
        return 0
    h = int(m.group(1) or 0)
    mi = int(m.group(2) or 0)
    sec = int(m.group(3) or 0)
    return h * 3600 + mi * 60 + sec


def load_channel_tokens() -> tuple[str, str, list[tuple[str, str]]]:
    """Loads client_id, client_secret, and [(slot_key, refresh_token), ...] from env or local bootstrap."""
    cid = os.environ.get("YT_CLIENT_ID", "").strip()
    csec = os.environ.get("YT_CLIENT_SECRET", "").strip()
    tokens: list[tuple[str, str]] = []
    for idx in range(1, 10):
        rt = os.environ.get(f"YT_TOKEN_{idx}", "").strip()
        if rt:
            tokens.append((f"ch{idx}", rt))

    if cid and csec and tokens:
        return cid, csec, tokens

    # Optional local bootstrap via env LOCAL_BOOTSTRAP_DIRS="ch1=/path/a,ch2=/path/b,..."
    local_spec = os.environ.get("LOCAL_BOOTSTRAP_DIRS", "").strip()
    if local_spec:
        pairs = [x.split("=", 1) for x in local_spec.split(",") if "=" in x]
        local_dirs = [(slot.strip(), Path(p.strip()) / "secrets" / "token.json") for slot, p in pairs]
        if local_dirs and all(p.exists() for _, p in local_dirs):
            first = json.loads(local_dirs[0][1].read_text(encoding="utf-8"))
            cid = first["client_id"]
            csec = first["client_secret"]
            tokens = [(slot, json.loads(p.read_text(encoding="utf-8"))["refresh_token"]) for slot, p in local_dirs]
            return cid, csec, tokens

    raise SystemExit("Missing YT_CLIENT_ID / YT_CLIENT_SECRET / YT_TOKEN_1..N environment variables.")


def fetch_daily_analytics(creds: Credentials, start_date: str, end_date: str) -> list[dict]:
    """Fetches daily channel views, watch minutes, and net subscribers from YouTube Analytics API."""
    try:
        yta = build("youtubeAnalytics", "v2", credentials=creds, cache_discovery=False)
        res = yta.reports().query(
            ids="channel==MINE",
            startDate=start_date,
            endDate=end_date,
            metrics="views,estimatedMinutesWatched,subscribersGained,subscribersLost",
            dimensions="day",
            sort="day",
        ).execute()
        out: list[dict] = []
        for row in res.get("rows") or []:
            out.append({
                "day": str(row[0]),
                "views": int(row[1] or 0),
                "watch_min": round(float(row[2] or 0.0), 1),
                "subs_net": int(row[3] or 0) - int(row[4] or 0),
            })
        return out
    except Exception:
        return []


def fetch_analytics_map(creds: Credentials, start_date: str, end_date: str) -> dict[str, dict]:
    try:
        yta = build("youtubeAnalytics", "v2", credentials=creds, cache_discovery=False)
        res = yta.reports().query(
            ids="channel==MINE",
            startDate=start_date,
            endDate=end_date,
            metrics="views,engagedViews,estimatedMinutesWatched,averageViewDuration,averageViewPercentage,subscribersGained",
            dimensions="video",
            sort="-views",
            maxResults=50,
        ).execute()
        out: dict[str, dict] = {}
        for row in res.get("rows") or []:
            vid = str(row[0])
            out[vid] = {
                "a_views": int(row[1] or 0),
                "engaged_views": int(row[2] or 0),
                "watch_min": round(float(row[3] or 0.0), 1),
                "avg_dur_sec": round(float(row[4] or 0.0), 1),
                "avg_pct": round(float(row[5] or 0.0), 1),
                "subs_gained": int(row[6] or 0),
            }
        return out
    except Exception:
        return {}


def fetch_recent_comments(yt, channel_id: str) -> list[dict]:
    try:
        res = yt.commentThreads().list(
            part="snippet",
            allThreadsRelatedToChannelId=channel_id,
            maxResults=15,
            order="time",
            textFormat="plainText",
        ).execute()
        out: list[dict] = []
        for it in res.get("items") or []:
            top = ((it.get("snippet") or {}).get("topLevelComment") or {}).get("snippet") or {}
            author_ch = ((top.get("authorChannelId") or {}).get("value")) or ""
            is_owner = (author_ch == channel_id)
            out.append({
                "video_id": (it.get("snippet") or {}).get("videoId", ""),
                "author": top.get("authorDisplayName", ""),
                "text": (top.get("textDisplay") or "").strip()[:240],
                "likes": int(top.get("likeCount") or 0),
                "published_at": top.get("publishedAt", ""),
                "is_owner": is_owner,
            })
        return out
    except Exception:
        return []


def poll_one_channel(slot: str, cid: str, csec: str, rtoken: str, now_utc: datetime) -> dict:
    creds = Credentials(
        None,
        refresh_token=rtoken,
        token_uri=TOKEN_URI,
        client_id=cid,
        client_secret=csec,
    )
    creds.refresh(Request())
    yt = build("youtube", "v3", credentials=creds, cache_discovery=False)

    ch_items = yt.channels().list(part="snippet,statistics,contentDetails", mine=True).execute().get("items") or []
    if not ch_items:
        raise RuntimeError(f"No channel returned for {slot}")
    ch = ch_items[0]
    ch_id = ch["id"]
    sn = ch.get("snippet") or {}
    st = ch.get("statistics") or {}
    uploads_pl = ((ch.get("contentDetails") or {}).get("relatedPlaylists") or {}).get("uploads")

    pl_items: list[dict] = []
    page_tok: str | None = None
    for _ in range(2):  # Up to 100 videos per channel
        resp = yt.playlistItems().list(
            part="contentDetails",
            playlistId=uploads_pl,
            maxResults=50,
            pageToken=page_tok,
        ).execute()
        pl_items.extend(resp.get("items") or [])
        page_tok = resp.get("nextPageToken")
        if not page_tok:
            break
    vids = [it["contentDetails"]["videoId"] for it in pl_items if it.get("contentDetails", {}).get("videoId")]

    videos_raw = []
    for i in range(0, len(vids), 50):
        chunk = vids[i : i + 50]
        videos_raw.extend(
            yt.videos().list(
                part="snippet,status,statistics,contentDetails",
                id=",".join(chunk),
            ).execute().get("items") or []
        )

    end_d = now_utc.astimezone(JST).strftime("%Y-%m-%d")
    start_d = (now_utc.astimezone(JST) - timedelta(days=60)).strftime("%Y-%m-%d")
    ana_map = fetch_analytics_map(creds, start_d, end_d)
    daily_ana = fetch_daily_analytics(creds, start_d, end_d)
    comments = fetch_recent_comments(yt, ch_id)

    videos: list[dict] = []
    for v in videos_raw:
        vid = v["id"]
        vsn = v.get("snippet") or {}
        vst = v.get("status") or {}
        vstat = v.get("statistics") or {}
        vcd = v.get("contentDetails") or {}

        privacy = vst.get("privacyStatus", "private")
        sched_at = vst.get("publishAt")  # ISO UTC when scheduled
        pub_at = sched_at or vsn.get("publishedAt") or ""
        dur_sec = parse_iso_duration(vcd.get("duration", ""))
        is_short = (0 < dur_sec <= 180) and ("#shorts" in (vsn.get("title", "") + " " + vsn.get("description", "")).lower() or dur_sec <= 75)

        state = "public"
        hours_live = 0.0
        pub_jst_str = ""
        if pub_at:
            dt_pub = datetime.fromisoformat(pub_at.replace("Z", "+00:00"))
            pub_jst_str = dt_pub.astimezone(JST).strftime("%Y-%m-%d %H:%M")
            diff_h = (now_utc - dt_pub).total_seconds() / 3600.0
            if privacy == "private" and sched_at and diff_h < 0:
                state = "scheduled"
                hours_live = round(diff_h, 2)  # negative = hours until release
            elif privacy != "public":
                state = privacy
                hours_live = round(max(0.0, diff_h), 2)
            else:
                state = "public"
                hours_live = round(max(0.0, diff_h), 2)

        thumbs = vsn.get("thumbnails") or {}
        thumb_url = (
            (thumbs.get("maxres") or {}).get("url")
            or (thumbs.get("standard") or {}).get("url")
            or (thumbs.get("high") or {}).get("url")
            or (thumbs.get("medium") or {}).get("url")
            or f"https://i.ytimg.com/vi/{vid}/hqdefault.jpg"
        )

        videos.append({
            "id": vid,
            "title": vsn.get("title", ""),
            "state": state,
            "publish_at_utc": pub_at,
            "publish_at_jst": pub_jst_str,
            "hours_live": hours_live,
            "duration_sec": dur_sec,
            "is_short": is_short,
            "views": int(vstat.get("viewCount") or 0),
            "likes": int(vstat.get("likeCount") or 0),
            "comments": int(vstat.get("commentCount") or 0),
            "thumb": thumb_url,
            "analytics": ana_map.get(vid, {}),
        })

    # Sort public/scheduled chronologically newest first by publish_at_utc
    videos.sort(key=lambda x: x.get("publish_at_utc") or "", reverse=True)

    avatars = sn.get("thumbnails") or {}
    avatar_url = (avatars.get("medium") or avatars.get("default") or {}).get("url", "")

    return {
        "slot": slot,
        "channel_id": ch_id,
        "name": sn.get("title", slot),
        "handle": sn.get("customUrl", ""),
        "avatar": avatar_url,
        "subscribers": int(st.get("subscriberCount") or 0),
        "total_views": int(st.get("viewCount") or 0),
        "video_count": int(st.get("videoCount") or 0),
        "daily_analytics": daily_ana,
        "videos": videos,
        "recent_comments": comments,
    }


def fetch_remote_retro_if_configured(retro_notes: dict[str, str]) -> None:
    """Optionally fetches latest docs/retro.md via GitHub API if GH_RETRO_TOKEN & GH_RETRO_REPOS secrets are set."""
    gh_tok = os.environ.get("GH_RETRO_TOKEN", "").strip()
    repos_spec = os.environ.get("GH_RETRO_REPOS", "").strip()
    if not gh_tok or not repos_spec:
        return
    for pair in repos_spec.split(","):
        if "=" not in pair:
            continue
        slot, repo = [x.strip() for x in pair.split("=", 1)]
        url = f"https://api.github.com/repos/{repo}/contents/docs/retro.md"
        try:
            req = urllib.request.Request(
                url,
                headers={
                    "Authorization": f"Bearer {gh_tok}",
                    "Accept": "application/vnd.github.raw+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                    "User-Agent": "studio-pulse-collector",
                },
            )
            with urllib.request.urlopen(req, timeout=12) as resp:
                if resp.status == 200:
                    retro_notes[slot] = resp.read().decode("utf-8", errors="replace").strip()[:2200]
        except Exception:
            continue


def seed_local_history_if_available(video_ts: dict[str, list[list]], retro_notes: dict[str, str]) -> None:
    """On local bootstrap, imports existing data/yt_stats.csv & docs/retro.md summaries."""
    local_spec = os.environ.get("LOCAL_BOOTSTRAP_DIRS", "").strip()
    if not local_spec:
        return
    local_map = [(s.strip(), Path(p.strip())) for s, p in (x.split("=", 1) for x in local_spec.split(",") if "=" in x)]
    for slot, repo in local_map:
        csv_p = repo / "data" / "yt_stats.csv"
        if csv_p.exists():
            try:
                with csv_p.open("r", encoding="utf-8") as f:
                    rd = csv.DictReader(f)
                    for row in rd:
                        vid = (row.get("video_id") or row.get("id") or "").strip()
                        ts_raw = (row.get("checked_at_jst") or row.get("taken_at") or row.get("checked_at") or "").strip()
                        vw_raw = (row.get("views") or row.get("view_count") or "").strip()
                        if not vid or not ts_raw or not vw_raw.isdigit():
                            continue
                        try:
                            dt = datetime.fromisoformat(ts_raw.replace(" JST", "+09:00").replace("Z", "+00:00"))
                            ep_ms = int(dt.timestamp() * 1000)
                        except Exception:
                            continue
                        pts = video_ts.setdefault(vid, [])
                        if not any(abs(p[0] - ep_ms) < 60_000 for p in pts):
                            pts.append([ep_ms, int(vw_raw)])
            except Exception:
                pass

        retro_p = repo / "docs" / "retro.md"
        if retro_p.exists():
            try:
                txt = retro_p.read_text(encoding="utf-8").strip()
                retro_notes[slot] = txt[:1800]
            except Exception:
                pass


def _monotonic_video_pts(pts: list[list], cur_views: int | None = None) -> list[list]:
    """Backwards-clamps retroactive YouTube view-audit deductions so one video's audit never masks other videos' gains."""
    if not pts:
        return []
    out = [[int(p[0]), int(p[1])] for p in sorted(pts, key=lambda x: x[0])]
    ceil_v = int(cur_views) if cur_views is not None else out[-1][1]
    for i in range(len(out) - 1, -1, -1):
        if out[i][1] > ceil_v:
            out[i][1] = ceil_v
        else:
            ceil_v = out[i][1]
    return out


def _video_views_at(v: dict, pts: list[list], t_ms: int) -> float:
    """Interpolates a single public video's real-time view count at epoch t_ms."""
    pub_s = v.get("publish_at_utc") or ""
    pub_ms = 0
    if pub_s:
        try:
            pub_ms = int(datetime.fromisoformat(pub_s.replace("Z", "+00:00")).timestamp() * 1000)
        except Exception:
            pub_ms = 0
    if pub_ms and t_ms < pub_ms:
        return 0.0
    if not pts:
        return float(v.get("views") or 0)
    if t_ms <= pts[0][0]:
        if pub_ms and pub_ms < pts[0][0] and (pts[0][0] - pub_ms) <= 72 * 3600 * 1000:
            r = (t_ms - pub_ms) / max(1, pts[0][0] - pub_ms)
            return max(0.0, pts[0][1] * r)
        return float(pts[0][1])
    if t_ms >= pts[-1][0]:
        return float(pts[-1][1])
    for (t0, v0), (t1, v1) in zip(pts, pts[1:]):
        if t1 >= t_ms:
            if t1 == t0:
                return float(v1)
            return v0 + ((v1 - v0) * (t_ms - t0)) / (t1 - t0)
    return float(pts[-1][1])


def _interp_intraday(series: list[list], target_ms: int) -> int:
    if not series:
        return 0
    if target_ms <= series[0][0]:
        return int(series[0][1])
    if target_ms >= series[-1][0]:
        return int(series[-1][1])
    for (t0, v0), (t1, v1) in zip(series, series[1:]):
        if t0 <= target_ms <= t1:
            return int(v1) if t1 == t0 else int(round(v0 + ((v1 - v0) * (target_ms - t0)) / (t1 - t0)))
    return int(series[-1][1])


def build_growth_series(
    ch_info: dict,
    c_pts: list[list],
    video_ts: dict[str, list[list]],
    now_utc: datetime,
) -> tuple[list[dict], list[list]]:
    """
    Builds:
      1) daily_series: [{"date": "YYYY-MM-DD", "daily": int, "cum": int}, ...] ending at exact real-time total_views.
      2) intraday_series: [[epoch_ms, total_views], ...] over last 72h driven by 15-min per-video real-time deltas
         (eliminating YouTube channel.statistics.viewCount's 12-hour batch staircase).
    """
    now_ms = int(now_utc.timestamp() * 1000)
    now_jst = now_utc.astimezone(JST)
    today_s = now_jst.strftime("%Y-%m-%d")
    raw_api_total = int(ch_info["total_views"])

    pub_vids = [v for v in (ch_info.get("videos") or []) if v["state"] == "public"]
    v_pts_map: dict[str, list[list]] = {
        v["id"]: _monotonic_video_pts(video_ts.get(v["id"]) or [], v["views"]) for v in pub_vids
    }

    def sum_video_views_at(t_ms: int) -> float:
        return sum(_video_views_at(v, v_pts_map[v["id"]], t_ms) for v in pub_vids)

    # Identify when YouTube's batch channel counter last updated to raw_api_total
    t_sync = now_ms
    for p in reversed(c_pts):
        if int(p[1]) == raw_api_total:
            t_sync = int(p[0])
        else:
            break

    s_now = sum_video_views_at(now_ms)
    s_sync = sum_video_views_at(t_sync)
    live_total = max(int(round(s_now)), int(round(raw_api_total + max(0.0, s_now - s_sync))))
    ch_info["total_views"] = live_total

    da = sorted(ch_info.get("daily_analytics") or [], key=lambda x: x["day"])

    # Trim leading zero-view days before channel launch (keep 1 zero day right before first view for clean origin)
    first_nz = next((i for i, x in enumerate(da) if x["views"] > 0), len(da))
    start_idx = max(0, first_nz - 1) if first_nz < len(da) else max(0, len(da) - 3)
    da_trim = da[start_idx:]

    daily_map: dict[str, int] = {x["day"]: int(x["views"]) for x in da_trim}
    last_ana_day = da[-1]["day"] if da else (now_jst - timedelta(days=3)).strftime("%Y-%m-%d")
    ana_sum = sum(x["views"] for x in da)

    # Collect missing recent days after last_ana_day up to today_s
    dt_cur = datetime.strptime(last_ana_day, "%Y-%m-%d").date() + timedelta(days=1)
    dt_end = now_jst.date()
    missing_days: list[str] = []
    while dt_cur <= dt_end:
        missing_days.append(dt_cur.strftime("%Y-%m-%d"))
        dt_cur += timedelta(days=1)

    rem_views = max(0, live_total - ana_sum)
    if missing_days:
        weights: dict[str, float] = {d: 1.0 for d in missing_days}
        for v in pub_vids:
            if v["views"] <= 0:
                continue
            pts = v_pts_map[v["id"]]
            pub_day = (v.get("publish_at_jst") or "")[:10]
            if len(pts) >= 2:
                prev_v = 0 if pub_day in weights else pts[0][1]
                if pub_day in weights:
                    first_day = datetime.fromtimestamp(pts[0][0] / 1000, tz=JST).strftime("%Y-%m-%d")
                    if first_day in weights:
                        weights[first_day] += max(0, pts[0][1])
                    prev_v = pts[0][1]
                for p0, p1 in zip(pts, pts[1:]):
                    d_str = datetime.fromtimestamp(p1[0] / 1000, tz=JST).strftime("%Y-%m-%d")
                    if d_str in weights:
                        weights[d_str] += max(0, p1[1] - prev_v)
                    prev_v = p1[1]
            elif pub_day in weights:
                weights[pub_day] += v["views"]

        w_sum = sum(weights.values()) or 1.0
        allocated = 0
        for i, d_str in enumerate(missing_days):
            if i == len(missing_days) - 1:
                dv = max(0, rem_views - allocated)
            else:
                dv = int(round(rem_views * (weights[d_str] / w_sum)))
                allocated += dv
            daily_map[d_str] = dv
    elif today_s in daily_map and rem_views > 0:
        daily_map[today_s] += rem_views

    all_days = sorted(daily_map.keys())[-35:]
    prior_sum = live_total - sum(daily_map[d] for d in all_days)
    cum = max(0, prior_sum)
    daily_series: list[dict] = []
    for d_str in all_days:
        dv = daily_map[d_str]
        cum += dv
        daily_series.append({"date": d_str, "daily": dv, "cum": cum})

    # Intraday 72h series: evaluate smooth real-time video-sum trajectory across 15-min timestamps
    win_start_ms = now_ms - 72 * 3600 * 1000
    today_start_ms = int(now_jst.replace(hour=0, minute=0, second=0, microsecond=0).timestamp() * 1000)

    raw_ts: set[int] = {now_ms, now_ms - 24 * 3600 * 1000, win_start_ms}
    if today_start_ms >= win_start_ms:
        raw_ts.add(today_start_ms)
    for p in c_pts:
        if p[0] >= win_start_ms:
            raw_ts.add(int(p[0]))
    for pts in v_pts_map.values():
        for p in pts:
            if p[0] >= win_start_ms:
                raw_ts.add(int(p[0]))

    # Determine earliest timestamp covered by recorded c_pts or video_ts
    earliest_recorded = now_ms
    for p in c_pts:
        earliest_recorded = min(earliest_recorded, int(p[0]))
    for pts in v_pts_map.values():
        if pts:
            earliest_recorded = min(earliest_recorded, int(pts[0][0]))

    # Compact timestamps so adjacent samples are at least 5 min apart (preserving exact anchors)
    pinned_ts = {now_ms, now_ms - 24 * 3600 * 1000, today_start_ms}
    sample_ts: list[int] = []
    for t in sorted(t for t in raw_ts if t >= max(win_start_ms, earliest_recorded)):
        if not sample_ts or t in pinned_ts or (t - sample_ts[-1]) >= 300_000:
            sample_ts.append(t)
        elif sample_ts[-1] not in pinned_ts:
            sample_ts[-1] = t

    exact_pts: list[list[int]] = []
    for t in sample_ts:
        val = int(round(live_total - max(0.0, s_now - sum_video_views_at(t))))
        val = max(0, min(live_total, val))
        exact_pts.append([t, val])

    first_exact_ms = exact_pts[0][0] if exact_pts else now_ms + 1
    eod_anchors: list[list[int]] = []
    for item in daily_series[:-1]:
        dt_eod = datetime.strptime(item["date"], "%Y-%m-%d").replace(
            hour=23, minute=59, second=59, tzinfo=JST
        )
        t_ms = int(dt_eod.timestamp() * 1000)
        if win_start_ms - 24 * 3600 * 1000 <= t_ms < first_exact_ms - 300_000:
            eod_anchors.append([t_ms, min(live_total, int(item["cum"]))])

    if exact_pts:
        eod_anchors.append([exact_pts[0][0], exact_pts[0][1]])
    else:
        eod_anchors.append([now_ms, live_total])

    eod_anchors.sort(key=lambda x: x[0])
    recon_pts: list[list[int]] = []
    for (t0, v0), (t1, v1) in zip(eod_anchors, eod_anchors[1:]):
        span = max(1, t1 - t0)
        step_ms = 3 * 3600 * 1000
        cur_t = t0
        while cur_t < t1 - 600_000:
            if win_start_ms <= cur_t < first_exact_ms - 300_000:
                frac = (cur_t - t0) / span
                recon_pts.append([cur_t, int(round(v0 + (v1 - v0) * frac))])
            cur_t += step_ms

    merged = recon_pts + exact_pts
    if not merged or merged[-1][0] < now_ms - 60_000:
        merged.append([now_ms, live_total])

    mono: list[list] = []
    for t_ms, val in sorted(merged, key=lambda x: x[0]):
        val = min(live_total, val)
        if mono and val < mono[-1][1]:
            val = mono[-1][1]
        if mono and abs(t_ms - mono[-1][0]) < 120_000:
            mono[-1] = [t_ms, val]
        else:
            mono.append([t_ms, val])
    if mono:
        mono[-1][1] = live_total
    return daily_series, mono


def compute_deltas(videos: list[dict], video_ts: dict[str, list[list]], now_ms: int, today_start_ms: int) -> None:
    """Computes +Δ views over 1h, 6h, today (since 00:00 JST), 24h, and views/hour velocity for each video."""
    mature_views = sorted(
        v["views"] for v in videos
        if v["state"] == "public" and v["hours_live"] >= 18.0 and v["views"] > 0
    )
    ch_median = mature_views[len(mature_views) // 2] if mature_views else 0

    for v in videos:
        cur = v["views"]
        pts = _monotonic_video_pts(video_ts.get(v["id"]) or [], cur)
        v["sparkline"] = pts[-48:]  # Last ~12–24h of points for crisp UI chart

        def delta_since(hours: float) -> int | None:
            if v["state"] != "public":
                return None
            target = now_ms - int(hours * 3600 * 1000)
            return max(0, int(round(cur - _video_views_at(v, pts, target))))

        v["delta_1h"] = delta_since(1.0)
        v["delta_6h"] = delta_since(6.0)
        v["delta_24h"] = delta_since(24.0)
        v["delta_today"] = (
            max(0, int(round(cur - _video_views_at(v, pts, today_start_ms))))
            if v["state"] == "public"
            else None
        )
        if v["state"] == "public" and v["hours_live"] > 0.15:
            v["views_per_hour"] = round(cur / max(0.25, v["hours_live"]), 1)
        else:
            v["views_per_hour"] = 0.0
        v["channel_median_views"] = ch_median


def main() -> int:
    key_b64 = os.environ.get("DASHBOARD_KEY", "").strip()
    if not key_b64:
        raise SystemExit("Missing DASHBOARD_KEY environment variable.")

    now_utc = datetime.now(timezone.utc)
    now_jst = now_utc.astimezone(JST)
    now_ms = int(now_utc.timestamp() * 1000)

    prev_data: dict = {}
    # 1. Fetch latest deployed encrypted state from live Pages URL first (avoids bot commits on main!)
    if LIVE_DATA_URL:
        try:
            req = urllib.request.Request(
                f"{LIVE_DATA_URL}?t={now_ms}",
                headers={"User-Agent": "studio-pulse-collector", "Cache-Control": "no-cache"},
            )
            with urllib.request.urlopen(req, timeout=12) as resp:
                if resp.status == 200:
                    prev_data = decrypt_payload(resp.read(), key_b64)
        except Exception as e:
            print(f"Info: live data.enc fetch fallback ({type(e).__name__}).", file=sys.stderr)

    # 2. Fallback / merge with local public/data.enc if newer or live fetch unavailable
    if not prev_data and ENC_PATH.exists():
        try:
            prev_data = decrypt_payload(ENC_PATH.read_bytes(), key_b64)
        except Exception as e:
            print(f"Warning: could not decrypt local data.enc ({type(e).__name__}); starting fresh.", file=sys.stderr)

    video_ts: dict[str, list[list]] = prev_data.get("video_ts") or {}
    ch_ts: dict[str, list[list]] = prev_data.get("channel_ts") or {}
    retro_notes: dict[str, str] = prev_data.get("retro_notes") or {}

    seed_local_history_if_available(video_ts, retro_notes)
    fetch_remote_retro_if_configured(retro_notes)

    cid, csec, tokens = load_channel_tokens()
    channels: list[dict] = []
    cutoff_ms = now_ms - MAX_HISTORY_DAYS * 86400 * 1000

    for slot, rtoken in tokens:
        ch_info = poll_one_channel(slot, cid, csec, rtoken, now_utc)
        # Update channel time-series
        c_pts = [p for p in ch_ts.get(slot, []) if p[0] >= cutoff_ms]
        c_pts.append([now_ms, ch_info["total_views"], ch_info["subscribers"]])
        ch_ts[slot] = c_pts[-MAX_POINTS_PER_VIDEO:]

        # Update per-video time-series
        for v in ch_info["videos"]:
            if v["state"] == "public":
                v_pts = [p for p in video_ts.get(v["id"], []) if p[0] >= cutoff_ms]
                if not v_pts or now_ms - v_pts[-1][0] >= 60_000 or v_pts[-1][1] != v["views"]:
                    v_pts.append([now_ms, v["views"]])
                video_ts[v["id"]] = v_pts[-MAX_POINTS_PER_VIDEO:]

        today_start_ms = int(now_jst.replace(hour=0, minute=0, second=0, microsecond=0).timestamp() * 1000)
        compute_deltas(ch_info["videos"], video_ts, now_ms, today_start_ms)
        d_ser, intra_ser = build_growth_series(ch_info, c_pts, video_ts, now_utc)
        ch_info["daily_series"] = d_ser
        ch_info["intraday_series"] = intra_ser

        # Exact channel deltas (today since 00:00 JST, 6h, 24h) from smooth real-time intraday_series
        if intra_ser:
            ch_d24 = max(0, ch_info["total_views"] - _interp_intraday(intra_ser, now_ms - 24 * 3600 * 1000))
            ch_d6 = max(0, ch_info["total_views"] - _interp_intraday(intra_ser, now_ms - 6 * 3600 * 1000))
            ch_dtoday = max(0, ch_info["total_views"] - _interp_intraday(intra_ser, today_start_ms))
        else:
            ch_d24 = int(d_ser[-1]["daily"]) if d_ser else 0
            ch_d6 = 0
            ch_dtoday = 0
        ch_info["views_delta_24h"] = ch_d24
        ch_info["views_delta_6h"] = ch_d6
        ch_info["views_delta_today"] = ch_dtoday
        # Remove raw 60-day daily_analytics payload bloat once daily_series is built
        ch_info.pop("daily_analytics", None)
        if slot in retro_notes:
            ch_info["retro_excerpt"] = retro_notes[slot]
        channels.append(ch_info)

    payload = {
        "version": 1,
        "updated_at_utc": now_utc.isoformat(),
        "updated_at_jst": now_jst.strftime("%Y-%m-%d %H:%M:%S JST"),
        "updated_ms": now_ms,
        "poll_interval_min": 15,
        "channels": channels,
        "channel_ts": ch_ts,
        "video_ts": video_ts,
        "retro_notes": retro_notes,
    }

    ENC_PATH.parent.mkdir(parents=True, exist_ok=True)
    enc_blob = encrypt_payload(payload, key_b64)
    ENC_PATH.write_bytes(enc_blob)
    print(f"OK: collected {len(channels)} channels -> {ENC_PATH.name} ({len(enc_blob)} bytes encrypted)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
