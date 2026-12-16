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

    pl_items = yt.playlistItems().list(
        part="contentDetails",
        playlistId=uploads_pl,
        maxResults=35,
    ).execute().get("items") or []
    vids = [it["contentDetails"]["videoId"] for it in pl_items if it.get("contentDetails", {}).get("videoId")]

    videos_raw = []
    if vids:
        videos_raw = yt.videos().list(
            part="snippet,status,statistics,contentDetails",
            id=",".join(vids),
        ).execute().get("items") or []

    end_d = now_utc.astimezone(JST).strftime("%Y-%m-%d")
    start_d = (now_utc.astimezone(JST) - timedelta(days=60)).strftime("%Y-%m-%d")
    ana_map = fetch_analytics_map(creds, start_d, end_d)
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


def compute_deltas(videos: list[dict], video_ts: dict[str, list[list]], now_ms: int) -> None:
    """Computes +Δ views over 1h, 6h, 24h, and current views/hour velocity for each video."""
    # Compute channel median 24h views for benchmark ratio
    mature_views = sorted(
        v["views"] for v in videos
        if v["state"] == "public" and v["hours_live"] >= 18.0 and v["views"] > 0
    )
    ch_median = mature_views[len(mature_views) // 2] if mature_views else 0

    for v in videos:
        pts = sorted(video_ts.get(v["id"]) or [], key=lambda x: x[0])
        v["sparkline"] = pts[-48:]  # Last ~12–24h of points for crisp UI chart
        cur = v["views"]

        def delta_since(hours: float) -> int | None:
            target = now_ms - int(hours * 3600 * 1000)
            # Find point closest to target (at least 40% of window elapsed)
            candidates = [p for p in pts if p[0] <= target + int(hours * 0.25 * 3600 * 1000)]
            if not candidates:
                if v["state"] == "public" and 0 < v["hours_live"] <= hours:
                    return cur
                return None
            ref = candidates[-1]
            return max(0, cur - ref[1])

        d1h = delta_since(1.0)
        d6h = delta_since(6.0)
        d24h = delta_since(24.0)
        v["delta_1h"] = d1h
        v["delta_6h"] = d6h
        v["delta_24h"] = d24h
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
    if ENC_PATH.exists():
        try:
            prev_data = decrypt_payload(ENC_PATH.read_bytes(), key_b64)
        except Exception as e:
            print(f"Warning: could not decrypt previous data.enc ({type(e).__name__}); starting fresh.", file=sys.stderr)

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

        # Channel 24h delta
        ch_d24 = 0
        older = [p for p in c_pts if p[0] <= now_ms - 18 * 3600 * 1000]
        if older:
            ch_d24 = max(0, ch_info["total_views"] - older[-1][1])
        ch_info["views_delta_24h"] = ch_d24

        # Update per-video time-series
        for v in ch_info["videos"]:
            if v["state"] == "public":
                v_pts = [p for p in video_ts.get(v["id"], []) if p[0] >= cutoff_ms]
                if not v_pts or now_ms - v_pts[-1][0] >= 60_000 or v_pts[-1][1] != v["views"]:
                    v_pts.append([now_ms, v["views"]])
                video_ts[v["id"]] = v_pts[-MAX_POINTS_PER_VIDEO:]

        compute_deltas(ch_info["videos"], video_ts, now_ms)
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
