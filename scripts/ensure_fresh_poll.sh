#!/usr/bin/env bash
# Ensures GitHub Actions `poll-and-deploy.yml` runs at least every 15 minutes
# even when GitHub's cloud `schedule` cron queue delays or drops triggers.
set -euo pipefail

export PATH="/home/inoue_d/.local/bin:/usr/local/bin:/usr/bin:/bin:$PATH"
REPO="foie0222/studio-pulse"
WF="poll-and-deploy.yml"

LAST_JSON="$(gh run list --repo "$REPO" --workflow "$WF" -L 1 --json status,createdAt 2>/dev/null || echo '[]')"
NEED_RUN="$(python3 - "$LAST_JSON" <<'PY'
import datetime, json, sys
rows = json.loads(sys.argv[1])
if not rows:
    print("yes")
    raise SystemExit(0)
r = rows[0]
if r.get("status") in ("in_progress", "queued", "waiting"):
    print("no")
    raise SystemExit(0)
dt = datetime.datetime.fromisoformat(r["createdAt"].replace("Z", "+00:00"))
age_min = (datetime.datetime.now(datetime.timezone.utc) - dt).total_seconds() / 60.0
print("yes" if age_min >= 12.5 else "no")
PY
)"

if [ "$NEED_RUN" = "yes" ]; then
  gh workflow run "$WF" --repo "$REPO"
  echo "Triggered $WF on $REPO"
else
  echo "Fresh run already exists (<12.5m)"
fi
