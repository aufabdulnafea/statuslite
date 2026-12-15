#!/bin/sh
# Usage in crontab:  0 3 * * *  /path/to/cron-push.sh /path/to/your-job.sh
# Runs the job, then reports success/failure to statuslite.
. "$(dirname "$0")/.env"
STATUS_URL="${STATUS_URL:-https://$DOMAIN}"

start=$(date +%s)
"$@"; rc=$?
dur="$(( $(date +%s) - start ))s"

[ $rc -eq 0 ] && ok=true || ok=false
curl -fsS -m 10 -X POST -H "Authorization: Bearer $CRON_PUSH_TOKEN" \
  "$STATUS_URL/api/v1/endpoints/jobs_cron-job/external?success=$ok&error=exit-code-$rc&duration=$dur" >/dev/null
exit $rc
