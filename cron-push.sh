#!/bin/sh
# Usage in crontab:  0 3 * * *  /path/to/cron-push.sh <group>_<name> /path/to/your-job.sh
# Runs the job, then reports success/failure to the push monitor <group>_<name>, whose token is CRON_PUSH_TOKEN.
. "$(dirname "$0")/.env"
STATUS_URL="${STATUS_URL:-https://$DOMAIN}"
key=$1; shift

start=$(date +%s)
"$@"; rc=$?
dur="$(( $(date +%s) - start ))s"

[ $rc -eq 0 ] && ok=true || ok=false
curl -fsS -m 10 -X POST -H "Authorization: Bearer $CRON_PUSH_TOKEN" \
  "$STATUS_URL/api/v1/endpoints/$key/external?success=$ok&error=exit-code-$rc&duration=$dur" >/dev/null
exit $rc
