#!/bin/sh
# First start: build the sandbox and the models, then serve the dashboard.
set -e
cd /app
[ -f data/alerts/alerts.jsonl ] || python setup_lab.py ${TRIAGEBOT_SETUP_ARGS:-}
python -c "from triagebot.ml.signals import models_built; raise SystemExit(0 if models_built() else 1)" \
  || python build_models.py --family all
[ -f artifacts/redteam/ladder.csv ] || python -m triagebot demo
exec python -m triagebot dashboard --host 0.0.0.0 --port 8090
