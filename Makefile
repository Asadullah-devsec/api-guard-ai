# Run from the repo root with the virtual environment active.
PY=python

app:        ## start the target app locally on :8000
	uvicorn target_app.main:app --port 8000

spec:       ## regenerate the OFFICIAL spec (only when you intentionally document a new route)
	$(PY) -m target_app.export_spec

scan:       ## Gitleaks + Semgrep wrapper
	$(PY) scanner/run_scanners.py

hunt:       ## Shadow API Hunter (app must be running)
	$(PY) shadow_hunter/hunter.py

patch:      ## AI patcher (add --open-pr in CI). Uses Gemini if GEMINI_API_KEY is set
	$(PY) ai_patcher/patcher.py

mistake:    ## simulate the developer mistake for the demo
	$(PY) demo/introduce_mistake.py

docker:     ## build and run the target app in Docker
	docker build -f target_app/Dockerfile -t api-guard-target .
	docker run --rm -p 8000:8000 api-guard-target
