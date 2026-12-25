IMAGE ?= haltdog:0.3.2

.PHONY: install test test-web run demo lock licenses docker-build docker-run landing-serve release

install:          ## create .venv and install with dev tools
	uv sync --extra postgres

test:             ## run every Python test
	uv run pytest

test-web:         ## run the website's webhook tests (Node 20+)
	cd apps/landing && node --test tests/*.test.mjs

run:              ## start on http://127.0.0.1:8787
	uv run haltdog run

demo:             ## 30-second terminal demo, no API key
	uv run haltdog demo loop

lock:             ## refresh uv.lock and the hashed requirements used by the Docker image
	uv lock
	uv export --frozen --no-dev --no-emit-project --no-header --extra postgres --format requirements-txt -o requirements.lock.txt

licenses:         ## fail if any runtime dependency is not MIT/BSD/Apache-style
	uv run python scripts/check_licenses.py --write THIRD_PARTY_LICENSES.md

docker-build:
	docker build -t $(IMAGE) .

docker-run:       ## one container, port published on 127.0.0.1 only
	docker run -d --name haltdog --restart unless-stopped --add-host=host.docker.internal:host-gateway \
	  -p 127.0.0.1:8787:8787 -v haltdog-data:/data $(IMAGE)

landing-serve:    ## preview the website at http://127.0.0.1:8090
	cd apps/landing && python3 -m http.server 8090 --bind 127.0.0.1

release:          ## source zip in dist/
	mkdir -p dist && git archive --format=zip -o dist/haltdog-0.1.0-src.zip HEAD 2>/dev/null || \
	  (cd .. && zip -qr haltdog/dist/haltdog-0.1.0-src.zip haltdog -x 'haltdog/.venv/*' 'haltdog/dist/*' '*/__pycache__/*')
