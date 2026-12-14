.PHONY: install setup build demo dashboard test docker assets

install:
	pip install torch --index-url https://download.pytorch.org/whl/cpu
	pip install -e ".[dev]"

setup:
	python setup_lab.py

build:
	python build_models.py --family all

demo:
	python -m triagebot demo

dashboard:
	python -m triagebot dashboard

test:
	pytest -q tests

docker:
	docker build -t triagebot .
	docker run --rm -p 8090:8090 triagebot

assets:
	python tools/render_assets.py
	python tools/screenshots.py
