.PHONY: test compile

test:
	PYTHONPATH=src python3 -m unittest discover -s tests -v

compile:
	python3 -m compileall -q src tests
