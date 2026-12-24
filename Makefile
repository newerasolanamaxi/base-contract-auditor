.PHONY: test lint demo clean

test:
	python3 -m unittest discover -s tests -t . -v

demo:
	python3 -m baseaudit scan examples/VulnerableBank.sol --out examples --format md,json,sarif --label example-bank --fail-on none
	python3 -m baseaudit audit 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 --out examples/real --label usdc --follow-proxy --fail-on none

clean:
	rm -rf reports build dist *.egg-info __pycache__ baseaudit/__pycache__ tests/__pycache__
