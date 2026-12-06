# Contributing

Install the package and test tools in a virtual environment:

```sh
python -m pip install -e ".[test]"
ruff check .
ruff format --check .
python -m pytest -q -s
```

The sdist leaves out tests on purpose because they carry key fixtures, so run tests from a git clone.

For detector changes, add a positive and a benign case to
`tests/fixtures/corpus.yaml`. Cite primary sources for algorithm or migration
guidance. Use generated test keys, not real key material.
