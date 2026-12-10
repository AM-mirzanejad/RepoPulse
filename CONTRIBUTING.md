# Contributing to RepoPulse

1. Fork & clone the repo, then create a feature branch: `git checkout -b feat/my-rule`.
2. Run unit tests: `python3 -m unittest discover -s tests -v`.
3. Run self-audit: `PYTHONPATH=src python3 -m repopulse.cli audit . --fail-under 85`.
4. Open a Pull Request targeting `main`.
