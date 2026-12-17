# Thin wrapper for Linux and CI. On Windows call scripts/dev.py directly.
.PHONY: setup guard lint secrets sast deps experiments check
setup guard lint secrets sast deps experiments check:
	uv run --no-project scripts/dev.py $@
