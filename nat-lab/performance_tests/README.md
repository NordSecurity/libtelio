# Quickstart

CI runs these from [.natlab-perf.yml](../../.natlab-perf.yml). To run them locally, follow the [nat-lab Quickstart](../README.md#quickstart) with two changes.

1. Prepare with the perf manifest and start only its services

```bash
NATLAB_MANIFEST=.natlab-perf.yml uv run --directory "$NATLAB_DIR" natlab service prepare --lab labs/base \
    --consumer "$(cd ../.. && pwd)" --artifacts /tmp/natlab-artifacts \
    --project natlab --state /tmp/natlab-state.json
uv run --directory "$NATLAB_DIR" natlab --state /tmp/natlab-state.json start --build
```

1. Run the performance tests, from [nat-lab dir](..)

```bash
NATLAB_STATE=/tmp/natlab-state.json uv run ./run_local.py --nobuild --perf-tests -v -k test_vpn_connection_performance
```
