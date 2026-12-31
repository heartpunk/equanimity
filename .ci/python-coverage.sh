#!/usr/bin/env bash
set -euo pipefail

# The ordinary typecheck target needs this flake's local mypy store path.
# Collect the independent test results even if one invocation fails.
status=0
env -u BUILDBUDDY_API_KEY -u BUILDBUDDY_AUTH_RC IFRL_BUILDBUDDY_MODE=local \
  ifrl-bazel test //:typecheck || status=$?
bash "${IFRL_CI_ROOT:?}/ci/bazel-coverage.sh" --build_python_zip=false \
  --instrumentation_filter='^//equanimity(:|/)' //:smoke //:conformance || status=$?
exit "$status"
