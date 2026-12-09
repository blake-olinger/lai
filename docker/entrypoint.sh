#!/usr/bin/env bash
set -euo pipefail

# Mark workspace and linked worktree git directories safe inside the container.
# Run with -C / so git config does not probe an unconfigured linked worktree .git file in /workspace.
git -C / config --global --add safe.directory /workspace
if [[ -n "${GIT_DIR:-}" ]]; then
  git -C / config --global --add safe.directory /git-common
  git -C / config --global --add safe.directory "${GIT_DIR}"
fi

# Refresh editable install against the mounted workspace without touching dependencies.
uv pip install --quiet --python /opt/lai-venv/bin/python --no-deps -e /workspace

_extract_poe_task_name() {
  if [[ $# -eq 0 ]]; then
    printf '%s' "ci"
    return
  fi
  if [[ "$1" == "shell" || "$1" == "--raw" ]]; then
    printf '%s' "$1"
    return
  fi
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -C|--directory|-e|--executor|-X|--executor-opt)
        shift
        [[ $# -gt 0 ]] && shift
        ;;
      -h|--help|--version)
        return
        ;;
      --)
        shift
        [[ $# -gt 0 ]] && printf '%s' "$1"
        return
        ;;
      -*)
        shift
        ;;
      *)
        printf '%s' "$1"
        return
        ;;
    esac
  done
}

ci_lower="${CI:-}"
ci_lower="${ci_lower,,}"
if [[ "${ci_lower}" != "1" && "${ci_lower}" != "true" && "${ci_lower}" != "yes" ]]; then
  task_name="$(_extract_poe_task_name "$@")"

  # Fail loud when running inside an unconfigured linked git worktree.
  if [[ -f /workspace/.git && -z "${GIT_DIR:-}" ]]; then
    echo "WARNING: Detected a linked git worktree without compose.override.yaml (GIT_DIR is unset)." >&2
    echo "         Run on host: git config core.hooksPath .githooks && git hook run post-checkout" >&2
    case "${task_name}" in
      ci|ci-pr|ci-fast|ci-scheduled|release-check|secrets|secrets:staged|security|pre-commit|mutate-diff)
        echo "ERROR: Task '${task_name}' requires git access inside this worktree; configure compose.override.yaml first." >&2
        exit 1
        ;;
    esac
  fi

  # Remind local developers when repository git hooks are not yet enabled.
  if [[ -d /workspace/.git || -n "${GIT_DIR:-}" ]]; then
    hooks_path="$(git -C /workspace config --get core.hooksPath 2>/dev/null || true)"
    if [[ "${hooks_path}" != ".githooks" && "${hooks_path}" != "./.githooks" ]]; then
      echo "NOTE: Local git hooks are not enabled. Run: git config core.hooksPath .githooks" >&2
    fi
  fi
fi

_chown_artifacts() {
  local path
  for path in site dist coverage .coverage; do
    if [[ -e "/workspace/${path}" ]]; then
      chown -R "${HOST_UID}:${HOST_GID}" "/workspace/${path}" 2>/dev/null || true
    fi
  done
}

cmd=()
if [[ $# -eq 0 ]]; then
  cmd=(poe ci)
elif [[ "$1" == "shell" ]]; then
  shift
  cmd=(bash "$@")
elif [[ "$1" == "--raw" ]]; then
  shift
  if [[ $# -eq 0 ]]; then
    echo "ERROR: --raw requires a command to execute." >&2
    exit 2
  fi
  cmd=("$@")
else
  cmd=(poe "$@")
fi

if [[ -n "${HOST_UID:-}" && -n "${HOST_GID:-}" ]]; then
  trap _chown_artifacts EXIT
  rc=0
  "${cmd[@]}" || rc=$?
  exit "${rc}"
fi

exec "${cmd[@]}"
