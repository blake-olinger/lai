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

ci_lower="${CI:-}"
ci_lower="${ci_lower,,}"
if [[ "${ci_lower}" != "1" && "${ci_lower}" != "true" && "${ci_lower}" != "yes" ]]; then
  task_name="${1:-ci}"

  # Fail loud when running inside an unconfigured linked git worktree.
  if [[ -f /workspace/.git && -z "${GIT_DIR:-}" ]]; then
    echo "WARNING: Detected a linked git worktree without compose.override.yaml (GIT_DIR is unset)." >&2
    echo "         Run on host: git config core.hooksPath .githooks && bash .githooks/post-checkout" >&2
    case "${task_name}" in
      ci|ci-pr|ci-fast|ci-scheduled|release-check|secrets|secrets:staged|security|pre-commit|mutate-diff)
        echo "ERROR: Task '${task_name}' requires git access inside this worktree; configure compose.override.yaml first." >&2
        exit 1
        ;;
    esac
  fi

  # Remind local developers when repository git hooks are not yet enabled.
  git_config_path=""
  if [[ -f /workspace/.git/config ]]; then
    git_config_path="/workspace/.git/config"
  elif [[ -n "${GIT_DIR:-}" && -f "${GIT_DIR}/../../config" ]]; then
    git_config_path="${GIT_DIR}/../../config"
  elif [[ -f /git-common/config ]]; then
    git_config_path="/git-common/config"
  fi
  if [[ -n "${git_config_path}" && -r "${git_config_path}" ]]; then
    if ! grep -Eiq '^[[:space:]]*hooksPath[[:space:]]*=[[:space:]]*\.githooks[[:space:]]*$' "${git_config_path}"; then
      echo "NOTE: Local git hooks are not enabled. Run: git config core.hooksPath .githooks" >&2
    fi
  fi
fi

_chown_artifacts() {
  local dir
  for dir in site dist coverage; do
    if [[ -e "/workspace/${dir}" ]]; then
      chown -R "${HOST_UID}:${HOST_GID}" "/workspace/${dir}" 2>/dev/null || true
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
  "${cmd[@]}"
  exit $?
fi

exec "${cmd[@]}"
