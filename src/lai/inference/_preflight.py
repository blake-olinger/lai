"""Startup GPU VRAM and NVIDIA CUDA driver preflight validation."""

from __future__ import annotations

from typing import TYPE_CHECKING, Final

from lai.domain.base import StrictModel
from lai.domain.errors import ValidationFailedError
from lai.inference._runtime_helpers import GpuTelemetry, detect_nvidia_cuda_version
from lai.inference.supervisor import query_gpu_telemetry

if TYPE_CHECKING:
    from collections.abc import Callable

    from lai.domain.inference import ModelProfile

MIN_REQUIRED_CUDA_VERSION: Final[tuple[int, int]] = (12, 8)
_PREFLIGHT_ERROR_CODE: Final[str] = "gpu_preflight_failed"

__all__ = [
    "MIN_REQUIRED_CUDA_VERSION",
    "GpuPreflightInfo",
    "query_gpu_preflight_info",
    "validate_gpu_preflight",
]


class GpuPreflightInfo(StrictModel):
    """Detected NVIDIA GPU telemetry and CUDA driver version for startup preflight."""

    telemetry: GpuTelemetry | None = None
    cuda_version: tuple[int, int] | None = None


def _format_cuda_version(version: tuple[int, int]) -> str:
    return f"{version[0]}.{version[1]}"


def query_gpu_preflight_info(
    *,
    gpu_telemetry_fn: Callable[[], GpuTelemetry | None] = query_gpu_telemetry,
    cuda_detector_fn: Callable[[], tuple[int, int] | None] = detect_nvidia_cuda_version,
) -> GpuPreflightInfo:
    """Query host NVIDIA GPU telemetry and driver CUDA version via injectable probes."""
    return GpuPreflightInfo(
        telemetry=gpu_telemetry_fn(),
        cuda_version=cuda_detector_fn(),
    )


def _validate_required_vram(
    profile: ModelProfile,
    telemetry: GpuTelemetry | None,
) -> None:
    if telemetry is None:
        msg = (
            f"Model profile '{profile.name}' requires at least {profile.min_vram_mb} MiB "
            "of NVIDIA GPU VRAM, but nvidia-smi GPU telemetry is unavailable."
        )
        raise ValidationFailedError(
            msg,
            code=_PREFLIGHT_ERROR_CODE,
            details={
                "profile": profile.name,
                "min_vram_mb": str(profile.min_vram_mb),
                "reason": "gpu_unavailable",
            },
        )
    if telemetry.memory_total_mb < profile.min_vram_mb:
        msg = (
            f"Model profile '{profile.name}' requires at least {profile.min_vram_mb} MiB VRAM, "
            f"but detected GPU '{telemetry.gpu_name}' reports only {telemetry.memory_total_mb} MiB."
        )
        raise ValidationFailedError(
            msg,
            code=_PREFLIGHT_ERROR_CODE,
            details={
                "profile": profile.name,
                "gpu_name": telemetry.gpu_name,
                "detected_vram_mb": str(telemetry.memory_total_mb),
                "min_vram_mb": str(profile.min_vram_mb),
                "reason": "insufficient_vram",
            },
        )


def validate_gpu_preflight(
    profile: ModelProfile,
    *,
    gpu_telemetry_fn: Callable[[], GpuTelemetry | None] = query_gpu_telemetry,
    cuda_detector_fn: Callable[[], tuple[int, int] | None] = detect_nvidia_cuda_version,
    min_cuda_version: tuple[int, int] = MIN_REQUIRED_CUDA_VERSION,
) -> GpuPreflightInfo:
    """Validate host GPU VRAM and NVIDIA CUDA driver version against a model profile."""
    info = query_gpu_preflight_info(
        gpu_telemetry_fn=gpu_telemetry_fn,
        cuda_detector_fn=cuda_detector_fn,
    )
    required_cuda = _format_cuda_version(min_cuda_version)

    if profile.min_vram_mb > 0:
        _validate_required_vram(profile, info.telemetry)
        if info.cuda_version is None:
            msg = (
                f"Model profile '{profile.name}' requires NVIDIA CUDA >= {required_cuda}, "
                "but host CUDA driver version could not be detected via nvidia-smi."
            )
            raise ValidationFailedError(
                msg,
                code=_PREFLIGHT_ERROR_CODE,
                details={
                    "profile": profile.name,
                    "min_cuda_version": required_cuda,
                    "reason": "cuda_unavailable",
                },
            )

    if info.cuda_version is not None and info.cuda_version < min_cuda_version:
        detected_cuda = _format_cuda_version(info.cuda_version)
        msg = (
            f"Host NVIDIA driver reports CUDA {detected_cuda}, which is below the minimum "
            f"supported version CUDA {required_cuda} required for profile '{profile.name}'."
        )
        raise ValidationFailedError(
            msg,
            code=_PREFLIGHT_ERROR_CODE,
            details={
                "profile": profile.name,
                "detected_cuda_version": detected_cuda,
                "min_cuda_version": required_cuda,
                "reason": "cuda_version_unsupported",
            },
        )
    return info
