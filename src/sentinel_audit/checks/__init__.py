from ..core.registry import Check
from . import filesystem, ipv4, kernel

BUILTIN_CHECKS: tuple[Check, ...] = (
    *filesystem.FILESYSTEM_CHECKS,
    *kernel.KERNEL_CHECKS,
    *ipv4.IPV4_CHECKS,
)
METADATA_PATHS = filesystem.METADATA_PATHS
PROCFS_PATHS = (*kernel.PROCFS_PATHS, *ipv4.PROCFS_PATHS)
