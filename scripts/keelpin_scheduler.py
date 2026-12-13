"""Bounded deterministic executor for offline experiment nodes."""

from concurrent.futures import ThreadPoolExecutor
import os


def worker_limit(requested):
    if type(requested) is not int or requested < 1:
        raise ValueError("jobs must be a positive integer")
    try:
        cpu = len(os.sched_getaffinity(0))
    except AttributeError:
        cpu = os.cpu_count() or 1
    try:
        import resource

        descriptors, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
        fd_jobs = max(1, (descriptors - 32) // 16) if descriptors != resource.RLIM_INFINITY else cpu
    except ImportError:
        fd_jobs = cpu
    return min(requested, cpu, fd_jobs)


def scheduler(jobs):
    return ThreadPoolExecutor(max_workers=worker_limit(jobs), thread_name_prefix="keelpin")
