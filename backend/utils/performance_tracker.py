"""
Performance Tracker - Collects and reports performance metrics for the application.
Tracks decorator usage, timing statistics, and memory consumption.
"""
import asyncio
import functools
import threading
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Any
import psutil

PERFORMANCE_TRACKING_ENABLED = False

# ============================================================================
# PERFORMANCE MONITORING DECORATORS
# ============================================================================

def performance_monitor(
    log_level: str = "debug",
    threshold_ms: float = None,
    include_args: bool = False,
    include_result: bool = False,
    source: str = None
):
    """
    Advanced performance monitoring decorator with LogManager integration.

    Args:
        log_level: Log level to use (trace, debug, info, warning, error)
        threshold_ms: Only log if execution time exceeds this threshold (in milliseconds)
        include_args: Whether to include function arguments in the log
        include_result: Whether to include function result in the log
        source: Source name for LogManager (defaults to function module)

    Example:
        @performance_monitor(log_level="debug", threshold_ms=100)
        def slow_function():
            time.sleep(0.2)
    """
    def decorator(func):
        @functools.wraps(func)
        def sync_wrapper(*args, **kwargs):
            # Skip monitoring if disabled
            if not PERFORMANCE_TRACKING_ENABLED:
                return func(*args, **kwargs)

            # Import here to avoid circular dependency
            from backend.utils.logging import LogManager

            start_time = time.perf_counter()
            start_memory = _get_current_memory_usage()

            try:
                result = func(*args, **kwargs)
                success = True
                error = None
            except Exception as e:
                result = None
                success = False
                error = e
                raise
            finally:
                end_time = time.perf_counter()
                end_memory = _get_current_memory_usage()

                duration_ms = (end_time - start_time) * 1000
                memory_delta_mb = (end_memory - start_memory) / (1024 * 1024)

                # Only log if threshold is met (or no threshold set)
                if threshold_ms is None or duration_ms >= threshold_ms:
                    _log_performance_metrics(
                        LogManager.get(),
                        func=func,
                        duration_ms=duration_ms,
                        memory_delta_mb=memory_delta_mb,
                        args=args if include_args else None,
                        kwargs=kwargs if include_args else None,
                        result=result if include_result else None,
                        success=success,
                        error=error,
                        log_level=log_level,
                        source=source or func.__module__
                    )

            return result

        @functools.wraps(func)
        async def async_wrapper(*args, **kwargs):
            # Import here to avoid circular dependency
            from backend.utils.logging import LogManager

            start_time = time.perf_counter()
            start_memory = _get_current_memory_usage()

            try:
                result = await func(*args, **kwargs)
                success = True
                error = None
            except Exception as e:
                result = None
                success = False
                error = e
                raise
            finally:
                end_time = time.perf_counter()
                end_memory = _get_current_memory_usage()

                duration_ms = (end_time - start_time) * 1000
                memory_delta_mb = (end_memory - start_memory) / (1024 * 1024)

                # Only log if threshold is met (or no threshold set)
                if threshold_ms is None or duration_ms >= threshold_ms:
                    _log_performance_metrics(
                        LogManager.get(),
                        func=func,
                        duration_ms=duration_ms,
                        memory_delta_mb=memory_delta_mb,
                        args=args if include_args else None,
                        kwargs=kwargs if include_args else None,
                        result=result if include_result else None,
                        success=success,
                        error=error,
                        log_level=log_level,
                        source=source or func.__module__
                    )

            return result

        # Return appropriate wrapper based on function type
        if asyncio.iscoroutinefunction(func):
            return async_wrapper
        else:
            return sync_wrapper

    return decorator


def trace_calls(include_args: bool = True, source: str = None):
    """
    Lightweight decorator to trace function calls with TRACE level logging.

    Args:
        include_args: Whether to include arguments in the trace
        source: Source name for LogManager

    Example:
        @trace_calls(include_args=True)
        def process_event(event_id, data):
            pass
    """
    return performance_monitor(
        log_level="trace",
        threshold_ms=None,
        include_args=include_args,
        include_result=False,
        source=source
    )


def monitor_slow_operations(threshold_ms: float = 100, source: str = None):
    """
    Monitor and log only slow operations that exceed a threshold.

    Args:
        threshold_ms: Threshold in milliseconds
        source: Source name for LogManager

    Example:
        @monitor_slow_operations(threshold_ms=50)
        def database_query():
            pass
    """
    return performance_monitor(
        log_level="warning",
        threshold_ms=threshold_ms,
        include_args=False,
        include_result=False,
        source=source
    )


def profile_critical_path(source: str = None):
    """
    Detailed profiling for critical code paths.
    Logs with INFO level and includes all metrics.

    Args:
        source: Source name for LogManager

    Example:
        @profile_critical_path(source="DetectionEngine")
        def analyze_threat(events):
            pass
    """
    return performance_monitor(
        log_level="info",
        threshold_ms=None,
        include_args=True,
        include_result=False,
        source=source
    )


def benchmark(iterations: int = 1, source: str = None):
    """
    Benchmark a function by running it multiple times and reporting statistics.

    Args:
        iterations: Number of times to run the function
        source: Source name for LogManager

    Example:
        @benchmark(iterations=100)
        def performance_test():
            pass
    """
    def decorator(func):
        @functools.wraps(func)
        def sync_wrapper(*args, **kwargs):
            from backend.utils.logging import LogManager

            durations = []
            memory_deltas = []

            for i in range(iterations):
                start_time = time.perf_counter()
                start_memory = _get_current_memory_usage()

                result = func(*args, **kwargs)

                end_time = time.perf_counter()
                end_memory = _get_current_memory_usage()

                durations.append((end_time - start_time) * 1000)
                memory_deltas.append((end_memory - start_memory) / (1024 * 1024))

            # Calculate statistics
            avg_duration = sum(durations) / len(durations)
            min_duration = min(durations)
            max_duration = max(durations)
            avg_memory = sum(memory_deltas) / len(memory_deltas)

            LogManager.get().info(
                f"BENCHMARK {func.__name__}: "
                f"iterations={iterations}, "
                f"avg={avg_duration:.3f}ms, "
                f"min={min_duration:.3f}ms, "
                f"max={max_duration:.3f}ms, "
                f"avg_memory={avg_memory:.3f}MB",
                source=source or func.__module__
            )

            return result

        @functools.wraps(func)
        async def async_wrapper(*args, **kwargs):
            from backend.utils.logging import LogManager

            durations = []
            memory_deltas = []

            for i in range(iterations):
                start_time = time.perf_counter()
                start_memory = _get_current_memory_usage()

                result = await func(*args, **kwargs)

                end_time = time.perf_counter()
                end_memory = _get_current_memory_usage()

                durations.append((end_time - start_time) * 1000)
                memory_deltas.append((end_memory - start_memory) / (1024 * 1024))

            # Calculate statistics
            avg_duration = sum(durations) / len(durations)
            min_duration = min(durations)
            max_duration = max(durations)
            avg_memory = sum(memory_deltas) / len(memory_deltas)

            LogManager.get().info(
                f"BENCHMARK {func.__name__}: "
                f"iterations={iterations}, "
                f"avg={avg_duration:.3f}ms, "
                f"min={min_duration:.3f}ms, "
                f"max={max_duration:.3f}ms, "
                f"avg_memory={avg_memory:.3f}MB",
                source=source or func.__module__
            )

            return result

        if asyncio.iscoroutinefunction(func):
            return async_wrapper
        else:
            return sync_wrapper

    return decorator


# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

def _get_current_memory_usage() -> float:
    """Get current process memory usage in bytes"""
    try:
        process = psutil.Process()
        return process.memory_info().rss
    except Exception:
        return 0


def _format_args(args: tuple, kwargs: dict) -> str:
    """Format function arguments for logging"""
    arg_strs = []

    # Format positional arguments
    for arg in args:
        arg_str = _truncate_str(repr(arg), 100)
        arg_strs.append(arg_str)

    # Format keyword arguments
    for key, value in kwargs.items():
        value_str = _truncate_str(repr(value), 100)
        arg_strs.append(f"{key}={value_str}")

    return f"({', '.join(arg_strs)})"


def _truncate_str(s: str, max_length: int) -> str:
    """Truncate string to maximum length"""
    if len(s) <= max_length:
        return s
    return s[:max_length - 3] + "..."


def _log_performance_metrics(
    logger,
    func: Callable,
    duration_ms: float,
    memory_delta_mb: float,
    args: tuple = None,
    kwargs: dict = None,
    result: Any = None,
    success: bool = True,
    error: Exception = None,
    log_level: str = "debug",
    source: str = None
):
    """Internal function to log performance metrics"""

    # Build log message
    parts = [f"PERF {func.__name__}"]

    # Add execution time
    parts.append(f"time={duration_ms:.3f}ms")

    # Add memory delta if significant
    if abs(memory_delta_mb) > 0.01:  # Only if > 10KB
        sign = "+" if memory_delta_mb > 0 else ""
        parts.append(f"mem={sign}{memory_delta_mb:.3f}MB")

    # Add arguments if requested
    if args is not None or kwargs is not None:
        args_str = _format_args(args or (), kwargs or {})
        parts.append(f"args={args_str}")

    # Add result if requested
    if result is not None:
        result_str = _truncate_str(repr(result), 100)
        parts.append(f"result={result_str}")

    # Add status
    if not success:
        parts.append(f"status=ERROR({type(error).__name__})")
    else:
        parts.append("status=OK")

    message = " | ".join(parts)

    # Log with appropriate level
    log_method = getattr(logger, log_level.lower(), logger.debug)
    #print(message)
    # TODO: Re-enable logging once performance logging is stable
    #log_method(message, source=source or "Performance")

    # Track performance metrics in the tracker
    # Extract threshold_ms if available from decorator context
    threshold_ms = getattr(func, '_perf_threshold_ms', None)

    PerformanceTracker.get().record_function_call(
        func_name=func.__name__,
        module_name=source or func.__module__,
        duration_ms=duration_ms,
        memory_delta_mb=memory_delta_mb,
        is_error=not success,
        threshold_ms=threshold_ms
    )


# ============================================================================
# MACRO-LIKE UTILITY FUNCTIONS
# ============================================================================

def LOG_FUNCTION_ENTRY(func_name: str, source: str = None, **context):
    """
    Macro-like function to log function entry with context.

    Example:
        LOG_FUNCTION_ENTRY("process_event", source="Monitor", event_id=123)
    """
    from backend.utils.logging import LogManager
    context_str = ", ".join(f"{k}={v}" for k, v in context.items())
    LogManager.get().trace(f"→ ENTER {func_name}({context_str})", source=source or "Trace")


def LOG_FUNCTION_EXIT(func_name: str, source: str = None, **context):
    """
    Macro-like function to log function exit with context.

    Example:
        LOG_FUNCTION_EXIT("process_event", source="Monitor", processed=True)
    """
    from backend.utils.logging import LogManager
    context_str = ", ".join(f"{k}={v}" for k, v in context.items())
    LogManager.get().trace(f"← EXIT {func_name}({context_str})", source=source or "Trace")


def LOG_CHECKPOINT(checkpoint_name: str, source: str = None, **metrics):
    """
    Macro-like function to log performance checkpoints.

    Example:
        LOG_CHECKPOINT("after_parsing", source="Parser", events_parsed=100)
    """
    from backend.utils.logging import LogManager
    metrics_str = ", ".join(f"{k}={v}" for k, v in metrics.items())
    LogManager.get().debug(f"⊙ CHECKPOINT {checkpoint_name} | {metrics_str}", source=source or "Checkpoint")


def LOG_SLOW_OPERATION(operation: str, duration_ms: float, threshold_ms: float = 100, source: str = None):
    """
    Macro-like function to log slow operations.

    Example:
        start = time.perf_counter()
        # ... operation ...
        duration = (time.perf_counter() - start) * 1000
        LOG_SLOW_OPERATION("entropy_calculation", duration, threshold_ms=50)
    """
    from backend.utils.logging import LogManager
    if duration_ms >= threshold_ms:
        LogManager.get().warning(
            f"⚠ SLOW {operation}: {duration_ms:.3f}ms (threshold: {threshold_ms}ms)",
            source=source or "Performance"
        )


class PerformanceTimer:
    """
    Context manager for timing code blocks with automatic logging.

    Example:
        with PerformanceTimer("entropy_calculation", source="FilesystemMonitor"):
            entropy = calculate_entropy(data)
    """
    def __init__(self, operation_name: str, source: str = None, threshold_ms: float = None):
        self.operation_name = operation_name
        self.source = source or "Timer"
        self.threshold_ms = threshold_ms
        self.start_time = None
        self.start_memory = None

    def __enter__(self):
        self.start_time = time.perf_counter()
        self.start_memory = _get_current_memory_usage()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        from backend.utils.logging import LogManager

        duration_ms = (time.perf_counter() - self.start_time) * 1000
        memory_delta_mb = (_get_current_memory_usage() - self.start_memory) / (1024 * 1024)

        # Only log if threshold is met (or no threshold set)
        if self.threshold_ms is None or duration_ms >= self.threshold_ms:
            status = "ERROR" if exc_type else "OK"

            parts = [f"TIMER {self.operation_name}"]
            parts.append(f"time={duration_ms:.3f}ms")

            if abs(memory_delta_mb) > 0.01:
                sign = "+" if memory_delta_mb > 0 else ""
                parts.append(f"mem={sign}{memory_delta_mb:.3f}MB")

            parts.append(f"status={status}")

            if exc_type:
                parts.append(f"error={exc_type.__name__}")

            message = " | ".join(parts)

            if exc_type:
                LogManager.get().error(message, source=self.source)
            elif self.threshold_ms and duration_ms >= self.threshold_ms:
                LogManager.get().warning(message, source=self.source)
            else:
                LogManager.get().debug(message, source=self.source)

        return False  # Don't suppress exceptions

# ============================================================================
# PERFORMANCE TRACKER SINGLETON
# ============================================================================

@dataclass
class FunctionMetrics:
    """Metrics for a single function"""
    call_count: int = 0
    total_time_ms: float = 0.0
    min_time_ms: float = float('inf')
    max_time_ms: float = 0.0
    total_memory_mb: float = 0.0
    error_count: int = 0
    slow_operation_count: int = 0

    def record_call(self, duration_ms: float, memory_mb: float, is_error: bool = False, is_slow: bool = False):
        """Record a function call"""
        self.call_count += 1
        self.total_time_ms += duration_ms
        self.min_time_ms = min(self.min_time_ms, duration_ms)
        self.max_time_ms = max(self.max_time_ms, duration_ms)
        self.total_memory_mb += memory_mb
        if is_error:
            self.error_count += 1
        if is_slow:
            self.slow_operation_count += 1

    @property
    def avg_time_ms(self) -> float:
        """Calculate average execution time"""
        return self.total_time_ms / self.call_count if self.call_count > 0 else 0.0

    @property
    def avg_memory_mb(self) -> float:
        """Calculate average memory delta"""
        return self.total_memory_mb / self.call_count if self.call_count > 0 else 0.0


@dataclass
class ModuleMetrics:
    """Metrics aggregated by module/source"""
    call_count: int = 0
    total_time_ms: float = 0.0
    total_memory_mb: float = 0.0
    error_count: int = 0
    functions: Dict[str, FunctionMetrics] = field(default_factory=dict)


class PerformanceTracker:
    """
    Singleton class to track performance metrics across the application.
    Thread-safe implementation.
    """
    _instance: Optional['PerformanceTracker'] = None
    _lock = threading.RLock()

    def __new__(cls):
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super(PerformanceTracker, cls).__new__(cls)
                    cls._instance._initialized = False
        return cls._instance

    def __init__(self):
        if getattr(self, '_initialized', False):
            return

        self._functions: Dict[str, FunctionMetrics] = {}
        self._modules: Dict[str, ModuleMetrics] = defaultdict(ModuleMetrics)
        self._start_time: float = time.time()
        self._start_memory: float = self._get_process_memory_mb()
        self._total_slow_operations: int = 0
        self._total_errors: int = 0
        self._checkpoint_count: int = 0
        self._timer_count: int = 0

        self._initialized = True

    @classmethod
    def get(cls) -> 'PerformanceTracker':
        """Get singleton instance"""
        return cls()

    def _get_process_memory_mb(self) -> float:
        """Get current process memory in MB"""
        try:
            process = psutil.Process()
            return process.memory_info().rss / (1024 * 1024)
        except Exception:
            return 0.0

    def record_function_call(
        self,
        func_name: str,
        module_name: str,
        duration_ms: float,
        memory_delta_mb: float,
        is_error: bool = False,
        threshold_ms: float = None
    ):
        """Record a function call with metrics"""
        with self._lock:
            # Determine if it's a slow operation
            is_slow = threshold_ms is not None and duration_ms >= threshold_ms

            # Track function-level metrics
            full_name = f"{module_name}.{func_name}"
            if full_name not in self._functions:
                self._functions[full_name] = FunctionMetrics()

            self._functions[full_name].record_call(duration_ms, memory_delta_mb, is_error, is_slow)

            # Track module-level metrics
            module_metrics = self._modules[module_name]
            module_metrics.call_count += 1
            module_metrics.total_time_ms += duration_ms
            module_metrics.total_memory_mb += memory_delta_mb
            if is_error:
                module_metrics.error_count += 1
                self._total_errors += 1
            if is_slow:
                self._total_slow_operations += 1

            # Track function in module
            if func_name not in module_metrics.functions:
                module_metrics.functions[func_name] = FunctionMetrics()
            module_metrics.functions[func_name].record_call(duration_ms, memory_delta_mb, is_error, is_slow)

    def record_checkpoint(self):
        """Record a checkpoint"""
        with self._lock:
            self._checkpoint_count += 1

    def record_timer(self):
        """Record a timer usage"""
        with self._lock:
            self._timer_count += 1

    def get_summary(self) -> Dict:
        """Get summary statistics"""
        with self._lock:
            elapsed_time = time.time() - self._start_time
            current_memory = self._get_process_memory_mb()
            memory_delta = current_memory - self._start_memory

            total_calls = sum(m.call_count for m in self._modules.values())
            total_time = sum(m.total_time_ms for m in self._modules.values())

            return {
                'elapsed_time_seconds': elapsed_time,
                'total_function_calls': total_calls,
                'total_execution_time_ms': total_time,
                'total_errors': self._total_errors,
                'total_slow_operations': self._total_slow_operations,
                'checkpoint_count': self._checkpoint_count,
                'timer_count': self._timer_count,
                'memory_start_mb': self._start_memory,
                'memory_current_mb': current_memory,
                'memory_delta_mb': memory_delta,
                'modules': len(self._modules),
                'unique_functions': len(self._functions),
            }

    def get_top_functions_by_time(self, limit: int = 10) -> List[tuple]:
        """Get top functions by total execution time"""
        with self._lock:
            sorted_funcs = sorted(
                self._functions.items(),
                key=lambda x: x[1].total_time_ms,
                reverse=True
            )
            return sorted_funcs[:limit]

    def get_top_functions_by_calls(self, limit: int = 10) -> List[tuple]:
        """Get top functions by call count"""
        with self._lock:
            sorted_funcs = sorted(
                self._functions.items(),
                key=lambda x: x[1].call_count,
                reverse=True
            )
            return sorted_funcs[:limit]

    def get_slowest_functions(self, limit: int = 10) -> List[tuple]:
        """Get functions with highest average execution time"""
        with self._lock:
            sorted_funcs = sorted(
                self._functions.items(),
                key=lambda x: x[1].avg_time_ms,
                reverse=True
            )
            return sorted_funcs[:limit]

    def get_module_summary(self) -> List[tuple]:
        """Get summary by module"""
        with self._lock:
            return sorted(
                self._modules.items(),
                key=lambda x: x[1].total_time_ms,
                reverse=True
            )

    def print_report(self):
        """Print a comprehensive performance report"""
        # Print separator
        separator = "=" * 80
        print(separator)
        print("PERFORMANCE METRICS SUMMARY")
        print(separator)

        # Overall summary
        summary = self.get_summary()
        print("")
        print("OVERALL STATISTICS:")
        print(f"  Total Runtime: {summary['elapsed_time_seconds']:.2f} seconds")
        print(f"  Total Function Calls: {summary['total_function_calls']:,}")
        print(f"  Total Execution Time: {summary['total_execution_time_ms']:.2f} ms")
        print(f"  Total Errors: {summary['total_errors']}")
        print(f"  Slow Operations: {summary['total_slow_operations']}")
        print(f"  Checkpoints: {summary['checkpoint_count']}")
        print(f"  Timers: {summary['timer_count']}")
        print(f"  Unique Functions Tracked: {summary['unique_functions']}")
        print(f"  Modules: {summary['modules']}")

        # Memory statistics
        print("")
        print("MEMORY STATISTICS:")
        print(f"  Initial Memory: {summary['memory_start_mb']:.2f} MB")
        print(f"  Current Memory: {summary['memory_current_mb']:.2f} MB")
        delta_sign = "+" if summary['memory_delta_mb'] >= 0 else ""
        print(f"  Memory Delta: {delta_sign}{summary['memory_delta_mb']:.2f} MB")

        # Top functions by total time
        print("")
        print("TOP 10 FUNCTIONS BY TOTAL TIME:")
        top_time = self.get_top_functions_by_time(10)
        for i, (func_name, metrics) in enumerate(top_time, 1):
            print(
                f"  {i}. {func_name}: {metrics.total_time_ms:.2f}ms "
                f"({metrics.call_count} calls, avg={metrics.avg_time_ms:.3f}ms)"
            )

        # Top functions by call count
        print("")
        print("TOP 10 MOST CALLED FUNCTIONS:")
        top_calls = self.get_top_functions_by_calls(10)
        for i, (func_name, metrics) in enumerate(top_calls, 1):
            print(
                f"  {i}. {func_name}: {metrics.call_count:,} calls "
                f"(total={metrics.total_time_ms:.2f}ms, avg={metrics.avg_time_ms:.3f}ms)"
            )

        # Slowest functions (by average time)
        print("")
        print("TOP 10 SLOWEST FUNCTIONS (BY AVERAGE):")
        slowest = self.get_slowest_functions(10)
        for i, (func_name, metrics) in enumerate(slowest, 1):
            if metrics.call_count > 0:  # Only show if called
                print(
                    f"  {i}. {func_name}: avg={metrics.avg_time_ms:.3f}ms "
                    f"(min={metrics.min_time_ms:.3f}ms, max={metrics.max_time_ms:.3f}ms, calls={metrics.call_count})"
                )

        # Module summary
        print("")
        print("MODULE SUMMARY:")
        module_summary = self.get_module_summary()
        for module_name, module_metrics in module_summary:
            if module_metrics.call_count > 0:
                avg_time = module_metrics.total_time_ms / module_metrics.call_count
                print(
                    f"  {module_name}: {module_metrics.call_count:,} calls, "
                    f"total={module_metrics.total_time_ms:.2f}ms, avg={avg_time:.3f}ms, "
                    f"errors={module_metrics.error_count}"
                )

        # Overhead analysis
        if summary['total_function_calls'] > 0:
            print("")
            print("OVERHEAD ANALYSIS:")

            # Calculate percentage of time spent in monitored functions
            if summary['elapsed_time_seconds'] > 0:
                monitored_percentage = (summary['total_execution_time_ms'] / 1000) / summary['elapsed_time_seconds'] * 100
                print(f"  Monitored Function Time: {monitored_percentage:.2f}% of total runtime")

            # Average overhead per call (estimate)
            avg_per_call = summary['total_execution_time_ms'] / summary['total_function_calls']
            print(f"  Average Time Per Call: {avg_per_call:.3f}ms")

            # Slow operation ratio
            slow_ratio = (summary['total_slow_operations'] / summary['total_function_calls']) * 100
            print(f"  Slow Operation Ratio: {slow_ratio:.2f}%")

        print(separator)
        print("END OF PERFORMANCE REPORT")
        print(separator)

    def reset(self):
        """Reset all metrics (useful for testing)"""
        with self._lock:
            self._functions.clear()
            self._modules.clear()
            self._start_time = time.time()
            self._start_memory = self._get_process_memory_mb()
            self._total_slow_operations = 0
            self._total_errors = 0
            self._checkpoint_count = 0
            self._timer_count = 0

