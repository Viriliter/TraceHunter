"""
Test script to demonstrate performance tracking functionality.
Run this to see how performance metrics are collected and reported.
"""

import sys
import os
import time

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.utils.performance_tracker import performance_monitor, monitor_slow_operations, PerformanceTimer, PerformanceTracker
from backend.utils.logging import LogManager, ConsoleHandler, LogLevel


# Example functions with performance monitoring
@performance_monitor(log_level="debug", source="TestModule")
def fast_function():
    """A fast function that completes quickly"""
    time.sleep(0.01)
    return "done"


@performance_monitor(log_level="debug", source="TestModule")
def slow_function():
    """A slower function"""
    time.sleep(0.1)
    return "completed"


@monitor_slow_operations(threshold_ms=50, source="TestModule")
def sometimes_slow_function(delay_ms: float):
    """A function that is sometimes slow"""
    time.sleep(delay_ms / 1000)
    return "finished"


def test_with_timer():
    """Test using PerformanceTimer context manager"""
    with PerformanceTimer("data_processing", source="TestModule"):
        time.sleep(0.05)
        # Simulate some work
        result = sum(range(1000000))
    return result


def main():
    # Setup logging
    log_manager = LogManager()
    log_manager.set_level(LogLevel.DEBUG.value)
    log_manager.clear_handlers()
    log_manager.add_handler(ConsoleHandler())

    print("=" * 80)
    print("PERFORMANCE TRACKING TEST")
    print("=" * 80)
    print("\nRunning various functions with performance monitoring...\n")

    # Call fast function multiple times
    print("1. Calling fast_function 20 times...")
    for i in range(20):
        fast_function()

    # Call slow function a few times
    print("2. Calling slow_function 5 times...")
    for i in range(5):
        slow_function()

    # Call sometimes_slow_function with varying delays
    print("3. Calling sometimes_slow_function with varying delays...")
    for delay in [10, 30, 60, 80, 100]:  # Some below, some above 50ms threshold
        sometimes_slow_function(delay)

    # Test with timer
    print("4. Testing PerformanceTimer context manager...")
    test_with_timer()

    # Simulate some errors
    print("5. Testing error tracking...")
    @performance_monitor(log_level="error", source="TestModule")
    def error_function():
        raise ValueError("Test error")

    try:
        error_function()
    except ValueError:
        pass  # Expected error

    print("\n" + "=" * 80)
    print("TEST COMPLETE - Generating Performance Report")
    print("=" * 80 + "\n")

    # Print the performance report
    PerformanceTracker.get().print_report()


if __name__ == "__main__":
    main()

