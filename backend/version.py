"""
Version and credit information for RansomwareDetector
"""

__version__ = "1.0.0"
__author__ = "Viriliter"
__github__ = "https://github.com/Viriliter/RansomwareDetector"
__project_name__ = "TraceHunter - Ransomware Detector"
__license__ = "MIT"
__description__ = "Advanced ransomware detection and monitoring system"

# Version history
VERSION_HISTORY = [
    {
        "version": "1.0.0",
        "date": "2025-11-07",
        "changes": [
            "Initial release",
            "Real-time filesystem monitoring",
            "Process behavior analysis",
            "Registry monitoring",
            "Performance metrics tracking",
            "Alert system with severity levels",
            "Web-based dashboard"
        ]
    }
]

def get_version_info():
    """
    Get complete version and credit information

    Returns:
        dict: Version information including author, GitHub, and project details
    """
    return {
        "version": __version__,
        "author": __author__,
        "github": __github__,
        "project_name": __project_name__,
        "license": __license__,
        "description": __description__,
        "history": VERSION_HISTORY
    }

def get_version():
    """
    Get the current version string

    Returns:
        str: Version string
    """
    return __version__

def get_credits():
    """
    Get credit information

    Returns:
        dict: Credit information including author and GitHub
    """
    return {
        "author": __author__,
        "github": __github__,
        "license": __license__
    }

