from setuptools import setup, find_packages
import os
import sys

# Add backend directory to path to import version
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))
from backend.version import __version__, __author__, __description__, __license__

setup(
    name='RansomwareDetector',
    version=__version__,
    packages=find_packages(),
    include_package_data=True,
    install_requires=[
        'Flask>=3.0.0',
        'Flask-SocketIO>=5.3.0',
        'redis>=5.0.0',
        'watchdog>=4.0.0',
        'psutil>=5.9.0',
    ],
    entry_points={
        'console_scripts': [
            'ransomware-detector=run:main',
        ],
    },
    author=__author__,
    description=__description__,
    license=__license__,
)
