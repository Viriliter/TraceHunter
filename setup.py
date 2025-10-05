from setuptools import setup, find_packages

setup(
    name='RansomwareDetector',
    version='0.1',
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
    author='Viriliter',
    description='Ransomware activity detection and monitoring tool',
    license='MIT',
)
