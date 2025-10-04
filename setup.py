from setuptools import setup, find_packages

setup(
    name='RansomwareDetector',
    version='0.1',
    packages=find_packages(),
    include_package_data=True,
    install_requires=[
        'Flask',
        'Flask-SocketIO',
    ],
    entry_points={
        'console_scripts': [
            'ransomware-detector=run:main',
        ],
    },
    author='Viriliter',
    description='A simple ransomware detection program',
    license='MIT',
)

