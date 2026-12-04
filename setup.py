#!/usr/bin/env python3
"""
Setup script for MCP Config Secret Scanner.
"""

from setuptools import setup

setup(
    name='mcp-secret-scanner',
    version='1.0.0',
    description='Scan MCP client config files for security issues',
    author='Asdale Dynamics, LLC',
    author_email='contact@dylanasdale.github.io',
    url='https://github.com/dylanasdale/mcp-config-secret-scanner',
    packages=['mcp_scanner', 'tests'],
    python_requires='>=3.10',
    entry_points={
        'console_scripts': [
            'mcp-scanner=mcp_scanner.cli:main',
        ],
    },
    classifiers=[
        'Development Status :: 4 - Beta',
        'Intended Audience :: Developers',
        'Topic :: Security',
        'License :: OSI Approved :: MIT License',
        'Programming Language :: Python :: 3',
        'Programming Language :: Python :: 3.10',
        'Programming Language :: Python :: 3.11',
        'Programming Language :: Python :: 3.12',
        'Programming Language :: Python :: 3.13',
    ],
)
